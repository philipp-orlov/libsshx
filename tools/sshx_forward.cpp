// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// sshx_forward HOST PORT USER KEYFILE MODE ...: the interoperability check of forwards and of ProxyJump.
//   local LISTENPORT TARGETHOST TARGETPORT    as ssh -L: listens on 127.0.0.1:LISTENPORT; the server connects to the target
//   remote BINDPORT TARGETHOST TARGETPORT     as ssh -R: the server listens on localhost:BINDPORT; this tool connects to the target
//   agent COMMAND                             as ssh -A: runs COMMAND; the server reaches the agent at SSH_AUTH_SOCK
//   jump INNERHOST INNERPORT COMMAND          as ssh -J: logs in to the inner host through a channel, and runs COMMAND
// "local" and "remote" print "listening PORT" and run until a signal stops them. "agent" and "jump" print the output of
// COMMAND and return its exit code. It accepts each host key: it is a test tool.
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <map>
#include <sstream>
#include <string>
#include <vector>

#include "net/connect.hpp"
#include "sshx/auth.hpp"
#include "sshx/channel.hpp"
#include "sshx/net_pipe.hpp"
#include "sshx/net_transport.hpp"
#include "sshx/tunnel.hpp"

namespace {

using ChannelType = sshx::ChannelEvent::Type;

struct Run
{
    net::IoLoop loop;
    std::unique_ptr<sshx::NetTransport> link;
    std::unique_ptr<sshx::Auth> auth;
    std::unique_ptr<sshx::Channels> channels;
    sshx::KeyFile key;
    std::string user, mode, targetHost, command;
    std::uint16_t port = 0, targetPort = 0;
    int result = -1, exitCode = 255;

    // forwards
    std::unique_ptr<net::TcpListener> listener;
    std::map<std::uint32_t, net::socket_t> opening;  // channels of openDirect that wait for the server
    std::map<std::uint32_t, std::unique_ptr<sshx::ChannelPipe>> pipes;
    std::vector<std::unique_ptr<net::TcpConnect>> connects;
    std::vector<std::uint32_t> ended;  // pipes to destroy outside their own call
    // the command of "agent", or the channel of "jump"
    int session = -1;
    // jump: the inner connection
    std::unique_ptr<sshx::Tunnel> tunnel;
    std::unique_ptr<sshx::Auth> innerAuth;
    std::unique_ptr<sshx::Channels> innerChannels;
    int innerSession = -1;

    void finish(int code, const char* text = nullptr, std::string_view detail = {})
    {
        if (result >= 0)
            return;
        if (text)
            std::fprintf(stderr, "%s%.*s\n", text, int(detail.size()), detail.data());
        result = code;
        if (link && !link->transport().ended())
            link->transport().disconnect(sshx::Disconnect::ByApplication, "done");
    }

    void addPipe(std::uint32_t channel, net::socket_t socket)
    {
        pipes[channel] = std::make_unique<sshx::ChannelPipe>(
            loop, socket, *channels, channel, [this] { link->flush(); }, [this, channel] { ended.push_back(channel); });
    }

    /// Connects to `address`, then confirms the channel of the server and joins the two.
    void connectFor(std::uint32_t channel, const sockaddr_storage& address, socklen_t length)
    {
        connects.push_back(std::make_unique<net::TcpConnect>(loop));
        connects.back()->start(address, length, std::chrono::seconds(10), [this, channel](int fd, int) {
            if (fd >= 0 && channels->accept(channel)) {
                addPipe(channel, net::socket_t(fd));
            } else {
                if (fd >= 0)
                    net::closeSocket(net::socket_t(fd));
                channels->refuse(channel);
            }
            link->flush();
        });
    }

    void onIncoming(const sshx::ChannelEvent& event)
    {
        sockaddr_storage address;
        socklen_t length = 0;
        bool ok = false;
        if (event.request == sshx::ChannelRequest::Agent) {
            const char* path = std::getenv("SSH_AUTH_SOCK");
            ok = path && net::unixAddress(path, address, length);
        } else {
            ok = net::resolveAddress(targetHost, targetPort, address, length) == 0;
        }
        if (ok)
            connectFor(event.channel, address, length);
        else
            channels->refuse(event.channel);
    }

    void start()
    {
        if (mode == "local") {
            listener = std::make_unique<net::TcpListener>(loop, "127.0.0.1", port, false);
            listener->asyncAccept([this](net::socket_t socket) {
                const int id = channels->openDirect(targetHost, targetPort);
                if (id < 0)
                    net::closeSocket(socket);
                else
                    opening[std::uint32_t(id)] = socket;
                link->flush();
            });
            std::printf("listening %u\n", unsigned(listener->localPort()));
            std::fflush(stdout);
        } else if (mode == "remote") {
            if (!channels->requestForward("localhost", port))
                finish(255, "cannot send the forward request");
        } else if (mode == "agent") {
            session = channels->openSession();
        } else {
            session = channels->openDirect(targetHost, targetPort);
        }
        if (mode != "local" && mode != "remote" && session < 0)
            finish(255, "cannot open a channel");
    }

    // ---- jump: the inner connection
    void onInnerChannel(const sshx::ChannelEvent& event)
    {
        switch (event.type) {
            case ChannelType::Opened:
                if (!innerChannels->requestExec(std::uint32_t(innerSession), command))
                    finish(255, "cannot send exec");
                break;
            case ChannelType::OpenFailed: finish(255, "the inner server refused the channel: ", event.text); break;
            case ChannelType::RequestFailed: finish(255, "the inner server refused the command"); break;
            case ChannelType::Data:
            case ChannelType::ExtendedData:
                std::fwrite(event.data.data, 1, event.data.size, event.type == ChannelType::Data ? stdout : stderr);
                innerChannels->consumed(event.channel, event.data.size);
                break;
            case ChannelType::ExitStatus: exitCode = int(event.code); break;
            case ChannelType::Closed: finish(exitCode); break;
            case ChannelType::Failed: finish(255, "bad packet of the inner server: ", event.text); break;
            default: break;
        }
    }

    void onInnerEvent(const sshx::Event& event)
    {
        sshx::Transport& transport = tunnel->transport();
        switch (event.type) {
            case sshx::Event::Type::HostKey: transport.acceptHostKey(); break;
            case sshx::Event::Type::Ready:
                innerAuth = std::make_unique<sshx::Auth>(transport, user);
                innerAuth->start();
                break;
            case sshx::Event::Type::Packet:
                if (innerChannels && sshx::Channels::handles(event.data)) {
                    onInnerChannel(innerChannels->handle(event.data));
                } else if (sshx::Auth::handles(event.data)) {
                    const sshx::AuthEvent authEvent = innerAuth->handle(event.data);
                    if (authEvent.type == sshx::AuthEvent::Type::Ready) {
                        if (!innerAuth->publicKey(key))
                            finish(255, "cannot send the inner login");
                    } else if (authEvent.type == sshx::AuthEvent::Type::Success) {
                        innerChannels = std::make_unique<sshx::Channels>(transport);
                        innerSession = innerChannels->openSession();
                    } else if (authEvent.type == sshx::AuthEvent::Type::Failure || authEvent.type == sshx::AuthEvent::Type::Failed) {
                        finish(255, "the inner login failed: ", authEvent.text);
                    }
                }
                break;
            case sshx::Event::Type::Writable:
                if (innerChannels)
                    innerChannels->flush();
                break;
            case sshx::Event::Type::Disconnected: finish(255, "the inner server disconnected: ", event.text); break;
            case sshx::Event::Type::Failed: finish(255, "the inner connection failed: ", event.text); break;
            default: break;
        }
    }

    void onChannel(const sshx::ChannelEvent& event)
    {
        if (event.type == ChannelType::Failed) {
            finish(255, "bad packet: ", event.text);
            return;
        }
        if (event.type == ChannelType::Incoming) {
            onIncoming(event);
            return;
        }
        if (event.request == sshx::ChannelRequest::Forward &&
            (event.type == ChannelType::RequestOk || event.type == ChannelType::RequestFailed)) {
            if (event.type == ChannelType::RequestFailed) {
                finish(255, "the server refused the forward");
            } else {
                std::printf("listening %u\n", unsigned(event.code));
                std::fflush(stdout);
            }
            return;
        }
        const auto pipe = pipes.find(event.channel);
        if (pipe != pipes.end()) {
            pipe->second->handle(event);
            return;
        }
        const auto waiting = opening.find(event.channel);
        if (waiting != opening.end()) {
            if (event.type == ChannelType::Opened)
                addPipe(event.channel, waiting->second);
            else
                net::closeSocket(waiting->second);  // OpenFailed: the server cannot connect to the target
            opening.erase(waiting);
            return;
        }
        if (session < 0 || event.channel != std::uint32_t(session))
            return;
        const std::uint32_t id = std::uint32_t(session);
        if (mode == "jump") {
            switch (event.type) {
                case ChannelType::Opened:
                    tunnel = std::make_unique<sshx::Tunnel>(*channels, id, [this](const sshx::Event& inner) { onInnerEvent(inner); });
                    break;
                case ChannelType::OpenFailed: finish(255, "the server cannot connect to the inner host: ", event.text); break;
                case ChannelType::Data: tunnel->receive(event.data); break;
                case ChannelType::Writable: tunnel->flush(); break;
                case ChannelType::Eof:
                case ChannelType::Closed: tunnel->lost("the channel to the inner host closed"); break;
                default: break;
            }
            return;
        }
        switch (event.type) {  // agent
            case ChannelType::Opened:
                if (!channels->requestAgent(id))
                    finish(255, "cannot send the agent request");
                break;
            case ChannelType::OpenFailed: finish(255, "the server refused the channel: ", event.text); break;
            case ChannelType::RequestOk:
                if (event.request == sshx::ChannelRequest::Agent && !channels->requestExec(id, command))
                    finish(255, "cannot send exec");
                break;
            case ChannelType::RequestFailed: finish(255, "the server refused a request"); break;
            case ChannelType::Data:
            case ChannelType::ExtendedData:
                std::fwrite(event.data.data, 1, event.data.size, event.type == ChannelType::Data ? stdout : stderr);
                channels->consumed(id, event.data.size);
                break;
            case ChannelType::ExitStatus: exitCode = int(event.code); break;
            case ChannelType::Closed: finish(exitCode); break;
            default: break;
        }
    }

    void onEvent(const sshx::Event& event)
    {
        sshx::Transport& transport = link->transport();
        switch (event.type) {
            case sshx::Event::Type::HostKey: transport.acceptHostKey(); break;
            case sshx::Event::Type::Ready:
                auth = std::make_unique<sshx::Auth>(transport, user);
                auth->start();
                break;
            case sshx::Event::Type::Packet:
                if (channels && sshx::Channels::handles(event.data)) {
                    onChannel(channels->handle(event.data));
                } else if (sshx::Auth::handles(event.data)) {
                    const sshx::AuthEvent authEvent = auth->handle(event.data);
                    if (authEvent.type == sshx::AuthEvent::Type::Ready) {
                        if (!auth->publicKey(key))
                            finish(255, "cannot send the login");
                    } else if (authEvent.type == sshx::AuthEvent::Type::Success) {
                        channels = std::make_unique<sshx::Channels>(transport);
                        start();
                    } else if (authEvent.type == sshx::AuthEvent::Type::Failure || authEvent.type == sshx::AuthEvent::Type::Failed) {
                        finish(255, "the login failed: ", authEvent.text);
                    }
                }
                break;
            case sshx::Event::Type::Writable:
                if (channels) {
                    channels->flush();
                    for (auto& pipe : pipes)
                        pipe.second->writable();
                    if (tunnel)
                        tunnel->flush();
                }
                break;
            case sshx::Event::Type::Disconnected: finish(255, "the server disconnected: ", event.text); break;
            case sshx::Event::Type::Failed: finish(255, "failed: ", event.text); break;
            default: break;
        }
        for (const std::uint32_t channel : ended)
            pipes.erase(channel);
        ended.clear();
    }
};

}  // namespace

int main(int argc, char** argv)
{
    Run run;
    run.mode = argc > 5 ? argv[5] : "";
    const bool forward = (run.mode == "local" || run.mode == "remote") && argc == 9;
    if (!(forward || (run.mode == "agent" && argc == 7) || (run.mode == "jump" && argc == 9))) {
        std::fprintf(stderr,
                     "usage: %s HOST PORT USER KEYFILE local LISTENPORT TARGETHOST TARGETPORT | remote BINDPORT TARGETHOST TARGETPORT |\n"
                     "       agent COMMAND | jump INNERHOST INNERPORT COMMAND\n",
                     argv[0]);
        return 2;
    }
    run.user = argv[3];
    if (forward) {
        run.port = std::uint16_t(std::atoi(argv[6]));
        run.targetHost = argv[7];
        run.targetPort = std::uint16_t(std::atoi(argv[8]));
    } else if (run.mode == "jump") {
        run.targetHost = argv[6];
        run.targetPort = std::uint16_t(std::atoi(argv[7]));
        run.command = argv[8];
    } else {
        run.command = argv[6];
    }
    std::ifstream keyFile(argv[4]);
    std::stringstream text;
    text << keyFile.rdbuf();
    const char* passphrase = std::getenv("SSHX_PASSPHRASE");
    if (sshx::readKeyFile(text.str(), passphrase ? passphrase : "", run.key) != sshx::KeyFileStatus::Ok) {
        std::fprintf(stderr, "cannot read the key file\n");
        return 255;
    }
    sockaddr_storage address;
    socklen_t length = 0;
    if (net::resolveAddress(argv[1], std::uint16_t(std::atoi(argv[2])), address, length) != 0) {
        std::fprintf(stderr, "cannot resolve %s\n", argv[1]);
        return 255;
    }
    net::TcpConnect connect(run.loop);
    connect.start(address, length, std::chrono::seconds(10), [&](int fd, int error) {
        if (fd < 0) {
            std::fprintf(stderr, "cannot connect: error %d\n", error);
            run.result = 255;
            return;
        }
        run.link = std::make_unique<sshx::NetTransport>(run.loop, net::socket_t(fd), [&](const sshx::Event& event) { run.onEvent(event); });
    });
    run.loop.runWhile([&] { return run.result < 0; });
    std::fflush(stdout);
    // Give the SSH_MSG_DISCONNECT a moment to go out.
    bool waited = false;
    run.loop.addTimer(std::chrono::milliseconds(100), [&] { waited = true; });
    run.loop.runWhile([&] { return !waited; });
    return run.result;
}
