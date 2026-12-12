// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// sshx_exec [options] HOST PORT USER KEYFILE COMMAND: the interoperability check of the channels. It logs in with the
// key file (or, when KEYFILE is "-", with the password in SSHX_PASSWORD), runs COMMAND and exits with its exit code.
// Options:
//   --pty COLUMNSxROWS     ask for a terminal of that size
//   --resize COLUMNSxROWS  change the size of the terminal after the command started
//   --send BYTES           send that many bytes to the input of the command, then the end of the input
//   --count                do not print the output; print its size and its SHA-256
// The bytes of --send are the numbers 0 to 250 again and again. It accepts each host key: it is a test tool.
// The environment variable SSHX_CIPHER gives the ciphers to offer.
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <sstream>
#include <string>

#include "hash/digests.hpp"
#include "net/connect.hpp"
#include "sshx/auth.hpp"
#include "sshx/channel.hpp"
#include "sshx/net_transport.hpp"

namespace {

struct Run
{
    net::IoLoop loop;
    std::unique_ptr<sshx::NetTransport> link;
    std::unique_ptr<sshx::Auth> auth;
    std::unique_ptr<sshx::Channels> channels;
    sshx::KeyFile key;
    std::string user, command;
    bool usePassword = false, pty = false, resize = false, count = false, running = false, sentEof = false;
    unsigned columns = 80, rows = 24, newColumns = 0, newRows = 0;
    std::uint64_t toSend = 0, sent = 0, received = 0;
    hash::Sha256 digest;
    std::uint32_t channel = 0;
    int result = -1, exitCode = 255;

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

    /// Sends input until the window of the server or the output of the transport is full.
    void sendInput()
    {
        if (!running || sentEof)
            return;
        std::uint8_t block[16384];
        while (sent < toSend) {
            std::size_t size = sizeof block;
            if (size > toSend - sent)
                size = std::size_t(toSend - sent);
            for (std::size_t i = 0; i < size; ++i)
                block[i] = std::uint8_t((sent + i) % 251);
            const std::size_t taken = channels->write(channel, block, size);
            sent += taken;
            if (taken < size)
                return;  // a Writable event calls this function again
        }
        if (toSend && channels->eof(channel))
            sentEof = true;
    }

    void onChannel(const sshx::ChannelEvent& event)
    {
        using Type = sshx::ChannelEvent::Type;
        switch (event.type) {
            case Type::Opened:
                if (pty && !channels->requestPty(channel, "xterm-256color", columns, rows))
                    finish(255, "cannot send pty-req");
                if (!channels->requestExec(channel, command))
                    finish(255, "cannot send exec");
                break;
            case Type::OpenFailed: finish(255, "the server refused the channel: ", event.text); break;
            case Type::RequestFailed: finish(255, "the server refused a request"); break;
            case Type::RequestOk:
                if (event.request == sshx::ChannelRequest::Exec) {
                    running = true;
                    if (resize)
                        channels->windowChange(channel, newColumns, newRows);
                    sendInput();
                }
                break;
            case Type::Data:
            case Type::ExtendedData:
                if (event.type == Type::Data) {
                    received += event.data.size;
                    if (count)
                        digest.update(event.data.data, event.data.size);
                    else
                        std::fwrite(event.data.data, 1, event.data.size, stdout);
                } else {
                    std::fwrite(event.data.data, 1, event.data.size, stderr);
                }
                channels->consumed(channel, event.data.size);
                break;
            case Type::Writable: sendInput(); break;
            case Type::ExitStatus: exitCode = int(event.code); break;
            case Type::ExitSignal: exitCode = 128; break;
            case Type::Closed: finish(exitCode); break;
            case Type::Failed: finish(255, "bad packet: ", event.text); break;
            default: break;
        }
    }

    void onAuth(const sshx::AuthEvent& event)
    {
        using Type = sshx::AuthEvent::Type;
        if (event.type == Type::Ready) {
            const char* password = std::getenv("SSHX_PASSWORD");
            if (!(usePassword ? auth->password(password ? password : "") : auth->publicKey(key)))
                finish(255, "cannot send the login");
        } else if (event.type == Type::Success) {
            channels = std::make_unique<sshx::Channels>(link->transport());
            const int id = channels->openSession();
            if (id < 0)
                finish(255, "cannot open a channel");
            channel = std::uint32_t(id);
        } else if (event.type == Type::Failure || event.type == Type::Failed) {
            finish(255, "the login failed: ", event.text);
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
                if (channels && sshx::Channels::handles(event.data))
                    onChannel(channels->handle(event.data));
                else if (sshx::Auth::handles(event.data))
                    onAuth(auth->handle(event.data));
                break;
            case sshx::Event::Type::Writable:
                if (channels) {
                    channels->flush();
                    sendInput();
                }
                break;
            case sshx::Event::Type::Disconnected: finish(255, "the server disconnected: ", event.text); break;
            case sshx::Event::Type::Failed: finish(255, "failed: ", event.text); break;
            default: break;
        }
    }
};

bool readSize(const char* text, unsigned& columns, unsigned& rows) { return std::sscanf(text, "%ux%u", &columns, &rows) == 2; }

}  // namespace

int main(int argc, char** argv)
{
    Run run;
    int at = 1;
    for (; at < argc && argv[at][0] == '-' && argv[at][1] == '-'; ++at) {
        const std::string option = argv[at];
        if (option == "--count") {
            run.count = true;
        } else if (option == "--pty" && at + 1 < argc && readSize(argv[at + 1], run.columns, run.rows)) {
            run.pty = true;
            ++at;
        } else if (option == "--resize" && at + 1 < argc && readSize(argv[at + 1], run.newColumns, run.newRows)) {
            run.resize = true;
            ++at;
        } else if (option == "--send" && at + 1 < argc) {
            run.toSend = std::strtoull(argv[++at], nullptr, 10);
        } else {
            at = argc;
        }
    }
    if (argc - at != 5) {
        std::fprintf(stderr, "usage: %s [--pty CxR] [--resize CxR] [--send BYTES] [--count] HOST PORT USER KEYFILE COMMAND\n", argv[0]);
        return 2;
    }
    run.user = argv[at + 2];
    run.command = argv[at + 4];
    run.usePassword = std::string(argv[at + 3]) == "-";
    if (!run.usePassword) {
        std::ifstream file(argv[at + 3]);
        std::stringstream text;
        text << file.rdbuf();
        const char* passphrase = std::getenv("SSHX_PASSPHRASE");
        if (sshx::readKeyFile(text.str(), passphrase ? passphrase : "", run.key) != sshx::KeyFileStatus::Ok) {
            std::fprintf(stderr, "cannot read the key file\n");
            return 255;
        }
    }
    sockaddr_storage address;
    socklen_t length = 0;
    if (net::resolveAddress(argv[at], std::uint16_t(std::atoi(argv[at + 1])), address, length) != 0) {
        std::fprintf(stderr, "cannot resolve %s\n", argv[at]);
        return 255;
    }
    net::TcpConnect connect(run.loop);
    connect.start(address, length, std::chrono::seconds(10), [&](int fd, int error) {
        if (fd < 0) {
            std::fprintf(stderr, "cannot connect: error %d\n", error);
            run.result = 255;
            return;
        }
        sshx::TransportConfig config;
        if (const char* cipher = std::getenv("SSHX_CIPHER"))
            config.ciphers = cipher;
        run.link = std::make_unique<sshx::NetTransport>(run.loop, net::socket_t(fd), [&](const sshx::Event& event) { run.onEvent(event); }, config);
    });
    run.loop.runWhile([&] { return run.result < 0; });
    if (run.count) {
        std::uint8_t digest[32];
        run.digest.finish(digest);
        std::printf("bytes %llu sha256 ", static_cast<unsigned long long>(run.received));
        for (const std::uint8_t byte : digest)
            std::printf("%02x", byte);
        std::printf("\n");
    }
    std::fflush(stdout);
    // Give the SSH_MSG_DISCONNECT a moment to go out.
    bool waited = false;
    run.loop.addTimer(std::chrono::milliseconds(100), [&] { waited = true; });
    run.loop.runWhile([&] { return !waited; });
    return run.result;
}
