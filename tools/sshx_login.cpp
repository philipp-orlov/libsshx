// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// sshx_login HOST PORT USER METHOD [KEYFILE]: the interoperability check of the authentication. METHOD is:
//   none         prints the methods that the server offers
//   password     the password is in the environment variable SSHX_PASSWORD
//   interactive  keyboard-interactive; SSHX_PASSWORD answers each prompt
//   key          the key file KEYFILE; its passphrase is in SSHX_PASSPHRASE
//   agent        each key of the agent at SSH_AUTH_SOCK, until the server accepts one
// Exit code 0: the server logged the user in (for none: the server gave its methods). It accepts each host key: it
// is a test tool.
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

#include "net/connect.hpp"
#include "sshx/auth.hpp"
#include "sshx/net_agent.hpp"
#include "sshx/net_transport.hpp"

namespace {

std::string environment(const char* name)
{
    const char* value = std::getenv(name);
    return value ? value : "";
}

struct Login
{
    net::IoLoop loop;
    std::unique_ptr<sshx::NetTransport> link;
    std::unique_ptr<sshx::Auth> auth;
    std::unique_ptr<sshx::AgentConnection> agent;
    std::vector<sshx::AgentIdentity> identities;
    std::size_t identityAt = 0;
    std::string user, method;
    sshx::KeyFile key;
    int result = -1;  // -1: it runs

    void finish(int code, const char* text, std::string_view detail = {})
    {
        if (result >= 0)
            return;
        std::printf("%s%.*s\n", text, int(detail.size()), detail.data());
        result = code;
        if (link && !link->transport().ended())
            link->transport().disconnect(sshx::Disconnect::ByApplication, "done");
    }

    sshx::Bytes identity() const { return sshx::bytesOf(identities[identityAt].blob); }

    void offerNextKey()
    {
        if (identityAt >= identities.size()) {
            finish(1, "refused: the server accepts no key of the agent");
            return;
        }
        std::printf("offer the key %zu of the agent (%.*s)\n", identityAt + 1, int(identities[identityAt].algorithm().size()),
                    identities[identityAt].algorithm().data());
        if (!auth->offerKey(identity()))
            finish(1, "cannot send the key");
    }

    void signWithAgent()
    {
        const std::string request = sshx::agentSignRequest(identity(), auth->signData(identity()), auth->agentFlags(identity()));
        const bool sent = agent->request(request, [this](bool ok, sshx::Bytes message) {
            std::string signature;
            if (!ok || !sshx::agentReadSignature(message, signature))
                finish(1, "the agent did not sign");
            else if (!auth->sendSignature(identity(), sshx::bytesOf(signature)))
                finish(1, "cannot send the signature");
            link->flush();
        });
        if (!sent)
            finish(1, "the agent is not connected");
    }

    void startMethod()
    {
        bool sent = false;
        if (method == "none")
            sent = auth->none();
        else if (method == "password")
            sent = auth->password(environment("SSHX_PASSWORD"));
        else if (method == "interactive")
            sent = auth->keyboardInteractive();
        else if (method == "key")
            sent = auth->publicKey(key);
        else {
            offerNextKey();
            return;
        }
        if (!sent)
            finish(1, "cannot send the request");
    }

    void onAuth(const sshx::AuthEvent& event)
    {
        using Type = sshx::AuthEvent::Type;
        switch (event.type) {
            case Type::Ready: startMethod(); break;
            case Type::Banner: std::printf("banner: %.*s\n", int(event.text.size()), event.text.data()); break;
            case Type::Success: finish(0, "authenticated: ", method); break;
            case Type::Failure:
                if (method == "none") {
                    finish(0, "the server offers: ", event.text);
                } else if (method == "agent" && ++identityAt < identities.size()) {
                    offerNextKey();
                } else {
                    finish(1, "refused; the server offers: ", event.text);
                }
                break;
            case Type::KeyAccepted: signWithAgent(); break;
            case Type::Prompts: {
                const std::string password = environment("SSHX_PASSWORD");
                std::vector<std::string_view> answers(event.promptCount, password);
                for (std::size_t i = 0; i < event.promptCount; ++i)
                    std::printf("prompt: %.*s\n", int(event.prompts[i].text.size()), event.prompts[i].text.data());
                if (!auth->answer(answers.data(), answers.size()))
                    finish(1, "cannot send the answers");
                break;
            }
            case Type::PasswordExpired: finish(1, "the password has expired: ", event.text); break;
            case Type::Failed: finish(1, "bad packet: ", event.text); break;
            case Type::None: break;
        }
    }

    void onEvent(const sshx::Event& event)
    {
        sshx::Transport& transport = link->transport();
        switch (event.type) {
            case sshx::Event::Type::HostKey: transport.acceptHostKey(); break;
            case sshx::Event::Type::Ready:
                std::printf("server: %.*s\n", int(transport.serverVersion().size()), transport.serverVersion().data());
                auth = std::make_unique<sshx::Auth>(transport, user);
                auth->start();
                break;
            case sshx::Event::Type::Packet:
                if (sshx::Auth::handles(event.data))
                    onAuth(auth->handle(event.data));
                break;
            case sshx::Event::Type::Disconnected: finish(1, "the server disconnected: ", event.text); break;
            case sshx::Event::Type::Failed: finish(1, "failed: ", event.text); break;
            default: break;
        }
    }
};

}  // namespace

int main(int argc, char** argv)
{
    if (argc < 5) {
        std::fprintf(stderr, "usage: %s HOST PORT USER none|password|interactive|key|agent [KEYFILE]\n", argv[0]);
        return 2;
    }
    Login login;
    login.user = argv[3];
    login.method = argv[4];
    if (login.method == "key") {
        std::ifstream file(argc > 5 ? argv[5] : "");
        std::stringstream text;
        text << file.rdbuf();
        const sshx::KeyFileStatus status = sshx::readKeyFile(text.str(), environment("SSHX_PASSPHRASE"), login.key);
        if (status != sshx::KeyFileStatus::Ok) {
            std::printf("cannot read the key file: status %d\n", int(status));
            return 1;
        }
    }

    sockaddr_storage address;
    socklen_t length = 0;
    if (net::resolveAddress(argv[1], std::uint16_t(std::atoi(argv[2])), address, length) != 0) {
        std::printf("cannot resolve %s\n", argv[1]);
        return 1;
    }
    net::TcpConnect connect(login.loop);
    const auto start = [&] {
        connect.start(address, length, std::chrono::seconds(10), [&](int fd, int error) {
            if (fd < 0) {
                std::printf("cannot connect: error %d\n", error);
                login.result = 1;
                return;
            }
            login.link = std::make_unique<sshx::NetTransport>(login.loop, net::socket_t(fd),
                                                             [&](const sshx::Event& event) { login.onEvent(event); });
        });
    };
    if (login.method == "agent") {
        // The list of the keys first, then the connection to the server.
        login.agent = std::make_unique<sshx::AgentConnection>(login.loop);
        login.agent->connect(environment("SSH_AUTH_SOCK"), [&](bool connected) {
            const bool sent = connected && login.agent->request(sshx::agentIdentitiesRequest(), [&](bool ok, sshx::Bytes message) {
                if (!ok || !sshx::agentReadIdentities(message, login.identities)) {
                    login.finish(1, "the agent gave no list of keys");
                    return;
                }
                std::printf("the agent has %zu keys\n", login.identities.size());
                start();
            });
            if (!sent)
                login.finish(1, "no agent at SSH_AUTH_SOCK");
        });
    } else {
        start();
    }

    bool timeout = false;
    login.loop.addTimer(std::chrono::seconds(30), [&] { timeout = true; });
    login.loop.runWhile([&] { return login.result < 0 && !timeout; });
    if (timeout)
        std::printf("failed: no result in 30 seconds\n");
    // Give the SSH_MSG_DISCONNECT a moment to go out.
    bool waited = false;
    login.loop.addTimer(std::chrono::milliseconds(100), [&] { waited = true; });
    login.loop.runWhile([&] { return !waited; });
    return login.result == 0 ? 0 : 1;
}
