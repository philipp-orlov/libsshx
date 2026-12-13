// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// sshx_probe [--cipher NAMES] [--hostkey NAMES] [--kex NAMES] [--known-hosts FILE] HOST [PORT] [USER]: the
// interoperability check of the transport. It connects, runs the key exchange, prints the algorithms and the
// fingerprint of the host key, asks for the service ssh-userauth, and asks for the authentication methods of USER
// with the method "none". Exit code 0 when each step passed. Without --known-hosts it accepts each host key: it is a
// test tool. With --known-hosts it offers the algorithms that the file gives for the host, prints the status of the
// host key or of the host certificate, and accepts only a known one. It runs no second key exchange: OpenSSH
// refuses one before the authentication.
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <fstream>
#include <sstream>
#include <string>

#include "base/encoding.hpp"
#include "hash/digests.hpp"
#include "net/connect.hpp"
#include "sshx/host_key.hpp"
#include "sshx/known_hosts.hpp"
#include "sshx/net_transport.hpp"

namespace {

std::string fingerprint(sshx::Bytes blob)
{
    std::uint8_t digest[32];
    hash::Sha256 sha;
    sha.update(blob.data, blob.size);
    sha.finish(digest);
    std::string text = base::base64Encode(digest, sizeof digest);
    while (!text.empty() && text.back() == '=')
        text.pop_back();
    return "SHA256:" + text;
}

}  // namespace

int main(int argc, char** argv)
{
    sshx::TransportConfig config;
    sshx::KnownHosts known;
    bool useKnown = false;
    for (; argc > 3 && argv[1][0] == '-'; argv += 2, argc -= 2) {
        const std::string option = argv[1];
        if (option == "--cipher") {
            config.ciphers = argv[2];
        } else if (option == "--hostkey") {
            config.hostKeyAlgorithms = argv[2];
        } else if (option == "--kex") {
            config.kexAlgorithms = argv[2];
        } else if (option == "--known-hosts") {
            std::ifstream file(argv[2]);
            std::stringstream text;
            text << file.rdbuf();
            known.add(text.str());
            useKnown = true;
        } else {
            break;
        }
    }
    if (argc < 2 || argv[1][0] == '-') {
        std::fprintf(stderr, "usage: %s [--cipher NAMES] [--hostkey NAMES] [--kex NAMES] [--known-hosts FILE] HOST [PORT] [USER]\n",
                     argv[0]);
        return 2;
    }
    const std::string host = argv[1], user = argc > 3 ? argv[3] : "nobody";
    const std::uint16_t port = std::uint16_t(argc > 2 ? std::atoi(argv[2]) : 22);
    const std::string knownAlgorithms = known.algorithms(host, port);
    if (useKnown && config.hostKeyAlgorithms.empty())
        config.hostKeyAlgorithms = knownAlgorithms;

    sockaddr_storage address;
    socklen_t length = 0;
    if (const int error = net::resolveAddress(host, port, address, length)) {
        std::fprintf(stderr, "cannot resolve %s (error %d)\n", host.c_str(), error);
        return 1;
    }

    net::IoLoop loop;
    std::unique_ptr<sshx::NetTransport> link;
    enum class Step { Kex, Service, Methods, Done, Failed } step = Step::Kex;

    const auto onEvent = [&](const sshx::Event& event) {
        sshx::Transport& transport = link->transport();
        switch (event.type) {
            case sshx::Event::Type::HostKey:
                std::printf("host key: %.*s %s\n", int(event.text.size()), event.text.data(), fingerprint(event.data).c_str());
                if (useKnown) {
                    static const char* const kNames[] = {"known", "unknown", "changed", "revoked", "bad certificate"};
                    std::string reason;
                    const bool certificate = sshx::isCertificateType(event.text);
                    const sshx::HostKeyStatus status =
                        certificate ? known.checkCertificate(host, port, event.data, std::uint64_t(std::time(nullptr)), &reason)
                                    : known.check(host, port, event.data);
                    std::printf("%s: %s%s%s\n", certificate ? "host certificate" : "known hosts", kNames[int(status)],
                                reason.empty() ? "" : ": ", reason.c_str());
                    if (status != sshx::HostKeyStatus::Known) {
                        transport.rejectHostKey();
                        step = Step::Failed;
                        break;
                    }
                }
                transport.acceptHostKey();
                break;
            case sshx::Event::Type::Ready: {
                std::printf("server: %.*s\n", int(transport.serverVersion().size()), transport.serverVersion().data());
                std::printf("kex: %.*s, cipher: %.*s, strict KEX: %s\n", int(transport.kexAlgorithm().size()),
                            transport.kexAlgorithm().data(), int(transport.cipherAlgorithm().size()),
                            transport.cipherAlgorithm().data(), transport.strictKex() ? "yes" : "no");
                std::uint8_t buffer[64];
                sshx::Writer writer(buffer, sizeof buffer);
                writer.byte(sshx::kMsgServiceRequest);
                writer.string("ssh-userauth");
                transport.send(writer.bytes());
                step = Step::Service;
                break;
            }
            case sshx::Event::Type::Packet:
                if (step == Step::Service && event.data.data[0] == sshx::kMsgServiceAccept) {
                    std::printf("service ssh-userauth: accepted; server-sig-algs: %.*s\n",
                                int(transport.serverSigAlgs().size()), transport.serverSigAlgs().data());
                    std::uint8_t buffer[256];
                    sshx::Writer writer(buffer, sizeof buffer);
                    writer.byte(50);  // SSH_MSG_USERAUTH_REQUEST
                    writer.string(user);
                    writer.string("ssh-connection");
                    writer.string("none");
                    transport.send(writer.bytes());
                    step = Step::Methods;
                } else if (step == Step::Methods && event.data.data[0] == 51) {  // SSH_MSG_USERAUTH_FAILURE
                    sshx::Reader reader(event.data.data + 1, event.data.size - 1);
                    const sshx::Bytes methods = reader.string();
                    std::printf("authentication methods: %.*s\n", int(methods.size), methods.data);
                    transport.disconnect(sshx::Disconnect::ByApplication, "probe done");
                    step = Step::Done;
                }
                break;
            case sshx::Event::Type::Writable: break;
            case sshx::Event::Type::Disconnected:
                std::printf("the server disconnected: %u %.*s\n", event.code, int(event.text.size()), event.text.data());
                step = Step::Failed;
                break;
            case sshx::Event::Type::Failed:
                std::printf("failed: %.*s\n", int(event.text.size()), event.text.data());
                step = Step::Failed;
                break;
            case sshx::Event::Type::None: break;
        }
    };

    net::TcpConnect connect(loop);
    connect.start(address, length, std::chrono::seconds(10), [&](int fd, int error) {
        if (fd < 0) {
            std::printf("cannot connect: error %d\n", error);
            step = Step::Failed;
            return;
        }
        link = std::make_unique<sshx::NetTransport>(loop, net::socket_t(fd), onEvent, config);
    });
    bool timeout = false;
    loop.addTimer(std::chrono::seconds(20), [&] { timeout = true; });
    loop.runWhile([&] { return step != Step::Done && step != Step::Failed && !timeout; });
    if (timeout)
        std::printf("failed: no answer in 20 seconds\n");
    // Give the SSH_MSG_DISCONNECT a moment to go out.
    bool waited = false;
    loop.addTimer(std::chrono::milliseconds(100), [&] { waited = true; });
    loop.runWhile([&] { return !waited; });
    return step == Step::Done ? 0 : 1;
}
