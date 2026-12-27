// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// fuzz_server: the bytes from a client to the side of a server.
// The first input byte selects the case:
//   even: the other bytes are the raw stream of the client from the first byte of the connection.
//   odd:  a key exchange with a client of the library completes first. Then the input is a list of payloads, each with
//         2 length bytes in front, which the client encrypts. Bit 1: the user is logged in at once.
#include <cstdlib>

#include "crypt/ed25519.hpp"
#include "fuzz_common.hpp"
#include "sshx/channel.hpp"
#include "sshx/server_auth.hpp"

namespace {

struct Server
{
    explicit Server(const sshx::TransportConfig& config) : transport(config), auth(transport), channels(transport, {65536, 4, true}) {}
    sshx::Transport transport;
    sshx::ServerAuth auth;
    sshx::Channels channels;
    bool acceptAll = true;
    unsigned turn = 0;

    void feed(const std::uint8_t* data, std::size_t size)
    {
        for (std::size_t at = 0; at < size;) {
            const std::size_t took = transport.receive(data + at, size - at);
            at += took;
            if (!drain() && took == 0)
                return;
        }
    }
    bool drain()
    {
        bool any = false;
        for (sshx::Event e = transport.next(); e.type != sshx::Event::Type::None; e = transport.next()) {
            any = true;
            if (e.type == sshx::Event::Type::HostKey)
                std::abort();
            if (e.type == sshx::Event::Type::Writable) {
                auth.flush();
                channels.flush();
            }
            if (e.type != sshx::Event::Type::Packet)
                continue;
            if (sshx::ServerAuth::handles(e.data)) {
                if (auth.handle(e.data).type == sshx::ServerAuthEvent::Type::Asked)
                    acceptAll ? auth.accept() : auth.refuse();
            } else if (auth.done()) {
                act(channels.handle(e.data));
            }
        }
        return any;
    }
    void act(const sshx::ChannelEvent& e)
    {
        using T = sshx::ChannelEvent::Type;
        ++turn;
        if (e.type == T::Incoming)
            turn % 4 ? channels.accept(e.channel) : channels.refuse(e.channel);
        if (e.type == T::Asked && e.wantsAnswer)
            e.global ? channels.answerGlobal(turn & 1, e.code) : channels.answerRequest(e.channel, turn & 1);
        if (e.type == T::Data) {
            channels.consumed(e.channel, e.data.size);
            channels.write(e.channel, e.data.data, e.data.size);
            channels.writeError(e.channel, e.data.data, e.data.size);
        }
        if (e.type == T::Eof) {
            channels.exitStatus(e.channel, 1);
            channels.close(e.channel);
        }
    }
};

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size)
{
    if (size < 2)
        return 0;
    static const std::uint8_t seed[32] = {1, 2, 3};
    static const crypto::Ed25519Key key(seed);
    sshx_fuzz::counter = 0;
    sshx::TransportConfig config;
    config.random = sshx_fuzz::repeatable;
    sshx::TransportConfig serverConfig = config;
    serverConfig.hostKey = &key;
    Server server(serverConfig);
    server.acceptAll = !(data[0] & 2);
    if (data[0] % 2 == 0) {
        server.feed(data + 1, size - 1);
        return 0;
    }
    if (data[0] & 4)
        config.kexAlgorithms = "curve25519-sha256";
    sshx::Transport client(config);
    const auto pump = [&] {
        for (bool moved = true; moved;) {
            moved = false;
            if (const sshx::Bytes out = client.output(); out.size) {
                server.feed(out.data, out.size);
                client.consumeOutput(out.size);
                moved = true;
            }
            server.drain();
            if (const sshx::Bytes out = server.transport.output(); out.size) {
                client.receive(out.data, out.size);
                server.transport.consumeOutput(out.size);
                moved = true;
            }
            for (sshx::Event e = client.next(); e.type != sshx::Event::Type::None; e = client.next())
                if (e.type == sshx::Event::Type::HostKey)
                    client.acceptHostKey();
        }
    };
    pump();
    if (!client.ready() || !server.transport.ready())
        std::abort();  // the two sides are ours: the key exchange must pass
    const std::uint8_t login[] = {50, 0, 0, 0, 1, 'x', 0, 0, 0, 14, 's', 's', 'h', '-', 'c', 'o', 'n', 'n', 'e', 'c', 't', 'i', 'o', 'n', 0, 0, 0, 0};
    client.send({login, sizeof login});
    pump();
    for (std::size_t at = 1; at + 2 <= size && !server.transport.ended() && !client.ended();) {
        std::size_t length = (std::size_t(data[at]) << 8) | data[at + 1];
        at += 2;
        length = length < size - at ? length : size - at;
        client.send({data + at, length});
        at += length;
        pump();
    }
    return 0;
}
