// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// fuzz_packet: the bytes from the server, before and after the key exchange.
// The first input byte selects the case:
//   even: the other bytes are the raw stream of the server from the first byte of the connection.
//   odd:  a key exchange with the fake server completes first. Then the input is a list of items. Each item is
//         2 length bytes and that many bytes. An item with an even length is a payload that the fake server encrypts
//         (a good packet with any content). An item with an odd length is raw bytes (a bad packet).
#include "../tests/fake_server.hpp"
#include "fuzz_common.hpp"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size)
{
    if (size < 2)
        return 0;
    sshx_fuzz::counter = 0;
    sshx::TransportConfig config;
    config.random = sshx_fuzz::repeatable;
    const std::size_t piece = std::size_t(data[1]) * 16 + 1;

    if (data[0] % 2 == 0) {
        sshx::Transport transport(config);
        sshx_fuzz::feed(transport, data + 2, size - 2, piece);
        return 0;
    }

    sshx_test::ServerOptions options;
    options.random = sshx_fuzz::repeatable;
    options.extInfo = (data[0] & 2) != 0;
    if (data[0] & 4)
        options.kexNames = "curve25519-sha256";  // no strict KEX
    sshx_test::Link link(options, config);
    link.pump();
    if (!link.client.ready())
        std::abort();  // the two sides are ours: the key exchange must pass

    for (std::size_t at = 2; at + 2 <= size && !link.client.ended();) {
        std::size_t length = (std::size_t(data[at]) << 8) | data[at + 1];
        at += 2;
        if (length > size - at)
            length = size - at;
        if (length % 2 == 0 && length > 0) {
            link.server.send(sshx_test::ByteVector(data + at, data + at + length));
            const sshx_test::ByteVector packet = std::move(link.server.out);
            link.server.out.clear();
            sshx_fuzz::feed(link.client, packet.data(), packet.size(), piece);
        } else {
            sshx_fuzz::feed(link.client, data + at, length, piece);
        }
        at += length;
        // The answers of the client (KEXINIT, UNIMPLEMENTED, DISCONNECT) go to the fake server, and its answers back.
        link.pump();
        const std::uint8_t ping[] = {90, 1, 2, 3};
        link.client.send({ping, sizeof ping});
    }
    return 0;
}
