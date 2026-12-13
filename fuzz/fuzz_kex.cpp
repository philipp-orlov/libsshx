// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// fuzz_kex: KEXINIT and the key exchange replies of the server. The input is a list of items: 2 length bytes and
// that many bytes. Each item becomes the payload of one packet with a good frame (length, padding), not encrypted,
// so the fuzzer works on the fields of the messages and not on the frame. An item that starts with the byte 0xff
// takes its payload from the fake server instead: the good KEXINIT, then the good reply. The fuzzer can so put its
// own packets before, between and after the good ones. The last byte of the input chooses the key exchange of the
// fake server: curve25519-sha256 or mlkem768x25519-sha256.
#include "../tests/fake_server.hpp"
#include "fuzz_common.hpp"

namespace {

void frame(sshx_test::ByteVector& out, const std::uint8_t* payload, std::size_t size)
{
    std::size_t padding = 8 - (5 + size) % 8;
    if (padding < 4)
        padding += 8;
    const std::size_t packetLength = 1 + size + padding;
    out.push_back(std::uint8_t(packetLength >> 24));
    out.push_back(std::uint8_t(packetLength >> 16));
    out.push_back(std::uint8_t(packetLength >> 8));
    out.push_back(std::uint8_t(packetLength));
    out.push_back(std::uint8_t(padding));
    out.insert(out.end(), payload, payload + size);
    out.insert(out.end(), padding, std::uint8_t(0));
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size)
{
    sshx_fuzz::counter = 0;
    sshx::TransportConfig config;
    config.random = sshx_fuzz::repeatable;
    sshx::Transport transport(config);

    // The fake server gets the real bytes of the client, so its packets fit this key exchange.
    sshx_test::ServerOptions options;
    options.random = sshx_fuzz::repeatable;
    if (size && (data[size - 1] & 1))  // the last byte of the input chooses the hybrid key exchange
        options.kexNames = "mlkem768x25519-sha256,kex-strict-s-v00@openssh.com";
    sshx_test::FakeServer server(options);
    const sshx_test::ByteVector hello = std::move(server.out);  // the version line and KEXINIT
    server.out.clear();
    const std::string version = options.version + "\r\n";
    sshx_fuzz::feed(transport, reinterpret_cast<const std::uint8_t*>(version.data()), version.size(), 64);
    std::size_t helloAt = version.size();

    for (std::size_t at = 0; at + 2 <= size && !transport.ended();) {
        std::size_t length = (std::size_t(data[at]) << 8) | data[at + 1];
        at += 2;
        if (length > size - at)
            length = size - at;
        sshx_test::ByteVector packet;
        if (length && data[at] == 0xff) {
            // The next good bytes of the server: first its KEXINIT, then what it answers to the client.
            const sshx::Bytes toServer = transport.output();
            server.receive(toServer.data, toServer.size);
            transport.consumeOutput(toServer.size);
            if (helloAt < hello.size()) {
                packet.assign(hello.begin() + std::ptrdiff_t(helloAt), hello.end());
                helloAt = hello.size();
            }
            packet.insert(packet.end(), server.out.begin(), server.out.end());
            server.out.clear();
        } else if (length) {
            frame(packet, data + at, length);
        }
        at += length;
        sshx_fuzz::feed(transport, packet.data(), packet.size(), 4096);
    }
    return 0;
}
