// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// The transport against the fake server of fake_server.hpp: the key exchange, packets in the two directions, strict
// KEX, rekeying, and each rule of the parser that ends the connection.
#include <algorithm>
#include <string>

#include "fake_server.hpp"
#include "mini_test.hpp"
#include "sshx/host_key.hpp"

using sshx::Event;
using sshx_test::ByteVector;
using sshx_test::Link;
using sshx_test::ServerOptions;
using Type = sshx::Event::Type;

namespace {

ByteVector payloadOf(std::uint8_t type, std::size_t size)
{
    ByteVector payload(size);
    for (std::size_t i = 0; i < size; ++i)
        payload[i] = std::uint8_t(i * 13 + 5);
    payload[0] = type;
    return payload;
}

bool sendFromClient(Link& link, const ByteVector& payload)
{
    return link.client.send({payload.data(), payload.size()});
}

std::string failure(const Link& link)
{
    const Link::Seen* failed = link.last(Type::Failed);
    return failed ? failed->text : std::string("(no failure)");
}

}  // namespace

TEST(keyExchangeAndPackets)
{
    Link link;
    CHECK(!link.client.ready());
    CHECK(!link.client.send({reinterpret_cast<const std::uint8_t*>("x"), 1}));  // not before Ready
    link.pump();
    CHECK(link.client.ready());
    CHECK(!link.server.failed);
    CHECK_EQ(link.events.size(), std::size_t(2));
    CHECK(link.events[0].type == Type::HostKey);
    CHECK(link.events[0].data == link.server.hostKeyBlob());
    CHECK_EQ(link.events[0].text, std::string("ssh-ed25519"));
    CHECK(link.events[1].type == Type::Ready);

    CHECK_EQ(std::string(link.client.serverVersion()), std::string("SSH-2.0-FakeServer_1.0"));
    CHECK_EQ(link.server.clientVersion, std::string(sshx::Transport::kClientVersion));
    CHECK_EQ(std::string(link.client.kexAlgorithm()), std::string("curve25519-sha256"));
    CHECK_EQ(std::string(link.client.hostKeyAlgorithm()), std::string("ssh-ed25519"));
    CHECK_EQ(std::string(link.client.cipherAlgorithm()), std::string("chacha20-poly1305@openssh.com"));
    CHECK(link.client.strictKex());
    CHECK_EQ(std::string(link.client.serverSigAlgs()), std::string("ssh-ed25519,rsa-sha2-256,rsa-sha2-512"));
    const sshx::Bytes id = link.client.sessionId();
    CHECK(ByteVector(id.data, id.data + id.size) == link.server.sessionId);
    CHECK_EQ(link.client.keyExchanges(), 1u);

    // Packets of each size near the block size, in the two directions.
    for (std::size_t size = 1; size < 40; ++size) {
        const ByteVector up = payloadOf(90, size), down = payloadOf(94, size + 3);
        CHECK(sendFromClient(link, up));
        link.server.send(down);
        link.pump();
        CHECK(link.server.received.back() == up);
        CHECK(link.events.back().type == Type::Packet);
        CHECK(link.events.back().data == down);
    }
    CHECK(!link.server.failed);

    // A payload in two parts, and a large one.
    const ByteVector head = payloadOf(94, 9), body = payloadOf(1, 100000);
    CHECK(link.client.send({head.data(), head.size()}, {body.data(), body.size()}));
    link.pump();
    ByteVector joined = head;
    joined.insert(joined.end(), body.begin(), body.end());
    CHECK(link.server.received.back() == joined);
    link.server.send(joined);
    link.pump();
    CHECK(link.events.back().data == joined);
    CHECK(!link.client.send({body.data(), sshx::kMaxSendPayload + 1}));  // too long
}

TEST(bytesOneAtATime)
{
    ServerOptions options;
    options.banner = "Welcome to the test\r\nA second line\n";
    Link link(options);
    link.chunk = 1;
    link.pump();
    CHECK(link.client.ready());
    link.server.send(payloadOf(94, 500));
    link.pump();
    CHECK(link.events.back().data == payloadOf(94, 500));
}

TEST(serverWithoutStrictKexAndExtInfo)
{
    ServerOptions options;
    options.kexNames = "diffie-hellman-group14-sha256,curve25519-sha256@libssh.org";
    options.extInfo = false;
    options.ignoreBeforeKexInit = true;  // permitted without strict KEX
    options.ignoreDuringKex = true;
    Link link(options);
    link.pump();
    CHECK(link.client.ready());
    CHECK(!link.client.strictKex());
    CHECK_EQ(std::string(link.client.kexAlgorithm()), std::string("curve25519-sha256@libssh.org"));
    CHECK_EQ(std::string(link.client.serverSigAlgs()), std::string());
    // The sequence numbers did not start again: packets still pass.
    CHECK(sendFromClient(link, payloadOf(90, 20)));
    link.server.send(payloadOf(94, 20));
    link.pump();
    CHECK(link.server.received.back() == payloadOf(90, 20));
    CHECK(link.events.back().data == payloadOf(94, 20));
}

TEST(strictKexRefusesOtherMessages)
{
    {
        ServerOptions options;
        options.ignoreBeforeKexInit = true;
        Link link(options);
        link.pump();
        CHECK(!link.client.ready());
        CHECK_EQ(failure(link), std::string("strict KEX: KEXINIT was not the first packet"));
        CHECK(link.client.ended());
    }
    {
        ServerOptions options;
        options.ignoreDuringKex = true;
        Link link(options);
        link.pump();
        CHECK(!link.client.ready());
        CHECK_EQ(failure(link), std::string("strict KEX: a message that is not of the key exchange"));
    }
}

TEST(keyExchangeFailures)
{
    struct Row
    {
        void (*change)(ServerOptions&);
        const char* text;
    };
    const Row rows[] = {
        {[](ServerOptions& o) { o.badSignature = true; }, "bad host key signature"},
        {[](ServerOptions& o) { o.lowOrderPoint = true; }, "the shared secret is zero"},
        {[](ServerOptions& o) { o.secondKexInit = true; }, "a second KEXINIT in one key exchange"},
        {[](ServerOptions& o) { o.kexNames = "diffie-hellman-group14-sha256"; }, "no common key exchange algorithm"},
        {[](ServerOptions& o) { o.hostKeyNames = "ssh-dss"; }, "no common host key algorithm"},
        {[](ServerOptions& o) { o.cipherNames = "aes128-ctr"; }, "no common cipher, client to server"},
        {[](ServerOptions& o) { o.compressionNames = "zlib"; }, "no common compression"},
        {[](ServerOptions& o) { o.version = "SSH-1.5-old"; }, "the server does not speak SSH 2.0"},
        {[](ServerOptions& o) { o.banner = std::string(9000, 'x'); }, "no version line from the server"},
    };
    for (const Row& row : rows) {
        ServerOptions options;
        row.change(options);
        Link link(options);
        link.pump();
        CHECK(!link.client.ready());
        CHECK(link.client.ended());
        CHECK_EQ(failure(link), std::string(row.text));
        CHECK(link.client.next().type == Type::None);  // nothing after the end
    }
}

TEST(hostKeyDecision)
{
    {
        Link link;
        link.acceptHostKey = false;
        link.pump();
        CHECK(link.events.back().type == Type::HostKey);
        CHECK(!link.client.ready());
        // The transport waits: more bytes from the server change nothing.
        link.pump();
        CHECK_EQ(link.events.size(), std::size_t(1));
        link.client.acceptHostKey();
        link.pump();
        CHECK(link.client.ready());
    }
    {
        Link link;
        link.acceptHostKey = false;
        link.pump();
        link.client.rejectHostKey();
        CHECK(link.client.ended());
        link.pump();
        // The server got SSH_MSG_DISCONNECT with the reason 9, not encrypted.
        CHECK_EQ(link.server.received.size(), std::size_t(1));
        const ByteVector& message = link.server.received[0];
        CHECK_EQ(message[0], std::uint8_t(sshx::kMsgDisconnect));
        CHECK_EQ(message[4], std::uint8_t(sshx::Disconnect::HostKeyNotVerifiable));
        CHECK(!link.client.ready());
    }
}

TEST(badPackets)
{
    // A packet length above the limit fails at once, before the bytes of the packet come.
    {
        Link link;
        link.pump();
        const std::uint8_t header[8] = {1, 2, 3, 4, 5, 6, 7, 8};  // the encrypted length is random
        int failures = 0;
        for (int i = 0; i < 4 && !link.client.ended(); ++i) {
            link.client.receive(header, sizeof header);
            link.drain();
        }
        failures += link.saw(Type::Failed);
        CHECK_EQ(failures, 1);
        CHECK_EQ(failure(link), std::string("bad packet length"));
    }
    // A changed bit in an encrypted packet fails the tag.
    {
        Link link;
        link.pump();
        link.server.send(payloadOf(94, 64));
        link.server.out[link.server.lastPacketAt + 20] ^= 1;
        link.pump();
        CHECK_EQ(failure(link), std::string("bad packet tag"));
        CHECK(link.client.ended());
        // The client told the server why: SSH_MSG_DISCONNECT with the reason 5.
        CHECK(!link.server.received.empty());
        CHECK_EQ(link.server.received.back()[0], std::uint8_t(sshx::kMsgDisconnect));
        CHECK_EQ(link.server.received.back()[4], std::uint8_t(sshx::Disconnect::MacError));
    }
    // Before the keys: a length that is not a multiple of the block, and a padding longer than the packet.
    {
        ServerOptions options;
        Link link(options);
        const std::uint8_t packet[] = {'S', 'S', 'H', '-', '2', '.', '0', '-', 'x', '\n', 0, 0, 0, 13, 4, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
        link.client.receive(packet, sizeof packet);
        link.drain();
        CHECK_EQ(failure(link), std::string("bad packet length"));
    }
    {
        Link link;
        const std::uint8_t packet[] = {'S', 'S', 'H', '-', '2', '.', '0', '-', 'x', '\n', 0, 0, 0, 12, 11, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
        link.client.receive(packet, sizeof packet);
        link.drain();
        CHECK_EQ(failure(link), std::string("bad packet padding"));
    }
    // A truncated KEXINIT.
    {
        Link link;
        const std::uint8_t packet[] = {'S', 'S', 'H', '-', '2', '.', '0', '-', 'x', '\n', 0, 0, 0, 12, 6, 20, 1, 2, 3, 4, 0, 0, 0, 0, 0, 0};
        link.client.receive(packet, sizeof packet);
        link.drain();
        CHECK_EQ(failure(link), std::string("bad KEXINIT"));
    }
}

TEST(transportMessages)
{
    Link link;
    link.pump();
    const std::size_t before = link.events.size();
    // IGNORE and DEBUG give no event.
    link.server.send({sshx::kMsgIgnore, 0, 0, 0, 1, 'x'});
    link.server.send({sshx::kMsgDebug, 0, 0, 0, 0, 0, 0, 0, 0, 0});
    // A message number of the transport that the client does not know gets SSH_MSG_UNIMPLEMENTED with its number.
    link.server.send({40, 1, 2, 3});
    link.pump();
    CHECK_EQ(link.events.size(), before);
    CHECK_EQ(link.server.received.size(), std::size_t(1));
    CHECK_EQ(link.server.received[0][0], std::uint8_t(sshx::kMsgUnimplemented));
    CHECK_EQ(link.server.received[0].size(), std::size_t(5));

    // SERVICE_ACCEPT is for the layer above.
    link.server.send({sshx::kMsgServiceAccept, 0, 0, 0, 1, 'x'});
    link.pump();
    CHECK(link.events.back().type == Type::Packet);
    CHECK_EQ(link.events.back().data[0], std::uint8_t(sshx::kMsgServiceAccept));

    // DISCONNECT ends the connection.
    link.server.send({sshx::kMsgDisconnect, 0, 0, 0, 11, 0, 0, 0, 3, 'b', 'y', 'e', 0, 0, 0, 0});
    link.server.send(payloadOf(94, 10));
    link.pump();
    CHECK(link.events.back().type == Type::Disconnected);
    CHECK_EQ(link.events.back().code, 11u);
    CHECK_EQ(link.events.back().text, std::string("bye"));
    CHECK(link.client.ended());
    CHECK(!sendFromClient(link, payloadOf(90, 5)));
}

TEST(rekey)
{
    for (const bool fromServer : {false, true}) {
        for (const bool strict : {false, true}) {
            ServerOptions options;
            if (!strict)
                options.kexNames = "curve25519-sha256";
            Link link(options);
            link.pump();
            CHECK(sendFromClient(link, payloadOf(90, 30)));
            link.pump();
            const ByteVector firstId = link.server.sessionId;

            if (fromServer)
                link.server.rekey();
            else
                link.client.rekey();
            // During the key exchange the client refuses a packet of the layer above.
            if (!fromServer)
                CHECK(!sendFromClient(link, payloadOf(90, 30)));
            const std::size_t before = link.events.size();
            link.pump();
            CHECK(!link.saw(Type::Failed));
            CHECK_EQ(link.client.keyExchanges(), 2u);
            CHECK_EQ(link.server.keyExchanges, 2u);
            // No question about the host key the second time, and one Writable event.
            CHECK_EQ(link.events.size(), before + 1);
            CHECK(link.events.back().type == Type::Writable);
            // The session id stays the one of the first key exchange.
            const sshx::Bytes id = link.client.sessionId();
            CHECK(ByteVector(id.data, id.data + id.size) == firstId);

            CHECK(sendFromClient(link, payloadOf(91, 44)));
            link.server.send(payloadOf(95, 55));
            link.pump();
            CHECK(link.server.received.back() == payloadOf(91, 44));
            CHECK(link.events.back().data == payloadOf(95, 55));
            CHECK(!link.server.failed);
        }
    }
}

TEST(aesGcm)
{
    if (!crypto::aesAvailable())
        return;
    for (const char* cipher : {"aes256-gcm@openssh.com", "aes128-gcm@openssh.com"}) {
        sshx::TransportConfig config;
        config.ciphers = cipher;
        Link link({}, config);
        link.pump();
        CHECK(link.client.ready());
        CHECK_EQ(std::string(link.client.cipherAlgorithm()), std::string(cipher));
        // Packets of each size near the block size, in the two directions; then a rekey, and packets again.
        for (int round = 0; round < 2; ++round) {
            for (std::size_t size = 1; size < 70; ++size) {
                const ByteVector up = payloadOf(90, size), down = payloadOf(94, size + 5);
                CHECK(sendFromClient(link, up));
                link.server.send(down);
                link.pump();
                CHECK(link.server.received.back() == up);
                CHECK(link.events.back().data == down);
            }
            const ByteVector large = payloadOf(94, 150000);
            CHECK(sendFromClient(link, large));
            link.server.send(large);
            link.pump();
            CHECK(link.server.received.back() == large);
            CHECK(link.events.back().data == large);
            if (round == 0) {
                link.client.rekey();
                link.pump();
                CHECK_EQ(link.client.keyExchanges(), 2u);
            }
        }
        CHECK(!link.server.failed);
        CHECK(!link.saw(Type::Failed));

        // A changed bit in the data, in the tag and in the length.
        for (const std::size_t at : {std::size_t(9), std::size_t(4 + 32 + 3), std::size_t(3)}) {
            Link bad({}, config);
            bad.pump();
            bad.server.send(payloadOf(94, 20));  // a packet of 32 bytes
            bad.server.out[bad.server.lastPacketAt + at] ^= at == 3 ? 16 : 1;
            bad.server.send(payloadOf(94, 20));
            bad.pump();
            CHECK_EQ(failure(bad), std::string("bad packet tag"));
        }
        // A length that is not a multiple of the block.
        Link bad({}, config);
        bad.pump();
        bad.server.send(payloadOf(94, 20));
        bad.server.out[bad.server.lastPacketAt + 3] ^= 8;
        bad.pump();
        CHECK_EQ(failure(bad), std::string("bad packet length"));
    }
}

TEST(configuredAlgorithms)
{
    // The transport offers the names of the owner that the library has, in the sequence of the owner.
    sshx::TransportConfig config;
    config.hostKeyAlgorithms = "ssh-dss,rsa-sha2-256,ssh-ed25519,rsa-sha2-256";
    {
        Link link({}, config);
        link.pump();
        CHECK(link.client.ready());
        CHECK_EQ(link.server.clientHostKeyNames, std::string("rsa-sha2-256,ssh-ed25519"));
        // A rekey offers only the algorithm of the first key exchange.
        link.client.rekey();
        link.pump();
        CHECK_EQ(link.server.clientHostKeyNames, std::string("ssh-ed25519"));
        CHECK_EQ(link.client.keyExchanges(), 2u);
    }
    // With no known name, the transport offers each algorithm of the library.
    config.hostKeyAlgorithms = "ssh-dss";
    config.ciphers = "aes128-cbc";
    {
        Link link({}, config);
        link.pump();
        CHECK(link.client.ready());
        CHECK_EQ(link.server.clientHostKeyNames, std::string(sshx::kHostKeyAlgorithms));
        CHECK_EQ(std::string(link.client.cipherAlgorithm()), std::string("chacha20-poly1305@openssh.com"));
    }
    // The server signs with Ed25519 and calls it RSA: refused.
    ServerOptions options;
    options.hostKeyNames = "rsa-sha2-512";
    Link link(options);
    link.pump();
    CHECK_EQ(failure(link), std::string("bad host key signature"));
}

TEST(hybridKeyExchange)
{
    ServerOptions options;
    options.kexNames = "curve25519-sha256,mlkem768x25519-sha256,kex-strict-s-v00@openssh.com";
    {
        Link link(options);
        link.chunk = 700;
        link.pump();
        CHECK(link.client.ready());
        CHECK(!link.server.failed);
        // The offer of the client has the hybrid key exchange first, and the choice is of the client.
        CHECK_EQ(link.server.clientKexNames.substr(0, 40), std::string("mlkem768x25519-sha256,curve25519-sha256,"));
        CHECK_EQ(std::string(link.client.kexAlgorithm()), std::string("mlkem768x25519-sha256"));
        const sshx::Bytes id = link.client.sessionId();
        CHECK(ByteVector(id.data, id.data + id.size) == link.server.sessionId);
        // The two sides have the same keys, also after a second key exchange.
        for (int round = 0; round < 2; ++round) {
            const ByteVector up = payloadOf(90, 300), down = payloadOf(94, 500);
            CHECK(sendFromClient(link, up));
            link.server.send(down);
            link.pump();
            CHECK(link.server.received.back() == up);
            CHECK(link.events.back().data == down);
            link.client.rekey();
            link.pump();
            CHECK_EQ(link.client.keyExchanges(), unsigned(round + 2));
        }
        CHECK(!link.server.failed);
    }
    {
        ServerOptions bad = options;
        bad.shortHybridReply = true;
        Link link(bad);
        link.pump();
        CHECK_EQ(failure(link), std::string("bad KEX_ECDH_REPLY"));
    }
    {
        ServerOptions bad = options;
        bad.lowOrderPoint = true;
        Link link(bad);
        link.pump();
        CHECK_EQ(failure(link), std::string("the shared secret is zero"));
    }
    {
        ServerOptions bad = options;
        bad.badSignature = true;
        Link link(bad);
        link.pump();
        CHECK_EQ(failure(link), std::string("bad host key signature"));
    }
    // The owner can take the hybrid key exchange out of the offer.
    sshx::TransportConfig config;
    config.kexAlgorithms = "sntrup761x25519-sha512,curve25519-sha256";
    Link link(options, config);
    link.pump();
    CHECK(link.client.ready());
    CHECK_EQ(link.server.clientKexNames.substr(0, 29), std::string("curve25519-sha256,ext-info-c,"));
    CHECK_EQ(std::string(link.client.kexAlgorithm()), std::string("curve25519-sha256"));
}

TEST(hostCertificate)
{
    const std::string name = "ssh-ed25519-cert-v01@openssh.com";
    ServerOptions options;
    options.certificate = true;
    options.hostKeyNames = name;
    {
        // The transport offers no certificate algorithm when the owner gave none.
        Link link(options);
        link.pump();
        CHECK_EQ(failure(link), std::string("no common host key algorithm"));
    }
    sshx::TransportConfig config;
    config.hostKeyAlgorithms = "ssh-ed25519-cert-v01@openssh.com,ssh-ed25519";
    {
        Link link(options, config);
        link.pump();
        CHECK(link.client.ready());
        CHECK_EQ(link.server.clientHostKeyNames, std::string(config.hostKeyAlgorithms));
        CHECK(link.events[0].type == Type::HostKey);
        CHECK(link.events[0].data == link.server.hostKeyBlob());  // the certificate
        CHECK_EQ(link.events[0].text, name);
        CHECK_EQ(std::string(link.client.hostKeyAlgorithm()), name);
        link.client.rekey();
        link.pump();
        CHECK_EQ(link.client.keyExchanges(), 2u);
    }
    // The key in the certificate must sign the key exchange.
    options.badSignature = true;
    Link link(options, config);
    link.pump();
    CHECK_EQ(failure(link), std::string("bad host key signature"));
}

TEST(rekeyWithOtherHostKeyFails)
{
    ServerOptions options;
    options.otherHostKeyOnRekey = true;
    Link link(options);
    link.pump();
    CHECK(link.client.ready());
    link.client.rekey();
    link.pump();
    CHECK_EQ(failure(link), std::string("the host key changed in a rekey"));
}

TEST(sameRandomBytesGiveTheSameOutput)
{
    // With a fixed source of random bytes on the two sides, two runs give the same bytes: the fuzzers need this.
    const auto fixed = [](void* out, std::size_t size) { std::memset(out, 0x5a, size); };
    ServerOptions options;
    options.random = fixed;
    sshx::TransportConfig config;
    config.random = fixed;
    ByteVector first;
    for (int run = 0; run < 2; ++run) {
        Link link(options, config);
        link.pump();
        CHECK(link.client.ready());
        const sshx::Bytes id = link.client.sessionId();
        const ByteVector bytes(id.data, id.data + id.size);
        if (run == 0)
            first = bytes;
        else
            CHECK(bytes == first);
    }
}

int main() { return tst::runAll("sshx_transport"); }
