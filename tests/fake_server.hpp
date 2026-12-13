// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// A small SSH server for the tests and the fuzzers: the version line, KEXINIT, curve25519-sha256 with an Ed25519 host
// key, NEWKEYS, and packets with chacha20-poly1305@openssh.com or AES-GCM (the first cipher of the client that
// ServerOptions::cipherNames has). It has no socket: the test moves the bytes. Options make it
// break one rule at a time.
#pragma once

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <optional>
#include <string>
#include <vector>

#include "crypt/aes.hpp"
#include "crypt/chacha.hpp"
#include "crypt/ed25519.hpp"
#include "crypt/random.hpp"
#include "crypt/mlkem.hpp"
#include "crypt/x25519.hpp"
#include "hash/digests.hpp"
#include "sshx/transport.hpp"
#include "sshx/wire.hpp"

namespace sshx_test {

using ByteVector = std::vector<std::uint8_t>;

struct ServerOptions
{
    std::string banner;  ///< lines before the version line
    std::string version = "SSH-2.0-FakeServer_1.0";
    std::string kexNames = "curve25519-sha256,kex-strict-s-v00@openssh.com";
    std::string hostKeyNames = "ssh-ed25519";
    std::string cipherNames = "aes128-ctr,chacha20-poly1305@openssh.com,aes128-gcm@openssh.com,aes256-gcm@openssh.com";
    std::string compressionNames = "none,zlib@openssh.com";
    bool extInfo = true;               ///< send EXT_INFO with server-sig-algs after the first NEWKEYS
    bool ignoreBeforeKexInit = false;  ///< send SSH_MSG_IGNORE before the first KEXINIT
    bool ignoreDuringKex = false;      ///< send SSH_MSG_IGNORE between KEXINIT and KEX_ECDH_REPLY
    bool badSignature = false;         ///< change one bit of the host key signature
    bool lowOrderPoint = false;        ///< send the all-zero point as the public value of the server
    bool secondKexInit = false;        ///< send KEXINIT again in place of KEX_ECDH_REPLY
    bool otherHostKeyOnRekey = false;  ///< sign the second key exchange with another host key
    bool certificate = false;          ///< the host key is in a certificate; set hostKeyNames to the certificate name
    bool shortHybridReply = false;     ///< mlkem768x25519-sha256: a reply with one byte less
    void (*random)(void*, std::size_t) = crypto::randomBytes;
};

/// What a test certificate has. The default is a good host certificate for each host and each time.
struct CertificateOptions
{
    std::uint32_t type = 2;  ///< 2: a host certificate
    std::vector<std::string> principals;
    std::uint64_t validAfter = 0, validBefore = ~std::uint64_t(0);
    std::string criticalOption;  ///< the name of one critical option
    bool badSignature = false;
};

inline ByteVector ed25519Blob(const std::uint8_t* publicKey)
{
    std::uint8_t buffer[64];
    sshx::Writer writer(buffer, sizeof buffer);
    writer.string("ssh-ed25519");
    writer.string(publicKey, 32);
    return ByteVector(buffer, buffer + writer.size());
}

/// An OpenSSH certificate for the Ed25519 key `publicKey`, with the signature of `authority`.
inline ByteVector makeCertificate(const std::uint8_t* publicKey, const crypto::Ed25519Key& authority,
                                  const CertificateOptions& options = {})
{
    std::uint8_t buffer[2048], inner[512];
    sshx::Writer writer(buffer, sizeof buffer);
    writer.string("ssh-ed25519-cert-v01@openssh.com");
    writer.string("a nonce of the test certificate.");
    writer.string(publicKey, 32);
    writer.u64(7);  // the serial number
    writer.u32(options.type);
    writer.string("test certificate");
    sshx::Writer names(inner, sizeof inner);
    for (const std::string& name : options.principals)
        names.string(name);
    writer.string(inner, names.size());
    writer.u64(options.validAfter);
    writer.u64(options.validBefore);
    sshx::Writer critical(inner, sizeof inner);
    if (!options.criticalOption.empty()) {
        critical.string(options.criticalOption);
        critical.string("");
    }
    writer.string(inner, critical.size());
    writer.string("");  // extensions
    writer.string("");  // reserved
    const ByteVector authorityBlob = ed25519Blob(authority.publicKey());
    writer.string(authorityBlob.data(), authorityBlob.size());
    std::uint8_t signature[64];
    authority.sign(signature, buffer, writer.size());
    if (options.badSignature)
        signature[20] ^= 1;
    sshx::Writer signatureBlob(inner, sizeof inner);
    signatureBlob.string("ssh-ed25519");
    signatureBlob.string(signature, sizeof signature);
    writer.string(inner, signatureBlob.size());
    return ByteVector(buffer, buffer + writer.size());
}

class FakeServer
{
public:
    explicit FakeServer(const ServerOptions& options = {}) : options_(options)
    {
        std::uint8_t seed[32];
        std::memset(seed, 0x42, sizeof seed);
        hostKey_.emplace(seed);
        const std::string hello = options_.banner + options_.version + "\r\n";
        out.insert(out.end(), hello.begin(), hello.end());
        if (options_.ignoreBeforeKexInit)
            send({sshx::kMsgIgnore, 0, 0, 0, 0});
        sendKexInit();
    }

    ByteVector out;                    ///< the bytes for the client; the test takes them and clears
    std::vector<ByteVector> received;  ///< the payloads of the client that are not of the key exchange
    ByteVector sessionId;
    std::string clientVersion, clientKexNames, clientHostKeyNames;  ///< the names are of the last KEXINIT
    unsigned keyExchanges = 0;
    bool failed = false;  ///< the bytes of the client were not a good packet

    /// The public key blob of the host key, or the certificate with it.
    ByteVector hostKeyBlob() const
    {
        if (options_.certificate)
            return makeCertificate(hostKey_->publicKey(), authority(), certificateOptions);
        return ed25519Blob(hostKey_->publicKey());
    }

    CertificateOptions certificateOptions;  ///< for ServerOptions::certificate; set it before the first pump

    /// The key that signs the certificate.
    static crypto::Ed25519Key authority()
    {
        std::uint8_t seed[32];
        std::memset(seed, 0x44, sizeof seed);
        return crypto::Ed25519Key(seed);
    }

    void receive(const std::uint8_t* data, std::size_t size)
    {
        in_.insert(in_.end(), data, data + size);
        if (clientVersion.empty()) {
            const auto newline = std::find(in_.begin(), in_.end(), std::uint8_t('\n'));
            if (newline == in_.end())
                return;
            clientVersion.assign(in_.begin(), newline);
            if (!clientVersion.empty() && clientVersion.back() == '\r')
                clientVersion.pop_back();
            in_.erase(in_.begin(), newline + 1);
        }
        ByteVector payload;
        while (!failed && readPacket(payload))
            handle(payload);
    }

    /// Sends one packet with `payload`, with the keys of this moment.
    void send(const ByteVector& payload)
    {
        const bool encrypted = sendCipher_.active();
        const std::size_t block = sendCipher_.gcm ? 16 : 8;
        std::size_t padding = block - ((encrypted ? 1 : 5) + payload.size()) % block;
        if (padding < 4)
            padding += block;
        const std::size_t packetLength = 1 + payload.size() + padding;
        ByteVector packet(4 + packetLength + (encrypted ? 16 : 0));
        packet[0] = std::uint8_t(packetLength >> 24);
        packet[1] = std::uint8_t(packetLength >> 16);
        packet[2] = std::uint8_t(packetLength >> 8);
        packet[3] = std::uint8_t(packetLength);
        packet[4] = std::uint8_t(padding);
        std::copy(payload.begin(), payload.end(), packet.begin() + 5);
        if (sendCipher_.chacha) {
            sendCipher_.chacha->seal(packet.data(), packet.data(), 4 + packetLength, sendSequence_);
        } else if (sendCipher_.gcm) {
            sendCipher_.gcm->seal(packet.data() + 4, packet.data() + 4 + packetLength, sendCipher_.nonce, packet.data(), 4,
                                  packet.data() + 4, packetLength);
            sendCipher_.nextNonce();
        }
        ++sendSequence_;
        lastPacketAt = out.size();
        out.insert(out.end(), packet.begin(), packet.end());
    }
    std::size_t lastPacketAt = 0;  ///< where the last packet starts in `out`

    /// Starts a key exchange from the server.
    void rekey() { sendKexInit(); }

private:
    struct Cipher
    {
        std::optional<crypto::SshChaChaPoly> chacha;
        std::optional<crypto::AesGcm> gcm;
        std::uint8_t nonce[12];
        bool active() const { return chacha.has_value() || gcm.has_value(); }
        void set(const std::string& name, const std::uint8_t* key, const std::uint8_t* iv)
        {
            chacha.reset();
            gcm.reset();
            if (name == "chacha20-poly1305@openssh.com")
                chacha.emplace(key);
            else
                gcm.emplace(key, name.compare(0, 6, "aes256") == 0 ? 32 : 16);
            std::memcpy(nonce, iv, sizeof nonce);
        }
        void nextNonce()
        {
            for (int i = 11; i >= 4 && ++nonce[i] == 0; --i) {
            }
        }
    };

    bool strict() const { return strict_; }

    void sendKexInit()
    {
        std::uint8_t buffer[1024];
        sshx::Writer writer(buffer, sizeof buffer);
        writer.byte(sshx::kMsgKexInit);
        std::uint8_t cookie[16];
        options_.random(cookie, sizeof cookie);
        writer.raw(cookie, sizeof cookie);
        writer.string(options_.kexNames);
        writer.string(options_.hostKeyNames);
        writer.string(options_.cipherNames);
        writer.string(options_.cipherNames);
        writer.string("hmac-sha2-256");
        writer.string("hmac-sha2-256");
        writer.string(options_.compressionNames);
        writer.string(options_.compressionNames);
        writer.string("");
        writer.string("");
        writer.boolean(false);
        writer.u32(0);
        kexInit_.assign(buffer, buffer + writer.size());
        kexInitSent_ = true;
        send(kexInit_);
    }

    bool readPacket(ByteVector& payload)
    {
        if (in_.size() < 4)
            return false;
        const bool encrypted = receiveCipher_.active();
        std::uint8_t length[4];
        if (receiveCipher_.chacha)
            receiveCipher_.chacha->cryptLength(length, in_.data(), receiveSequence_);
        else
            std::memcpy(length, in_.data(), 4);
        const std::size_t packetLength = (std::size_t(length[0]) << 24) | (std::size_t(length[1]) << 16) | (std::size_t(length[2]) << 8) | length[3];
        if (packetLength > sshx::kMaxPacket || packetLength < 8) {
            failed = true;
            return false;
        }
        const std::size_t total = 4 + packetLength + (encrypted ? 16 : 0);
        if (in_.size() < total)
            return false;
        bool opened = true;
        if (receiveCipher_.chacha) {
            opened = receiveCipher_.chacha->open(in_.data(), in_.data(), 4 + packetLength, receiveSequence_);
        } else if (receiveCipher_.gcm) {
            opened = packetLength % 16 == 0 &&
                     receiveCipher_.gcm->open(in_.data() + 4, receiveCipher_.nonce, in_.data(), 4, in_.data() + 4, packetLength,
                                              in_.data() + 4 + packetLength);
            receiveCipher_.nextNonce();
        }
        if (!opened) {
            failed = true;
            return false;
        }
        ++receiveSequence_;
        const std::size_t padding = in_[4];
        if (padding + 1 >= packetLength) {
            failed = true;
            return false;
        }
        payload.assign(in_.begin() + 5, in_.begin() + 4 + std::ptrdiff_t(packetLength - padding));
        in_.erase(in_.begin(), in_.begin() + std::ptrdiff_t(total));
        return true;
    }

    static void hashString(hash::Sha256& digest, const void* data, std::size_t size)
    {
        const std::uint8_t length[4] = {std::uint8_t(size >> 24), std::uint8_t(size >> 16), std::uint8_t(size >> 8), std::uint8_t(size)};
        digest.update(length, 4);
        digest.update(data, size);
    }

    void deriveKey(std::uint8_t* out64, char letter, const ByteVector& k, const std::uint8_t* h)
    {
        hash::Sha256 first, second;
        first.update(k.data(), k.size());
        first.update(h, 32);
        first.update(&letter, 1);
        first.update(sessionId.data(), sessionId.size());
        first.finish(out64);
        second.update(k.data(), k.size());
        second.update(h, 32);
        second.update(out64, 32);
        second.finish(out64 + 32);
    }

    void handle(const ByteVector& payload)
    {
        switch (payload[0]) {
            case sshx::kMsgKexInit: {
                clientKexInit_ = payload;
                sshx::Reader reader(payload.data() + 17, payload.size() - 17);
                clientKexNames = std::string(reader.string().text());
                clientHostKeyNames = std::string(reader.string().text());
                cipherIn_ = std::string(sshx::chooseName(reader.string().text(), options_.cipherNames));
                cipherOut_ = std::string(sshx::chooseName(reader.string().text(), options_.cipherNames));
                if (keyExchanges == 0)  // only the first KEXINIT of each side decides strict KEX
                    strict_ = sshx::nameListHas(clientKexNames, "kex-strict-c-v00@openssh.com") &&
                              sshx::nameListHas(options_.kexNames, "kex-strict-s-v00@openssh.com");
                if (!kexInitSent_)
                    sendKexInit();  // the client started this key exchange
                if (options_.ignoreDuringKex)
                    send({sshx::kMsgIgnore, 0, 0, 0, 0});
                break;
            }
            case sshx::kMsgKexEcdhInit: {
                if (options_.secondKexInit) {
                    sendKexInit();
                    break;
                }
                // The hybrid key exchange when it is the first name of the client that the server has.
                const bool hybrid = sshx::chooseName(clientKexNames, options_.kexNames) == "mlkem768x25519-sha256";
                sshx::Reader reader(payload.data() + 1, payload.size() - 1);
                const sshx::Bytes clientInit = reader.string();
                if (!reader.done() || clientInit.size != (hybrid ? crypto::kMlkem768PublicBytes + 32 : 32)) {
                    failed = true;
                    break;
                }
                const sshx::Bytes clientPublic{clientInit.data + clientInit.size - 32, 32};
                std::uint8_t ephemeral[32], serverPublic[32], shared[32], h[32], signature[64];
                options_.random(ephemeral, sizeof ephemeral);
                crypto::x25519Public(serverPublic, ephemeral);
                crypto::x25519(shared, ephemeral, clientPublic.data);
                if (options_.lowOrderPoint)
                    std::memset(serverPublic, 0, sizeof serverPublic);
                std::uint8_t encoded[40];
                sshx::Writer k(encoded, sizeof encoded);
                ByteVector reply;  // the ML-KEM ciphertext in the hybrid key exchange, then the X25519 value
                if (hybrid) {
                    std::uint8_t message[32], quantum[32], both[32];
                    options_.random(message, sizeof message);
                    reply.resize(crypto::kMlkem768CipherBytes);
                    if (!crypto::mlkem768EncapsulateWith(reply.data(), quantum, clientInit.data, message)) {
                        failed = true;
                        break;
                    }
                    hash::Sha256 combine;
                    combine.update(quantum, sizeof quantum);
                    combine.update(shared, sizeof shared);
                    combine.finish(both);
                    k.string(both, sizeof both);
                } else {
                    k.mpint(shared, 32);
                }
                reply.insert(reply.end(), serverPublic, serverPublic + 32);
                const ByteVector kBytes(encoded, encoded + k.size());

                if (keyExchanges > 0 && options_.otherHostKeyOnRekey) {
                    std::uint8_t seed[32];
                    std::memset(seed, 0x43, sizeof seed);
                    hostKey_.emplace(seed);
                }
                const ByteVector blob = hostKeyBlob();
                hash::Sha256 digest;
                hashString(digest, clientVersion.data(), clientVersion.size());
                hashString(digest, options_.version.data(), options_.version.size());
                hashString(digest, clientKexInit_.data(), clientKexInit_.size());
                hashString(digest, kexInit_.data(), kexInit_.size());
                hashString(digest, blob.data(), blob.size());
                hashString(digest, clientInit.data, clientInit.size);
                hashString(digest, reply.data(), reply.size());
                digest.update(kBytes.data(), kBytes.size());
                digest.finish(h);
                hostKey_->sign(signature, h, 32);
                if (options_.badSignature)
                    signature[10] ^= 4;
                if (sessionId.empty())
                    sessionId.assign(h, h + 32);

                std::uint8_t buffer[4096], signatureBlob[128];
                sshx::Writer sig(signatureBlob, sizeof signatureBlob);
                sig.string("ssh-ed25519");
                sig.string(signature, 64);
                sshx::Writer writer(buffer, sizeof buffer);
                writer.byte(sshx::kMsgKexEcdhReply);
                writer.string(blob.data(), blob.size());
                writer.string(reply.data(), reply.size() - (options_.shortHybridReply ? 1 : 0));
                writer.string(sig.data(), sig.size());
                send(ByteVector(buffer, buffer + writer.size()));

                std::uint8_t sendKey[64], sendIv[64];
                deriveKey(sendKey, 'D', kBytes, h);
                deriveKey(sendIv, 'B', kBytes, h);
                deriveKey(receiveKey_, 'C', kBytes, h);
                deriveKey(receiveIv_, 'A', kBytes, h);
                send({sshx::kMsgNewKeys});
                sendCipher_.set(cipherOut_, sendKey, sendIv);
                if (strict())
                    sendSequence_ = 0;
                if (keyExchanges == 0 && options_.extInfo) {
                    sshx::Writer info(buffer, sizeof buffer);
                    info.byte(sshx::kMsgExtInfo);
                    info.u32(1);
                    info.string("server-sig-algs");
                    info.string("ssh-ed25519,rsa-sha2-256,rsa-sha2-512");
                    send(ByteVector(buffer, buffer + info.size()));
                }
                break;
            }
            case sshx::kMsgNewKeys:
                receiveCipher_.set(cipherIn_, receiveKey_, receiveIv_);
                if (strict())
                    receiveSequence_ = 0;
                ++keyExchanges;
                kexInitSent_ = false;
                break;
            default: received.push_back(payload); break;
        }
    }

    ServerOptions options_;
    std::optional<crypto::Ed25519Key> hostKey_;
    Cipher sendCipher_, receiveCipher_;
    std::string cipherIn_, cipherOut_;
    std::uint32_t sendSequence_ = 0, receiveSequence_ = 0;
    ByteVector in_, kexInit_, clientKexInit_;
    std::uint8_t receiveKey_[64], receiveIv_[64];
    bool kexInitSent_ = false, strict_ = false;
};

/// A client transport and a fake server, and the bytes between them.
struct Link
{
    struct Seen
    {
        sshx::Event::Type type;
        ByteVector data;
        std::string text;
        std::uint32_t code;
    };

    explicit Link(const ServerOptions& options = {}, const sshx::TransportConfig& config = {}) : client(config), server(options) {}

    sshx::Transport client;
    FakeServer server;
    std::vector<Seen> events;
    bool acceptHostKey = true;
    std::size_t chunk = std::size_t(-1);  ///< the most bytes that the client gets in one receive call

    void drain()
    {
        for (;;) {
            const sshx::Event event = client.next();
            if (event.type == sshx::Event::Type::None)
                return;
            events.push_back({event.type, ByteVector(event.data.data, event.data.data + event.data.size), std::string(event.text), event.code});
            if (event.type == sshx::Event::Type::HostKey && acceptHostKey)
                client.acceptHostKey();
        }
    }

    /// Moves bytes in the two directions until no side has more.
    void pump()
    {
        for (int round = 0; round < 10000; ++round) {
            bool moved = false;
            const sshx::Bytes toServer = client.output();
            if (toServer.size) {
                server.receive(toServer.data, toServer.size);
                client.consumeOutput(toServer.size);
                moved = true;
            }
            if (!server.out.empty()) {
                const ByteVector toClient = std::move(server.out);
                server.out.clear();
                for (std::size_t at = 0; at < toClient.size();) {
                    const std::size_t count = std::min(chunk, toClient.size() - at);
                    at += client.receive(toClient.data() + at, count);
                    drain();
                }
                moved = true;
            }
            drain();
            if (!moved)
                return;
        }
    }

    bool saw(sshx::Event::Type type) const
    {
        for (const Seen& seen : events)
            if (seen.type == type)
                return true;
        return false;
    }
    const Seen* last(sshx::Event::Type type) const
    {
        for (std::size_t i = events.size(); i-- > 0;)
            if (events[i].type == type)
                return &events[i];
        return nullptr;
    }
};

}  // namespace sshx_test
