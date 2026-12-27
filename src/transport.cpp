// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

#include "sshx/transport.hpp"

#include <cstring>

#include "crypt/random.hpp"
#include "crypt/x25519.hpp"
#include "sshx/host_key.hpp"

namespace sshx {

namespace {

constexpr std::size_t kTagBytes = 16;
constexpr std::size_t kInCapacity = 4 + kMaxPacket + kTagBytes;
constexpr std::size_t kOutCapacity = 1024 * 1024;
constexpr std::size_t kOutReserve = 4096;  ///< output space that send() leaves for the packets of the transport
constexpr std::size_t kMaxBanner = 8192;   ///< the most bytes before and in the version line of the server
constexpr std::uint64_t kRekeyBytes = std::uint64_t(1) << 30;

// The algorithms, the preferred one first.
constexpr std::string_view kHybridKexName = "mlkem768x25519-sha256";
constexpr std::string_view kKexNames = "mlkem768x25519-sha256,curve25519-sha256,curve25519-sha256@libssh.org";
constexpr std::string_view kFirstKexExtra = ",ext-info-c,kex-strict-c-v00@openssh.com";
constexpr std::string_view kStrictServer = "kex-strict-s-v00@openssh.com";
constexpr std::string_view kFirstKexExtraServer = ",kex-strict-s-v00@openssh.com";
constexpr std::string_view kStrictClient = "kex-strict-c-v00@openssh.com";
constexpr std::string_view kEd25519Name = "ssh-ed25519";
constexpr std::string_view kChaChaName = "chacha20-poly1305@openssh.com";
constexpr std::string_view kGcmNames = "aes256-gcm@openssh.com,aes128-gcm@openssh.com";
// The cipher authenticates, so no MAC is used. The list is not empty because some servers refuse an empty list.
constexpr std::string_view kMacNames = "hmac-sha2-256,hmac-sha2-512";

std::uint32_t loadBe32(const std::uint8_t* p) noexcept
{
    return (std::uint32_t(p[0]) << 24) | (std::uint32_t(p[1]) << 16) | (std::uint32_t(p[2]) << 8) | p[3];
}

void storeBe32(std::uint8_t* p, std::uint32_t v) noexcept
{
    p[0] = std::uint8_t(v >> 24);
    p[1] = std::uint8_t(v >> 16);
    p[2] = std::uint8_t(v >> 8);
    p[3] = std::uint8_t(v);
}

/// Adds a string (its length, then its bytes) to the exchange hash.
void hashString(hash::Sha256& digest, const void* data, std::size_t size) noexcept
{
    std::uint8_t length[4];
    storeBe32(length, std::uint32_t(size));
    digest.update(length, 4);
    digest.update(data, size);
}

std::string_view firstName(std::string_view list) noexcept { return list.substr(0, list.find(',')); }

/// Writes to `out` the names of `wanted` that `supported` has, in the sequence of `wanted`. With no such name, or
/// with a list that has no space in `out`, it writes `fallback`. Returns the size.
std::size_t filterNames(char* out, std::size_t capacity, std::string_view wanted, std::string_view supported,
                        std::string_view fallback) noexcept
{
    std::size_t size = 0;
    while (!wanted.empty()) {
        const std::size_t comma = wanted.find(',');
        const std::string_view name = wanted.substr(0, comma);
        if (nameListHas(supported, name) && !nameListHas({out, size}, name)) {
            if (size + 1 + name.size() > capacity) {
                size = 0;
                break;
            }
            if (size)
                out[size++] = ',';
            std::memcpy(out + size, name.data(), name.size());
            size += name.size();
        }
        if (comma == std::string_view::npos)
            break;
        wanted.remove_prefix(comma + 1);
    }
    if (size == 0) {
        std::memcpy(out, fallback.data(), fallback.size());
        size = fallback.size();
    }
    return size;
}

}  // namespace

Transport::Transport(const TransportConfig& config)
    : config_(config), in_(new std::uint8_t[kInCapacity]), out_(new std::uint8_t[kOutCapacity])
{
    if (config_.version.size() > 253)
        config_.version = {};
    std::memcpy(out_.get(), version().data(), version().size());
    outEnd_ = version().size();
    out_[outEnd_++] = '\r';
    out_[outEnd_++] = '\n';
    char ciphers[128];
    std::size_t size = kChaChaName.size();
    std::memcpy(ciphers, kChaChaName.data(), size);
    if (crypto::aesAvailable()) {
        ciphers[size++] = ',';
        std::memcpy(ciphers + size, kGcmNames.data(), kGcmNames.size());
        size += kGcmNames.size();
    }
    cipherNamesSize_ = filterNames(cipherNames_, sizeof cipherNames_, config_.ciphers, {ciphers, size}, {ciphers, size});
    kexNamesSize_ = filterNames(kexNames_, sizeof kexNames_, config_.kexAlgorithms, kKexNames, kKexNames);
    // The names of the owner can have certificate algorithms. With no name the offer has none.
    char supported[512];
    Writer all(reinterpret_cast<std::uint8_t*>(supported), sizeof supported);
    all.raw(kHostCertificateAlgorithms.data(), kHostCertificateAlgorithms.size());
    all.byte(',');
    all.raw(kHostKeyAlgorithms.data(), kHostKeyAlgorithms.size());
    // A server has one host key.
    hostKeyNamesSize_ = config_.hostKey ? filterNames(hostKeyNames_, sizeof hostKeyNames_, {}, {}, kEd25519Name)
                                        : filterNames(hostKeyNames_, sizeof hostKeyNames_, config_.hostKeyAlgorithms,
                                                      {supported, all.size()}, kHostKeyAlgorithms);
    sendKexInit();
    kex_ = Kex::SentInit;
}

Transport::~Transport()
{
    crypto::secureClear(ephemeralPrivate_, sizeof ephemeralPrivate_);
    crypto::secureClear(mlkemSecret_, sizeof mlkemSecret_);
    crypto::secureClear(exchangeHash_, sizeof exchangeHash_);
    crypto::secureClear(sharedSecret_, sizeof sharedSecret_);
    crypto::secureClear(newSendKey_, sizeof newSendKey_);
    crypto::secureClear(newReceiveKey_, sizeof newReceiveKey_);
    crypto::secureClear(sendCipher_.nonce, sizeof sendCipher_.nonce);
    crypto::secureClear(receiveCipher_.nonce, sizeof receiveCipher_.nonce);
    crypto::secureClear(in_.get(), kInCapacity);
    crypto::secureClear(out_.get(), kOutCapacity);
}

void Transport::PacketCipher::set(std::string_view name, const std::uint8_t* key, const std::uint8_t* iv) noexcept
{
    chacha.reset();
    gcm.reset();
    if (name == kChaChaName)
        chacha.emplace(key);
    else
        gcm.emplace(key, name.substr(0, 6) == "aes256" ? 32 : 16);
    std::memcpy(nonce, iv, sizeof nonce);
}

/// Adds 1 to the counter of 8 bytes in the nonce (RFC 5647, section 7.1).
void Transport::PacketCipher::nextNonce() noexcept
{
    for (int i = 11; i >= 4 && ++nonce[i] == 0; --i) {
    }
}

/// The host key algorithms of this KEXINIT. A rekey offers only the algorithm of the first key exchange: the
/// server must show the same host key.
std::string_view Transport::offeredHostKeys() const noexcept
{
    return ready_ ? hostKeyName_ : std::string_view(hostKeyNames_, hostKeyNamesSize_);
}

void Transport::random(void* out, std::size_t size) noexcept
{
    if (config_.random)
        config_.random(out, size);
    else
        crypto::randomBytes(out, size);
}

// ---- input --------------------------------------------------------------------------------------------------------

std::size_t Transport::receive(const std::uint8_t* data, std::size_t size) noexcept
{
    if (ended_)
        return size;
    if (inBegin_ == inEnd_) {
        inBegin_ = inEnd_ = 0;
    } else if (inBegin_ && kInCapacity - inEnd_ < size) {
        std::memmove(in_.get(), in_.get() + inBegin_, inEnd_ - inBegin_);
        inEnd_ -= inBegin_;
        inBegin_ = 0;
    }
    const std::size_t count = size < kInCapacity - inEnd_ ? size : kInCapacity - inEnd_;
    if (count)
        std::memcpy(in_.get() + inEnd_, data, count);
    inEnd_ += count;
    return count;
}

Event Transport::next() noexcept
{
    for (;;) {
        if (ended_)
            return {};
        if (outputOverflow_)
            return fail(Disconnect::ProtocolError, "the output has no space for a packet of the transport");
        if (writablePending_) {
            writablePending_ = false;
            Event event;
            event.type = Event::Type::Writable;
            return event;
        }
        if (ready_ && kex_ == Kex::None && (sentBytes_ > kRekeyBytes || receivedBytes_ > kRekeyBytes))
            rekey();

        Event event;
        if (!versionReceived_) {
            if (!readVersion(event))
                return event;
            continue;
        }
        if (kex_ == Kex::WaitHostKey)
            return {};
        Bytes payload;
        const Read read = readPacket(payload, event);
        if (read == Read::NeedMore)
            return {};
        if (read == Read::Bad || handlePacket(payload, event))
            return event;
    }
}

Event Transport::fail(Disconnect reason, std::string_view text) noexcept
{
    writeDisconnect(reason, text);
    ended_ = true;
    Event event;
    event.type = Event::Type::Failed;
    event.text = text;
    event.code = std::uint32_t(reason);
    return event;
}

/// True when the version line is read. False with no event: more bytes are necessary. False with an event: failure.
bool Transport::readVersion(Event& event) noexcept
{
    for (;;) {
        const std::uint8_t* line = in_.get() + inBegin_;
        const std::size_t have = inEnd_ - inBegin_;
        const auto* newline = have ? static_cast<const std::uint8_t*>(std::memchr(line, '\n', have)) : nullptr;
        if (!newline) {
            if (bannerBytes_ + have >= kMaxBanner)
                event = fail(Disconnect::ProtocolError, "no version line from the server");
            return false;
        }
        std::size_t length = std::size_t(newline - line);
        const std::size_t consumed = length + 1;
        if (length && line[length - 1] == '\r')
            --length;
        inBegin_ += consumed;
        bannerBytes_ += consumed;
        if (length < 4 || std::memcmp(line, "SSH-", 4) != 0) {
            if (config_.hostKey) {  // only a server can send such lines
                event = fail(Disconnect::ProtocolError, "no version line from the client");
                return false;
            }
            // A line before the version line (RFC 4253, section 4.2). The transport does not show it.
            if (bannerBytes_ >= kMaxBanner) {
                event = fail(Disconnect::ProtocolError, "no version line from the server");
                return false;
            }
            continue;
        }
        const std::string_view version(reinterpret_cast<const char*>(line), length);
        if (length > 253 || (version.substr(0, 8) != "SSH-2.0-" && version.substr(0, 9) != "SSH-1.99-")) {
            event = fail(Disconnect::ProtocolError, "the server does not speak SSH 2.0");
            return false;
        }
        std::memcpy(serverVersion_, line, length);
        serverVersionSize_ = length;
        versionReceived_ = true;
        return true;
    }
}

Transport::Read Transport::readPacket(Bytes& payload, Event& event) noexcept
{
    std::uint8_t* packet = in_.get() + inBegin_;
    const std::size_t have = inEnd_ - inBegin_;
    if (have < 4)
        return Read::NeedMore;
    const bool encrypted = receiveCipher_.active();
    const std::size_t block = receiveCipher_.block();
    if (!lengthKnown_) {
        if (receiveCipher_.chacha) {
            std::uint8_t length[4];
            receiveCipher_.chacha->cryptLength(length, packet, receiveSequence_);
            packetLength_ = loadBe32(length);
        } else {
            packetLength_ = loadBe32(packet);  // AES-GCM does not encrypt the length
        }
        // The length is not authenticated yet: check it before the transport waits for that many bytes. A packet
        // is a multiple of the block; the length field counts in that only when the packet is not encrypted.
        const std::size_t aligned = encrypted ? packetLength_ : packetLength_ + 4;
        if (packetLength_ > kMaxPacket || packetLength_ < (encrypted ? block : 12u) || aligned % block != 0) {
            event = fail(Disconnect::ProtocolError, "bad packet length");
            return Read::Bad;
        }
        lengthKnown_ = true;
    }
    const std::size_t total = 4 + packetLength_ + (encrypted ? kTagBytes : 0);
    if (have < total)
        return Read::NeedMore;
    bool opened = true;
    if (receiveCipher_.chacha) {
        opened = receiveCipher_.chacha->open(packet, packet, 4 + packetLength_, receiveSequence_);
    } else if (receiveCipher_.gcm) {
        opened = receiveCipher_.gcm->open(packet + 4, receiveCipher_.nonce, packet, 4, packet + 4, packetLength_,
                                          packet + 4 + packetLength_);
        receiveCipher_.nextNonce();
    }
    if (!opened) {
        event = fail(Disconnect::MacError, "bad packet tag");
        return Read::Bad;
    }
    const std::size_t padding = packet[4];
    if (padding < 4 || padding + 2 > packetLength_) {
        event = fail(Disconnect::ProtocolError, "bad packet padding");
        return Read::Bad;
    }
    payload = {packet + 5, packetLength_ - padding - 1};
    inBegin_ += total;
    lengthKnown_ = false;
    lastSequence_ = receiveSequence_++;
    receivedBytes_ += total;
    return Read::Ok;
}

/// True when `event` is an event for the owner. False when the transport handled the packet by itself.
bool Transport::handlePacket(Bytes payload, Event& event) noexcept
{
    const std::uint8_t type = payload.data[0];
    if (type == kMsgDisconnect) {
        Reader reader(payload.data + 1, payload.size - 1);
        event.type = Event::Type::Disconnected;
        event.code = reader.u32();
        event.text = reader.string().text();
        ended_ = true;
        return true;
    }
    if ((kex_ == Kex::WaitReply || kex_ == Kex::WaitInit) && ignoreNextKex_ && type >= 30 && type <= 49) {
        ignoreNextKex_ = false;  // the wrong guess of the peer (RFC 4253, section 7)
        return false;
    }
    switch (type) {
        case kMsgKexInit: return onKexInit(payload, event);
        case kMsgKexEcdhInit:
            if (config_.hostKey)
                return onKexEcdhInit(payload, event);
            break;
        case kMsgKexEcdhReply: return onKexReply(payload, event);
        case kMsgNewKeys: return onNewKeys(payload, event);
        case kMsgIgnore:
        case kMsgDebug:
        case kMsgUnimplemented:
            if (!ready_ && strict_) {
                event = fail(Disconnect::ProtocolError, "strict KEX: a message that is not of the key exchange");
                return true;
            }
            anyPacketReceived_ = true;
            return false;
        default: break;
    }
    if (!ready_) {
        event = fail(Disconnect::ProtocolError, "a message before the end of the first key exchange");
        return true;
    }
    if (type == kMsgExtInfo)
        return onExtInfo(payload, event);
    if ((type >= 8 && type <= 19) || (type >= 22 && type <= 49)) {
        std::uint8_t reply[5] = {kMsgUnimplemented};
        storeBe32(reply + 1, lastSequence_);
        if (!writePacket({reply, sizeof reply}, {}))
            outputOverflow_ = true;
        return false;
    }
    event.type = Event::Type::Packet;
    event.data = payload;
    return true;
}

// ---- the key exchange -----------------------------------------------------------------------------------------------

void Transport::sendKexInit() noexcept
{
    std::uint8_t cookie[16];
    random(cookie, sizeof cookie);
    // Only the first KEXINIT has the names that ask for the extensions and for strict KEX.
    const std::string_view extra = ready_ ? std::string_view() : config_.hostKey ? kFirstKexExtraServer : kFirstKexExtra;
    Writer writer(kexInit_, sizeof kexInit_);
    writer.byte(kMsgKexInit);
    writer.raw(cookie, sizeof cookie);
    writer.u32(std::uint32_t(kexNamesSize_ + extra.size()));
    writer.raw(kexNames_, kexNamesSize_);
    writer.raw(extra.data(), extra.size());
    const std::string_view ciphers(cipherNames_, cipherNamesSize_);
    writer.string(offeredHostKeys());
    writer.string(ciphers);  // client to server
    writer.string(ciphers);  // server to client
    writer.string(kMacNames);
    writer.string(kMacNames);
    writer.string("none");  // compression
    writer.string("none");
    writer.string("");  // languages
    writer.string("");
    writer.boolean(false);  // no guessed packet follows
    writer.u32(0);
    kexInitSize_ = writer.size();
    if (!writePacket(writer.bytes(), {}))
        outputOverflow_ = true;
}

bool Transport::onKexInit(Bytes payload, Event& event) noexcept
{
    if (kex_ != Kex::None && kex_ != Kex::SentInit) {
        event = fail(Disconnect::ProtocolError, "a second KEXINIT in one key exchange");
        return true;
    }
    Reader reader(payload);
    reader.byte();
    reader.bytes(16);  // the cookie
    const std::string_view kex = reader.string().text(), hostKey = reader.string().text();
    const std::string_view cipherOut = reader.string().text(), cipherIn = reader.string().text();
    reader.string();  // the MAC lists: not used, each cipher authenticates
    reader.string();
    const std::string_view compressionOut = reader.string().text(), compressionIn = reader.string().text();
    reader.string();  // languages
    reader.string();
    const bool guessFollows = reader.boolean();
    reader.u32();
    if (!reader.done()) {
        event = fail(Disconnect::ProtocolError, "bad KEXINIT");
        return true;
    }
    if (!ready_) {
        strict_ = nameListHas(kex, config_.hostKey ? kStrictClient : kStrictServer);
        if (strict_ && anyPacketReceived_) {
            event = fail(Disconnect::ProtocolError, "strict KEX: KEXINIT was not the first packet");
            return true;
        }
    }
    anyPacketReceived_ = true;

    const std::string_view ourHostKeys = offeredHostKeys(), ourCiphers(cipherNames_, cipherNamesSize_);
    const std::string_view ourKex(kexNames_, kexNamesSize_);
    // The first name of the client that the server has.
    const bool server = config_.hostKey != nullptr;
    const auto choose = [server](std::string_view ours, std::string_view theirs) {
        const std::string_view name = server ? chooseName(theirs, ours) : chooseName(ours, theirs);
        const std::size_t at = ours.find(name);  // the names that stay are ours: the packet goes away
        return name.empty() || !server ? name : ours.substr(at, name.size());
    };
    kexName_ = choose(ourKex, kex);
    hostKeyName_ = choose(ourHostKeys, hostKey);
    cipherName_ = choose(ourCiphers, cipherOut);
    cipherInName_ = choose(ourCiphers, cipherIn);
    const char* missing = kexName_.empty()        ? "no common key exchange algorithm"
                          : hostKeyName_.empty()  ? "no common host key algorithm"
                          : cipherName_.empty()   ? "no common cipher, client to server"
                          : cipherInName_.empty() ? "no common cipher, server to client"
                          : !nameListHas(compressionOut, "none") || !nameListHas(compressionIn, "none")
                              ? "no common compression"
                              : nullptr;
    if (missing) {
        event = fail(Disconnect::KeyExchangeFailed, missing);
        return true;
    }
    if (kex_ == Kex::None)
        sendKexInit();  // the server started this key exchange

    // The exchange hash starts with the two version lines and the two KEXINIT payloads (RFC 5656, section 4).
    exchange_ = hash::Sha256();
    const Bytes ourVersion = bytesOf(version()), theirVersion{reinterpret_cast<const std::uint8_t*>(serverVersion_), serverVersionSize_};
    const Bytes ourInit{kexInit_, kexInitSize_};
    for (const Bytes part : {server ? theirVersion : ourVersion, server ? ourVersion : theirVersion, server ? payload : ourInit,
                             server ? ourInit : payload})
        hashString(exchange_, part.data, part.size);

    ignoreNextKex_ = guessFollows && (firstName(kex) != firstName(ourKex) || firstName(hostKey) != firstName(ourHostKeys));
    if (server) {
        kex_ = Kex::WaitInit;
        return false;
    }
    return startKex(event);
}

/// The first message of the key exchange itself, from the client.
bool Transport::startKex(Event& event) noexcept
{
    random(ephemeralPrivate_, sizeof ephemeralPrivate_);
    crypto::x25519Public(ephemeralPublic_, ephemeralPrivate_);
    std::uint8_t message[1 + 4 + crypto::kMlkem768PublicBytes + 32];
    Writer writer(message, sizeof message);
    writer.byte(kMsgKexEcdhInit);  // KEX_HYBRID_INIT has the same number
    if (kexName_ == kHybridKexName) {
        // C_INIT: the ML-KEM public key of this key exchange, then the X25519 value.
        std::uint8_t seed[crypto::kMlkemSeedBytes], publicKey[crypto::kMlkem768PublicBytes];
        random(seed, sizeof seed);
        const bool made = crypto::mlkem768KeyFromSeed(publicKey, mlkemSecret_, seed);
        crypto::secureClear(seed, sizeof seed);
        if (!made) {
            event = fail(Disconnect::KeyExchangeFailed, "cannot make the ML-KEM key");
            return true;
        }
        writer.u32(std::uint32_t(sizeof publicKey + sizeof ephemeralPublic_));
        writer.raw(publicKey, sizeof publicKey);
        writer.raw(ephemeralPublic_, sizeof ephemeralPublic_);
    } else {
        writer.string(ephemeralPublic_, sizeof ephemeralPublic_);
    }
    if (!writePacket(writer.bytes(), {}))
        outputOverflow_ = true;
    kex_ = Kex::WaitReply;
    return false;
}

/// K for the hashes. With an ML-KEM secret: SHA-256 of it and the X25519 secret, in the string form. Else the 32 bytes
/// read as a big-endian number, in the mpint form (RFC 8731, section 3.1).
void Transport::combineSecrets(const std::uint8_t* quantum, const std::uint8_t* shared) noexcept
{
    Writer k(sharedSecret_, sizeof sharedSecret_);
    if (quantum) {
        std::uint8_t both[32];
        hash::Sha256 combine;
        combine.update(quantum, crypto::kMlkemSharedBytes);
        combine.update(shared, 32);
        combine.finish(both);
        k.string(both, sizeof both);
        crypto::secureClear(both, sizeof both);
        crypto::secureClear(&combine, sizeof combine);
    } else {
        k.mpint(shared, 32);
    }
    sharedSecretSize_ = k.size();
}

/// A server: the values of the client. The answer has the host key, the values of the server and the signature.
bool Transport::onKexEcdhInit(Bytes payload, Event& event) noexcept
{
    if (kex_ != Kex::WaitInit) {
        event = fail(Disconnect::ProtocolError, "KEX_ECDH_INIT with no key exchange");
        return true;
    }
    const bool hybrid = kexName_ == kHybridKexName;
    Reader reader(payload.data + 1, payload.size - 1);
    const Bytes init = reader.string();
    if (!reader.done() || init.size != (hybrid ? crypto::kMlkem768PublicBytes + 32 : 32)) {
        event = fail(Disconnect::ProtocolError, "bad KEX_ECDH_INIT");
        return true;
    }
    std::uint8_t shared[32], answer[crypto::kMlkem768CipherBytes + 32];
    const std::size_t before = hybrid ? crypto::kMlkem768CipherBytes : 0;
    random(ephemeralPrivate_, sizeof ephemeralPrivate_);
    crypto::x25519Public(answer + before, ephemeralPrivate_);
    bool sharedOk = crypto::x25519(shared, ephemeralPrivate_, init.data + init.size - 32);
    crypto::secureClear(ephemeralPrivate_, sizeof ephemeralPrivate_);
    if (hybrid) {
        std::uint8_t message[32], quantum[crypto::kMlkemSharedBytes];
        random(message, sizeof message);
        sharedOk = crypto::mlkem768EncapsulateWith(answer, quantum, init.data, message) && sharedOk;
        combineSecrets(quantum, shared);
        crypto::secureClear(message, sizeof message);
        crypto::secureClear(quantum, sizeof quantum);
    } else {
        combineSecrets(nullptr, shared);
    }
    crypto::secureClear(shared, sizeof shared);
    if (!sharedOk) {
        event = fail(Disconnect::KeyExchangeFailed, "the public value of the client is not good");
        return true;
    }
    std::uint8_t blobBytes[64];
    Writer blob(blobBytes, sizeof blobBytes);
    blob.string(kEd25519Name);
    blob.string(config_.hostKey->publicKey(), 32);
    hashString(exchange_, blob.data(), blob.size());
    hashString(exchange_, init.data, init.size);
    hashString(exchange_, answer, before + 32);
    exchange_.update(sharedSecret_, sharedSecretSize_);
    exchange_.finish(exchangeHash_);

    std::uint8_t signature[64], signed_[96], message[sizeof answer + 256];
    config_.hostKey->sign(signature, exchangeHash_, sizeof exchangeHash_);
    Writer signatureBlob(signed_, sizeof signed_);
    signatureBlob.string(kEd25519Name);
    signatureBlob.string(signature, sizeof signature);
    Writer writer(message, sizeof message);
    writer.byte(kMsgKexEcdhReply);
    writer.string(blob.bytes());
    writer.string(answer, before + 32);
    writer.string(signatureBlob.bytes());
    if (!writePacket(writer.bytes(), {}))
        outputOverflow_ = true;
    finishKex();
    return false;
}

bool Transport::onKexReply(Bytes payload, Event& event) noexcept
{
    if (kex_ != Kex::WaitReply) {
        event = fail(Disconnect::ProtocolError, "KEX_ECDH_REPLY with no key exchange");
        return true;
    }
    // The reply of the server: its X25519 value, and before it the ML-KEM ciphertext in the hybrid key exchange
    // (draft-ietf-sshm-mlkem-hybrid-kex).
    const bool hybrid = kexName_ == kHybridKexName;
    Reader reader(payload.data + 1, payload.size - 1);
    const Bytes hostKey = reader.string(), reply = reader.string(), signature = reader.string();
    if (!reader.done() || reply.size != (hybrid ? crypto::kMlkem768CipherBytes + 32 : 32)) {
        event = fail(Disconnect::ProtocolError, "bad KEX_ECDH_REPLY");
        return true;
    }
    std::uint8_t shared[32];
    bool sharedOk = crypto::x25519(shared, ephemeralPrivate_, reply.data + reply.size - 32);
    crypto::secureClear(ephemeralPrivate_, sizeof ephemeralPrivate_);
    hashString(exchange_, hostKey.data, hostKey.size);
    if (hybrid) {
        std::uint8_t quantum[crypto::kMlkemSharedBytes];
        sharedOk = crypto::mlkem768Decapsulate(quantum, mlkemSecret_, reply.data) && sharedOk;
        combineSecrets(quantum, shared);
        // C_INIT again for the hash: the secret key has a copy of the public key.
        std::uint8_t length[4];
        storeBe32(length, std::uint32_t(crypto::kMlkem768PublicBytes + sizeof ephemeralPublic_));
        exchange_.update(length, sizeof length);
        exchange_.update(mlkemSecret_ + crypto::kMlkem768SecretBytes - 64 - crypto::kMlkem768PublicBytes, crypto::kMlkem768PublicBytes);
        exchange_.update(ephemeralPublic_, sizeof ephemeralPublic_);
        crypto::secureClear(quantum, sizeof quantum);
        crypto::secureClear(mlkemSecret_, sizeof mlkemSecret_);
    } else {
        combineSecrets(nullptr, shared);
        hashString(exchange_, ephemeralPublic_, sizeof ephemeralPublic_);
    }
    crypto::secureClear(shared, sizeof shared);
    if (!sharedOk) {
        event = fail(Disconnect::KeyExchangeFailed, "the shared secret is zero");
        return true;
    }
    hashString(exchange_, reply.data, reply.size);
    exchange_.update(sharedSecret_, sharedSecretSize_);
    exchange_.finish(exchangeHash_);

    // The host key signs the exchange hash.
    if (!verifySignature(hostKeyName_, hostKey, signature, {exchangeHash_, sizeof exchangeHash_})) {
        event = fail(Disconnect::KeyExchangeFailed, "bad host key signature");
        return true;
    }

    std::uint8_t digest[32];
    hash::Sha256 keyDigest;
    keyDigest.update(hostKey.data, hostKey.size);
    keyDigest.finish(digest);
    if (ready_) {
        if (!crypto::equalConstantTime(digest, hostKeyDigest_, sizeof digest)) {
            event = fail(Disconnect::HostKeyNotVerifiable, "the host key changed in a rekey");
            return true;
        }
        finishKex();
        return false;
    }
    std::memcpy(hostKeyDigest_, digest, sizeof digest);
    kex_ = Kex::WaitHostKey;
    event.type = Event::Type::HostKey;
    event.data = hostKey;
    event.text = hostKeyName_;
    return true;
}

void Transport::acceptHostKey() noexcept
{
    if (kex_ == Kex::WaitHostKey && !ended_)
        finishKex();
}

void Transport::rejectHostKey() noexcept
{
    if (kex_ == Kex::WaitHostKey)
        disconnect(Disconnect::HostKeyNotVerifiable, "host key rejected");
}

/// One key of 64 bytes: HASH(K || H || letter || session id), then HASH(K || H || the first 32 bytes)
/// (RFC 4253, section 7.2).
void Transport::deriveKey(std::uint8_t* out, char letter) noexcept
{
    hash::Sha256 first;
    first.update(sharedSecret_, sharedSecretSize_);
    first.update(exchangeHash_, sizeof exchangeHash_);
    first.update(&letter, 1);
    first.update(sessionId_, sizeof sessionId_);
    first.finish(out);
    hash::Sha256 second;
    second.update(sharedSecret_, sharedSecretSize_);
    second.update(exchangeHash_, sizeof exchangeHash_);
    second.update(out, 32);
    second.finish(out + 32);
    crypto::secureClear(&first, sizeof first);
    crypto::secureClear(&second, sizeof second);
}

void Transport::finishKex() noexcept
{
    if (!ready_)
        std::memcpy(sessionId_, exchangeHash_, sizeof sessionId_);
    // A, C: from the client to the server. B, D: the other direction.
    const bool server = config_.hostKey != nullptr;
    deriveKey(newSendKey_, server ? 'D' : 'C');
    deriveKey(newReceiveKey_, server ? 'C' : 'D');
    std::uint8_t iv[64];
    deriveKey(iv, server ? 'B' : 'A');
    std::memcpy(newSendIv_, iv, sizeof newSendIv_);
    deriveKey(iv, server ? 'A' : 'B');
    std::memcpy(newReceiveIv_, iv, sizeof newReceiveIv_);
    crypto::secureClear(iv, sizeof iv);
    const std::uint8_t message = kMsgNewKeys;
    if (!writePacket({&message, 1}, {}))
        outputOverflow_ = true;
    // Each packet after our NEWKEYS has the new key. With strict KEX the sequence number starts again.
    sendCipher_.set(server ? cipherInName_ : cipherName_, newSendKey_, newSendIv_);
    crypto::secureClear(newSendKey_, sizeof newSendKey_);
    if (strict_)
        sendSequence_ = 0;
    sentBytes_ = 0;
    kex_ = Kex::WaitNewKeys;
}

bool Transport::onNewKeys(Bytes payload, Event& event) noexcept
{
    if (kex_ != Kex::WaitNewKeys || payload.size != 1) {
        event = fail(Disconnect::ProtocolError, "NEWKEYS at the wrong time");
        return true;
    }
    receiveCipher_.set(config_.hostKey ? cipherName_ : cipherInName_, newReceiveKey_, newReceiveIv_);
    crypto::secureClear(newReceiveKey_, sizeof newReceiveKey_);
    crypto::secureClear(exchangeHash_, sizeof exchangeHash_);
    crypto::secureClear(sharedSecret_, sizeof sharedSecret_);
    if (strict_)
        receiveSequence_ = 0;
    receivedBytes_ = 0;
    kex_ = Kex::None;
    ++keyExchanges_;
    sendRefused_ = false;
    event.type = ready_ ? Event::Type::Writable : Event::Type::Ready;
    ready_ = true;
    return true;
}

bool Transport::onExtInfo(Bytes payload, Event& event) noexcept
{
    Reader reader(payload.data + 1, payload.size - 1);
    const std::uint32_t count = reader.u32();
    for (std::uint32_t i = 0; i < count && reader.ok(); ++i) {
        const Bytes name = reader.string(), value = reader.string();
        if (reader.ok() && name.equals("server-sig-algs") && value.size <= sizeof serverSigAlgs_) {
            if (value.size)
                std::memcpy(serverSigAlgs_, value.data, value.size);
            serverSigAlgsSize_ = value.size;
        }
    }
    if (!reader.done()) {
        event = fail(Disconnect::ProtocolError, "bad EXT_INFO");
        return true;
    }
    return false;
}

// ---- output -------------------------------------------------------------------------------------------------------

bool Transport::writePacket(Bytes head, Bytes body) noexcept
{
    const std::size_t payload = head.size + body.size;
    const bool encrypted = sendCipher_.active();
    // The packet is a multiple of the block, with 4 padding bytes or more. The length field counts only when the
    // packet is not encrypted.
    const std::size_t block = sendCipher_.block(), unpadded = (encrypted ? 1 : 5) + payload;
    std::size_t padding = block - unpadded % block;
    if (padding < 4)
        padding += block;
    const std::size_t packetLength = 1 + payload + padding;
    const std::size_t total = 4 + packetLength + (encrypted ? kTagBytes : 0);
    if (packetLength > kMaxPacket || kOutCapacity - outEnd_ < total)
        return false;
    std::uint8_t* packet = out_.get() + outEnd_;
    storeBe32(packet, std::uint32_t(packetLength));
    packet[4] = std::uint8_t(padding);
    if (head.size)
        std::memcpy(packet + 5, head.data, head.size);
    if (body.size)
        std::memcpy(packet + 5 + head.size, body.data, body.size);
    random(packet + 5 + payload, padding);
    if (sendCipher_.chacha) {
        sendCipher_.chacha->seal(packet, packet, 4 + packetLength, sendSequence_);
    } else if (sendCipher_.gcm) {
        sendCipher_.gcm->seal(packet + 4, packet + 4 + packetLength, sendCipher_.nonce, packet, 4, packet + 4, packetLength);
        sendCipher_.nextNonce();
    }
    ++sendSequence_;
    outEnd_ += total;
    sentBytes_ += total;
    return true;
}

bool Transport::send(Bytes head, Bytes body) noexcept
{
    const std::size_t payload = head.size + body.size;
    if (ended_ || payload == 0 || payload > kMaxSendPayload)
        return false;
    if (!ready_ || kex_ != Kex::None || kOutCapacity - outEnd_ < payload + 64 + kOutReserve) {
        sendRefused_ = true;
        return false;
    }
    const bool written = writePacket(head, body);
    if (sentBytes_ > kRekeyBytes)
        rekey();
    return written;
}

void Transport::consumeOutput(std::size_t size) noexcept
{
    outBegin_ += size < outEnd_ - outBegin_ ? size : outEnd_ - outBegin_;
    if (outBegin_ == outEnd_) {
        outBegin_ = outEnd_ = 0;
        if (sendRefused_ && ready_ && kex_ == Kex::None) {
            sendRefused_ = false;
            writablePending_ = true;
        }
    }
}

void Transport::writeDisconnect(Disconnect reason, std::string_view text) noexcept
{
    std::uint8_t message[300];
    Writer writer(message, sizeof message);
    writer.byte(kMsgDisconnect);
    writer.u32(std::uint32_t(reason));
    writer.string(text.substr(0, 200));
    writer.string("");  // language
    writePacket(writer.bytes(), {});  // with no space the peer only sees the socket close
}

void Transport::disconnect(Disconnect reason, std::string_view text) noexcept
{
    if (ended_)
        return;
    writeDisconnect(reason, text);
    ended_ = true;
}

void Transport::rekey() noexcept
{
    if (!ready_ || ended_ || kex_ != Kex::None)
        return;
    sendKexInit();
    kex_ = Kex::SentInit;
}

}  // namespace sshx
