// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// The SSH transport (RFC 4253) of a client, or with TransportConfig::hostKey of a server: the version line, binary
// packets, the key exchange, strict KEX, new keys and rekeying. The transport does no I/O. The caller gives it the bytes
// that came from the socket, asks for events, and writes the output bytes to the socket. It has no threads and no locks.
// It allocates its two buffers when it starts, and nothing after that.
//
//   sshx::Transport transport;
//   for (;;) {
//       write transport.output() to the socket, then transport.consumeOutput(written);
//       consumed = transport.receive(bytes from the socket);
//       while ((event = transport.next()).type != sshx::Event::Type::None) { handle the event }
//   }
#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <string_view>

#include "crypt/aes.hpp"
#include "crypt/ed25519.hpp"
#include "crypt/mlkem.hpp"
#include "crypt/chacha.hpp"
#include "hash/digests.hpp"
#include "sshx/wire.hpp"

namespace sshx {

/// The largest packet_length the transport accepts. It refuses a longer packet before it stores or decrypts it.
inline constexpr std::size_t kMaxPacket = 256 * 1024;
/// The largest payload send() takes.
inline constexpr std::size_t kMaxSendPayload = kMaxPacket - 64;

/// The reason codes of SSH_MSG_DISCONNECT (RFC 4253, section 11.1).
enum class Disconnect : std::uint32_t
{
    ProtocolError = 2,
    KeyExchangeFailed = 3,
    MacError = 5,
    ServiceNotAvailable = 7,
    HostKeyNotVerifiable = 9,
    ConnectionLost = 10,
    ByApplication = 11,
    NoMoreAuthMethods = 14,
};

/// The message numbers of the transport (RFC 4253, RFC 8308, RFC 5656).
enum Message : std::uint8_t
{
    kMsgDisconnect = 1,
    kMsgIgnore = 2,
    kMsgUnimplemented = 3,
    kMsgDebug = 4,
    kMsgServiceRequest = 5,
    kMsgServiceAccept = 6,
    kMsgExtInfo = 7,
    kMsgKexInit = 20,
    kMsgNewKeys = 21,
    kMsgKexEcdhInit = 30,
    kMsgKexEcdhReply = 31,
};

struct Event
{
    enum class Type
    {
        None,          ///< no event now: give more bytes, or make the decision that the transport waits for
        HostKey,       ///< `data` is the host key blob, and its signature is good. Call acceptHostKey or rejectHostKey.
        Ready,         ///< the first key exchange is complete: send() works
        Packet,        ///< `data` is the payload of a packet for the layer above; its first byte is the message number
        Writable,      ///< send() works again, after a rekey or after the output had no space
        Disconnected,  ///< the server sent SSH_MSG_DISCONNECT: `code` and `text`. The connection is at its end.
        Failed,        ///< `text` tells what failed. The connection is at its end.
    };
    Type type = Type::None;
    Bytes data;             ///< valid until the next call of next() or receive()
    std::string_view text;  ///< valid until the next call of next() or receive()
    std::uint32_t code = 0;
};

struct TransportConfig
{
    /// The source of random bytes. Null: crypto::randomBytes. A test gives its own to repeat a run.
    void (*random)(void* out, std::size_t size) = nullptr;
    /// The host key algorithms to offer, the preferred one first, with commas between them. Empty: each algorithm
    /// of the library. The owner gives the algorithms of the keys that it knows for the host. The transport drops a
    /// name that the library does not have.
    std::string_view hostKeyAlgorithms;
    /// The ciphers to offer, the preferred one first. Empty: chacha20-poly1305@openssh.com, then the AES-GCM
    /// ciphers when the processor has the AES instructions.
    std::string_view ciphers;
    /// The key exchange algorithms to offer, the preferred one first. Empty: mlkem768x25519-sha256, then
    /// curve25519-sha256.
    std::string_view kexAlgorithms;
    /// Set: the transport is that of a server with this host key, which must live longer than the transport. It gives no
    /// HostKey event. The accessors with "server" in their name then tell about the client. Null: a client.
    const crypto::Ed25519Key* hostKey = nullptr;
    /// The version line, with no line end: "SSH-2.0-...", 253 bytes or less. Empty: Transport::kClientVersion. The text
    /// must live longer than the transport.
    std::string_view version;
};

class Transport
{
public:
    explicit Transport(const TransportConfig& config = {});
    ~Transport();
    Transport(const Transport&) = delete;
    Transport& operator=(const Transport&) = delete;

    // ---- input ----
    /// Takes bytes from the socket. Returns how many it took: less than `size` when its buffer is full. Then call
    /// next() until it gives None, and give the other bytes.
    std::size_t receive(const std::uint8_t* data, std::size_t size) noexcept;
    /// The next event. Call it until it gives None.
    Event next() noexcept;

    // ---- the decision after Event::Type::HostKey ----
    void acceptHostKey() noexcept;
    /// Sends SSH_MSG_DISCONNECT and ends the connection.
    void rejectHostKey() noexcept;

    // ---- output ----
    /// The bytes to write to the socket. They stay at their address until consumeOutput.
    Bytes output() const noexcept { return {out_.get() + outBegin_, outEnd_ - outBegin_}; }
    void consumeOutput(std::size_t size) noexcept;
    /// Sends one packet with the payload `head` then `body`. False when it cannot send now: before Ready, during a
    /// key exchange, when the output has no space, or after the end. Event::Type::Writable then tells when to try
    /// again.
    bool send(Bytes head, Bytes body = {}) noexcept;
    /// Sends SSH_MSG_DISCONNECT and ends the connection. Write the output that is left, then close the socket.
    void disconnect(Disconnect reason, std::string_view text) noexcept;
    /// Starts a key exchange. The transport does this by itself after 1 GiB in one direction; the owner calls it
    /// after 1 hour.
    void rekey() noexcept;

    // ---- state ----
    bool ready() const noexcept { return ready_; }
    bool ended() const noexcept { return ended_; }
    /// The exchange hash of the first key exchange (32 bytes). Empty before Ready.
    Bytes sessionId() const noexcept { return {sessionId_, ready_ ? sizeof sessionId_ : 0}; }
    std::string_view serverVersion() const noexcept { return {serverVersion_, serverVersionSize_}; }
    std::string_view kexAlgorithm() const noexcept { return kexName_; }
    std::string_view hostKeyAlgorithm() const noexcept { return hostKeyName_; }
    /// The cipher from the client to the server. The other direction has the same cipher with each known server.
    std::string_view cipherAlgorithm() const noexcept { return cipherName_; }
    bool strictKex() const noexcept { return strict_; }
    bool isServer() const noexcept { return config_.hostKey != nullptr; }
    /// The "server-sig-algs" extension of the server (RFC 8308). Empty when the server sent none.
    std::string_view serverSigAlgs() const noexcept { return {serverSigAlgs_, serverSigAlgsSize_}; }
    /// The sequence number of the packet that the last Packet event gave, for SSH_MSG_UNIMPLEMENTED.
    std::uint32_t lastSequence() const noexcept { return lastSequence_; }
    /// How many key exchanges are complete.
    unsigned keyExchanges() const noexcept { return keyExchanges_; }

    static constexpr std::string_view kClientVersion = "SSH-2.0-libsshx_0.1";

private:
    enum class Kex
    {
        None,         ///< no key exchange runs
        SentInit,     ///< our KEXINIT is out; the KEXINIT of the server did not come yet
        WaitReply,    ///< our KEX_ECDH_INIT (or KEX_HYBRID_INIT) is out
        WaitInit,     ///< a server: the KEXINIT of the client came, its KEX_ECDH_INIT did not
        WaitHostKey,  ///< the owner decides about the host key
        WaitNewKeys,  ///< our NEWKEYS is out
    };
    enum class Read
    {
        NeedMore,
        Ok,
        Bad,
    };
    /// The cipher of one direction. Each cipher has a tag of 16 bytes.
    struct PacketCipher
    {
        std::optional<crypto::SshChaChaPoly> chacha;
        std::optional<crypto::AesGcm> gcm;
        std::uint8_t nonce[12];  ///< AES-GCM: 4 fixed bytes, then the counter of the packets
        bool active() const noexcept { return chacha.has_value() || gcm.has_value(); }
        /// A packet is a multiple of this many bytes.
        std::size_t block() const noexcept { return gcm ? 16 : 8; }
        void set(std::string_view name, const std::uint8_t* key, const std::uint8_t* iv) noexcept;
        void nextNonce() noexcept;
    };

    Event fail(Disconnect reason, std::string_view text) noexcept;
    bool readVersion(Event& event) noexcept;
    Read readPacket(Bytes& payload, Event& event) noexcept;
    bool handlePacket(Bytes payload, Event& event) noexcept;
    bool onKexInit(Bytes payload, Event& event) noexcept;
    bool startKex(Event& event) noexcept;
    bool onKexReply(Bytes payload, Event& event) noexcept;
    bool onKexEcdhInit(Bytes payload, Event& event) noexcept;
    void combineSecrets(const std::uint8_t* quantum, const std::uint8_t* shared) noexcept;
    bool onNewKeys(Bytes payload, Event& event) noexcept;
    bool onExtInfo(Bytes payload, Event& event) noexcept;
    void sendKexInit() noexcept;
    void finishKex() noexcept;
    void deriveKey(std::uint8_t* out, char letter) noexcept;
    std::string_view offeredHostKeys() const noexcept;
    std::string_view version() const noexcept { return config_.version.empty() ? kClientVersion : config_.version; }
    bool writePacket(Bytes head, Bytes body) noexcept;
    void writeDisconnect(Disconnect reason, std::string_view text) noexcept;
    void random(void* out, std::size_t size) noexcept;

    TransportConfig config_;
    std::unique_ptr<std::uint8_t[]> in_, out_;
    std::size_t inBegin_ = 0, inEnd_ = 0, outBegin_ = 0, outEnd_ = 0, bannerBytes_ = 0;

    // packets
    PacketCipher sendCipher_, receiveCipher_;
    std::uint32_t sendSequence_ = 0, receiveSequence_ = 0, lastSequence_ = 0;
    std::uint32_t packetLength_ = 0;
    bool lengthKnown_ = false;
    std::uint64_t sentBytes_ = 0, receivedBytes_ = 0;  ///< since the last key exchange

    // state
    bool versionReceived_ = false, ready_ = false, ended_ = false, strict_ = false;
    bool writablePending_ = false, sendRefused_ = false, ignoreNextKex_ = false, anyPacketReceived_ = false;
    bool outputOverflow_ = false;
    Kex kex_ = Kex::None;
    unsigned keyExchanges_ = 0;
    std::string_view kexName_, hostKeyName_, cipherName_, cipherInName_;
    char hostKeyNames_[512], cipherNames_[128], kexNames_[128];  ///< what the first KEXINIT offers
    std::size_t hostKeyNamesSize_ = 0, cipherNamesSize_ = 0, kexNamesSize_ = 0;

    // key exchange
    hash::Sha256 exchange_;
    std::uint8_t kexInit_[1280];
    std::size_t kexInitSize_ = 0;
    std::uint8_t ephemeralPrivate_[32], ephemeralPublic_[32];
    std::uint8_t mlkemSecret_[crypto::kMlkem768SecretBytes];  ///< mlkem768x25519-sha256: the key of this key exchange
    /// K as it goes into the hashes: an mpint, or a string for mlkem768x25519-sha256.
    std::uint8_t exchangeHash_[32], sharedSecret_[37];
    std::size_t sharedSecretSize_ = 0;
    std::uint8_t sessionId_[32], hostKeyDigest_[32];
    std::uint8_t newSendKey_[64], newReceiveKey_[64], newSendIv_[12], newReceiveIv_[12];

    char serverVersion_[256];
    std::size_t serverVersionSize_ = 0;
    char serverSigAlgs_[512];
    std::size_t serverSigAlgsSize_ = 0;
};

}  // namespace sshx
