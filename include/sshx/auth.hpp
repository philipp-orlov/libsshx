// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// The authentication of the user (RFC 4252, RFC 4256): the methods none, publickey, password and
// keyboard-interactive. Like the transport, it does no I/O: it sends through the transport, and the owner gives it
// the packets of the transport.
//
//   sshx::Auth auth(transport, "user");
//   after Event::Type::Ready:   auth.start();
//   for each Event::Type::Packet with Auth::handles(event.data):   switch (auth.handle(event.data).type) ...
//   after AuthEvent::Type::Ready and after each Failure:   call one of the methods
//
// One method runs at a time. The client signs with an Ed25519 key. For each other key the agent signs:
// offerKey, then after KeyAccepted give signData to the agent, then sendSignature.
#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>

#include "sshx/key_file.hpp"
#include "sshx/transport.hpp"

namespace sshx {

enum AuthMessage : std::uint8_t
{
    kMsgUserauthRequest = 50,
    kMsgUserauthFailure = 51,
    kMsgUserauthSuccess = 52,
    kMsgUserauthBanner = 53,
    kMsgUserauthMethod = 60,  ///< PK_OK, PASSWD_CHANGEREQ or INFO_REQUEST: the method that runs tells which
    kMsgUserauthInfoResponse = 61,
};

struct AuthEvent
{
    enum class Type
    {
        None,             ///< the packet needs no decision
        Ready,            ///< the server accepted the service: call a method
        Banner,           ///< `text` is a message of the server for the user
        Success,          ///< the user is logged in
        Failure,          ///< the method failed. `text`: the methods that can continue. `partial`: it was one step of more.
        KeyAccepted,      ///< the answer to offerKey: the server accepts this key. Make the signature.
        Prompts,          ///< keyboard-interactive: `text` is the name, `instruction`, and `promptCount` prompts. Call answer.
        PasswordExpired,  ///< the server wants a new password: `text` is its message. The client does not change passwords.
        Failed,           ///< a bad packet. The transport is disconnected.
    };
    struct Prompt
    {
        std::string_view text;
        bool echo = false;  ///< false: do not show what the user types
    };
    Type type = Type::None;
    // The text comes from the server. Remove control characters before you show it. The views are valid until the next
    // call of handle.
    std::string_view text, instruction;
    bool partial = false;
    const Prompt* prompts = nullptr;
    std::size_t promptCount = 0;
};

class Auth
{
public:
    /// The transport must live longer than this object.
    Auth(Transport& transport, std::string_view user);
    ~Auth();
    Auth(const Auth&) = delete;
    Auth& operator=(const Auth&) = delete;

    /// Asks for the service ssh-userauth. Call it after Event::Type::Ready of the transport.
    bool start() noexcept;
    /// Whether `payload` is a packet for this layer: SERVICE_ACCEPT, or a number from 50 to 79.
    static bool handles(Bytes payload) noexcept;
    AuthEvent handle(Bytes payload) noexcept;

    // ---- the methods. Each returns false when it cannot send now: no AuthEvent::Type::Ready yet, a method runs, the
    // ---- user is logged in, a value is too long, or the transport cannot send (wait for Event::Type::Writable).
    /// The method "none". Its Failure gives the list of the methods of the server.
    bool none() noexcept;
    bool password(std::string_view password) noexcept;
    /// Signs with an Ed25519 key of a key file (status Ok).
    bool publicKey(const KeyFile& key) noexcept;
    /// Asks whether the server accepts the key, with no signature. The answer is KeyAccepted or Failure.
    bool offerKey(Bytes keyBlob) noexcept;
    /// The bytes that the agent must sign for the key, after KeyAccepted. Valid until the next call of this object.
    Bytes signData(Bytes keyBlob) noexcept;
    /// Sends the request with the signature blob that the agent made from signData.
    bool sendSignature(Bytes keyBlob, Bytes signatureBlob) noexcept;
    bool keyboardInteractive() noexcept;
    /// The answers to the prompts of a Prompts event, in their sequence.
    bool answer(const std::string_view* answers, std::size_t count) noexcept;

    /// The signature algorithm for the key: for "ssh-rsa" it is "rsa-sha2-512" or "rsa-sha2-256" from the
    /// server-sig-algs of the server (never the SHA-1 "ssh-rsa"); for each other key it is the key type.
    std::string_view signatureAlgorithm(Bytes keyBlob) const noexcept;
    /// The flags of the agent sign request for that algorithm.
    std::uint32_t agentFlags(Bytes keyBlob) const noexcept;

    bool ready() const noexcept { return state_ == State::Idle; }
    bool done() const noexcept { return state_ == State::Done; }

private:
    enum class State
    {
        New,
        ServiceRequested,
        Idle,  ///< no method runs
        None,
        Password,
        KeyQuery,
        KeySigned,
        Interactive,         ///< waits for an INFO_REQUEST or the result
        InteractivePrompts,  ///< the owner has prompts to answer
        Done,
    };
    struct Buffers;

    bool request(std::string_view method, State next, Bytes fields) noexcept;
    std::size_t keyRequest(std::uint8_t* out, std::size_t capacity, Bytes keyBlob, bool withSessionId, bool sign) const noexcept;
    AuthEvent bad(std::string_view text) noexcept;

    Transport& transport_;
    std::string user_;
    State state_ = State::New;
    std::unique_ptr<Buffers> buffers_;
};

}  // namespace sshx
