// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

#include "sshx/auth.hpp"

#include <cstring>

#include "crypt/ed25519.hpp"
#include "crypt/random.hpp"

namespace sshx {

namespace {

constexpr std::size_t kScratch = 32 * 1024;
constexpr std::size_t kMaxPrompts = 32;
constexpr std::string_view kService = "ssh-connection";

}  // namespace

struct Auth::Buffers
{
    std::uint8_t scratch[kScratch];
    AuthEvent::Prompt prompts[kMaxPrompts];
    std::uint32_t promptCount = 0;
};

Auth::Auth(Transport& transport, std::string_view user) : transport_(transport), user_(user), buffers_(new Buffers) {}

Auth::~Auth() { crypto::secureClear(buffers_->scratch, sizeof buffers_->scratch); }

bool Auth::start() noexcept
{
    if (state_ != State::New)
        return false;
    std::uint8_t buffer[32];
    Writer writer(buffer, sizeof buffer);
    writer.byte(kMsgServiceRequest);
    writer.string("ssh-userauth");
    if (!transport_.send(writer.bytes()))
        return false;
    state_ = State::ServiceRequested;
    return true;
}

bool Auth::handles(Bytes payload) noexcept
{
    return payload.size && (payload.data[0] == kMsgServiceAccept || (payload.data[0] >= 50 && payload.data[0] <= 79));
}

AuthEvent Auth::bad(std::string_view text) noexcept
{
    transport_.disconnect(Disconnect::ProtocolError, text);
    state_ = State::Done;
    AuthEvent event;
    event.type = AuthEvent::Type::Failed;
    event.text = text;
    return event;
}

AuthEvent Auth::handle(Bytes payload) noexcept
{
    AuthEvent event;
    if (!handles(payload) || state_ == State::Done)
        return event;  // after the login the server sends nothing of this layer; the owner ignores what comes
    Reader reader(payload.data + 1, payload.size - 1);
    switch (payload.data[0]) {
        case kMsgServiceAccept: {
            const Bytes name = reader.string();
            if (state_ != State::ServiceRequested || !reader.done() || !name.equals("ssh-userauth"))
                return bad("bad SERVICE_ACCEPT");
            state_ = State::Idle;
            event.type = AuthEvent::Type::Ready;
            return event;
        }
        case kMsgUserauthBanner: {
            const Bytes text = reader.string();
            reader.string();  // the language tag
            if (!reader.done())
                return bad("bad USERAUTH_BANNER");
            event.type = AuthEvent::Type::Banner;
            event.text = text.text();
            return event;
        }
        case kMsgUserauthSuccess:
            // Success with no request that waits is not an answer to this client.
            if (!reader.done() || state_ == State::New || state_ == State::ServiceRequested || state_ == State::Idle)
                return bad("bad USERAUTH_SUCCESS");
            state_ = State::Done;
            event.type = AuthEvent::Type::Success;
            return event;
        case kMsgUserauthFailure: {
            const Bytes methods = reader.string();
            const bool partial = reader.boolean();
            if (!reader.done() || state_ == State::New || state_ == State::ServiceRequested || state_ == State::Idle)
                return bad("bad USERAUTH_FAILURE");
            state_ = State::Idle;
            event.type = AuthEvent::Type::Failure;
            event.text = methods.text();
            event.partial = partial;
            return event;
        }
        case kMsgUserauthMethod:
            if (state_ == State::KeyQuery) {
                reader.string();  // the algorithm
                reader.string();  // the key
                if (!reader.done())
                    return bad("bad USERAUTH_PK_OK");
                state_ = State::Idle;
                event.type = AuthEvent::Type::KeyAccepted;
                return event;
            }
            if (state_ == State::Password) {
                const Bytes prompt = reader.string();
                reader.string();  // the language tag
                if (!reader.done())
                    return bad("bad USERAUTH_PASSWD_CHANGEREQ");
                state_ = State::Idle;
                event.type = AuthEvent::Type::PasswordExpired;
                event.text = prompt.text();
                return event;
            }
            if (state_ == State::Interactive) {
                const Bytes name = reader.string(), instruction = reader.string();
                reader.string();  // the language tag
                const std::uint32_t count = reader.u32();
                if (!reader.ok() || count > kMaxPrompts)
                    return bad("bad USERAUTH_INFO_REQUEST");
                for (std::uint32_t i = 0; i < count; ++i) {
                    buffers_->prompts[i].text = reader.string().text();
                    buffers_->prompts[i].echo = reader.boolean();
                }
                if (!reader.done())
                    return bad("bad USERAUTH_INFO_REQUEST");
                buffers_->promptCount = count;
                state_ = State::InteractivePrompts;
                event.type = AuthEvent::Type::Prompts;
                event.text = name.text();
                event.instruction = instruction.text();
                event.prompts = buffers_->prompts;
                event.promptCount = count;
                return event;
            }
            return bad("a method message with no method that waits for it");
        default: {
            // RFC 4253, section 11.4: answer a message that the client does not know.
            std::uint8_t buffer[8];
            Writer writer(buffer, sizeof buffer);
            writer.byte(kMsgUnimplemented);
            writer.u32(transport_.lastSequence());
            transport_.send(writer.bytes());
            return event;
        }
    }
}

bool Auth::request(std::string_view method, State next, Bytes fields) noexcept
{
    if (state_ != State::Idle)
        return false;
    std::uint8_t head[512];
    Writer writer(head, sizeof head);
    writer.byte(kMsgUserauthRequest);
    writer.string(user_);
    writer.string(kService);
    writer.string(method);
    if (!writer.ok() || !transport_.send(writer.bytes(), fields))
        return false;
    state_ = next;
    return true;
}

bool Auth::none() noexcept { return request("none", State::None, {}); }

bool Auth::password(std::string_view password) noexcept
{
    Writer writer(buffers_->scratch, kScratch);
    writer.boolean(false);
    writer.string(password);
    const bool sent = writer.ok() && request("password", State::Password, writer.bytes());
    crypto::secureClear(buffers_->scratch, writer.size());
    return sent;
}

std::string_view Auth::signatureAlgorithm(Bytes keyBlob) const noexcept
{
    Reader reader(keyBlob);
    const std::string_view type = reader.string().text();
    if (type != "ssh-rsa")
        return type;
    const std::string_view algs = transport_.serverSigAlgs();
    if (!nameListHas(algs, "rsa-sha2-512") && nameListHas(algs, "rsa-sha2-256"))
        return "rsa-sha2-256";
    return "rsa-sha2-512";
}

std::uint32_t Auth::agentFlags(Bytes keyBlob) const noexcept
{
    const std::string_view algorithm = signatureAlgorithm(keyBlob);
    return algorithm == "rsa-sha2-512" ? 4u : algorithm == "rsa-sha2-256" ? 2u : 0u;
}

/// Writes the fields of a publickey request after the method name: the flag, the algorithm and the key. With
/// `withSessionId` it writes the whole data that the key signs (RFC 4252, section 7). Returns the size; 0: no space.
std::size_t Auth::keyRequest(std::uint8_t* out, std::size_t capacity, Bytes keyBlob, bool withSessionId, bool sign) const noexcept
{
    Writer writer(out, capacity);
    if (withSessionId) {
        writer.string(transport_.sessionId());
        writer.byte(kMsgUserauthRequest);
        writer.string(user_);
        writer.string(kService);
        writer.string("publickey");
    }
    writer.boolean(sign);
    writer.string(signatureAlgorithm(keyBlob));
    writer.string(keyBlob);
    return writer.ok() ? writer.size() : 0;
}

bool Auth::offerKey(Bytes keyBlob) noexcept
{
    const std::size_t size = keyRequest(buffers_->scratch, kScratch, keyBlob, false, false);
    return size && request("publickey", State::KeyQuery, {buffers_->scratch, size});
}

Bytes Auth::signData(Bytes keyBlob) noexcept
{
    return {buffers_->scratch, keyRequest(buffers_->scratch, kScratch, keyBlob, true, true)};
}

bool Auth::sendSignature(Bytes keyBlob, Bytes signatureBlob) noexcept
{
    const std::size_t size = keyRequest(buffers_->scratch, kScratch, keyBlob, false, true);
    Writer writer(buffers_->scratch + size, kScratch - size);
    writer.string(signatureBlob);
    return size && writer.ok() && request("publickey", State::KeySigned, {buffers_->scratch, size + writer.size()});
}

bool Auth::publicKey(const KeyFile& key) noexcept
{
    if (key.algorithm != "ssh-ed25519" || state_ != State::Idle)
        return false;
    const Bytes blob = bytesOf(key.publicBlob);
    const Bytes data = signData(blob);
    if (!data.size)
        return false;
    std::uint8_t signature[4 + 11 + 4 + 64];
    Writer writer(signature, sizeof signature);
    writer.string("ssh-ed25519");
    writer.u32(64);
    crypto::Ed25519Key(key.seed).sign(signature + writer.size(), data.data, data.size);
    return sendSignature(blob, {signature, sizeof signature});
}

bool Auth::keyboardInteractive() noexcept
{
    std::uint8_t fields[8];
    Writer writer(fields, sizeof fields);
    writer.string("");  // the language tag
    writer.string("");  // the submethods
    return request("keyboard-interactive", State::Interactive, writer.bytes());
}

bool Auth::answer(const std::string_view* answers, std::size_t count) noexcept
{
    if (state_ != State::InteractivePrompts || count != buffers_->promptCount)
        return false;
    Writer writer(buffers_->scratch, kScratch);
    writer.byte(kMsgUserauthInfoResponse);
    writer.u32(std::uint32_t(count));
    for (std::size_t i = 0; i < count; ++i)
        writer.string(answers[i]);
    const bool sent = writer.ok() && transport_.send(writer.bytes());
    crypto::secureClear(buffers_->scratch, writer.size());
    if (sent)
        state_ = State::Interactive;
    return sent;
}

}  // namespace sshx
