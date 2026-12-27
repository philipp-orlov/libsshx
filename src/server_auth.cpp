// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

#include "sshx/server_auth.hpp"

#include <cstring>

#include "sshx/auth.hpp"

namespace sshx {

namespace {

constexpr unsigned kMaxAttempts = 20;
constexpr std::size_t kMaxText = 16 * 1024, kMaxWaiting = 64 * 1024;

ServerAuthEvent bad(Transport& transport, std::string_view text) noexcept
{
    transport.disconnect(Disconnect::ProtocolError, text);
    ServerAuthEvent event;
    event.type = ServerAuthEvent::Type::Failed;
    return event;
}

}  // namespace

bool ServerAuth::handles(Bytes payload) noexcept
{
    return payload.size && (payload.data[0] == kMsgServiceRequest || (payload.data[0] >= 50 && payload.data[0] <= 79));
}

ServerAuthEvent ServerAuth::handle(Bytes payload) noexcept
{
    ServerAuthEvent event;
    if (!handles(payload))
        return event;
    Reader reader(payload.data + 1, payload.size - 1);
    if (payload.data[0] == kMsgServiceRequest) {
        const Bytes name = reader.string();
        if (!reader.done())
            return bad(transport_, "bad SERVICE_REQUEST");
        if (!name.equals("ssh-userauth") || done_) {
            transport_.disconnect(Disconnect::ServiceNotAvailable, "there is only ssh-userauth");
            event.type = ServerAuthEvent::Type::Failed;
            return event;
        }
        std::uint8_t buffer[32];
        Writer writer(buffer, sizeof buffer);
        writer.byte(kMsgServiceAccept);
        writer.string(name);
        queue(writer.bytes());
        return event;
    }
    if (done_)
        return event;  // RFC 4252, section 5.1: no answer after the success
    if (payload.data[0] != kMsgUserauthRequest)
        return bad(transport_, "a message of no method that runs");
    const Bytes user = reader.string(), service = reader.string();
    reader.string();  // the method; the fields of the method come after it
    if (!reader.ok() || !service.equals("ssh-connection"))
        return bad(transport_, "bad USERAUTH_REQUEST");
    if (asked_ || ++attempts_ > kMaxAttempts)
        return bad(transport_, "too many USERAUTH_REQUEST");
    asked_ = true;
    event.type = ServerAuthEvent::Type::Asked;
    event.user = user.text();
    return event;
}

void ServerAuth::banner(std::string_view text)
{
    text = text.substr(0, kMaxText);
    std::string packet(text.size() + 16, '\0');
    Writer writer(reinterpret_cast<std::uint8_t*>(&packet[0]), packet.size());
    writer.byte(kMsgUserauthBanner);
    writer.string(text);
    writer.string("");  // the language tag
    queue(writer.bytes());
}

void ServerAuth::accept()
{
    if (!asked_)
        return;
    asked_ = false;
    done_ = true;
    const std::uint8_t message = kMsgUserauthSuccess;
    queue({&message, 1});
}

void ServerAuth::refuse()
{
    if (!asked_)
        return;
    asked_ = false;
    std::uint8_t buffer[32];
    Writer writer(buffer, sizeof buffer);
    writer.byte(kMsgUserauthFailure);
    writer.string("publickey");  // a list with no name makes some clients fail with no message
    writer.boolean(false);
    queue(writer.bytes());
}

void ServerAuth::queue(Bytes payload)
{
    if (waiting_.empty() && transport_.send(payload))
        return;
    if (waiting_.size() > kMaxWaiting) {
        transport_.disconnect(Disconnect::ProtocolError, "the client takes no data");
        return;
    }
    std::uint8_t size[4];
    Writer writer(size, sizeof size);
    writer.u32(std::uint32_t(payload.size));
    waiting_.append(reinterpret_cast<const char*>(size), sizeof size);
    waiting_.append(reinterpret_cast<const char*>(payload.data), payload.size);
}

void ServerAuth::flush() noexcept
{
    std::size_t at = 0;
    while (at < waiting_.size()) {
        Reader reader(reinterpret_cast<const std::uint8_t*>(waiting_.data()) + at, waiting_.size() - at);
        const Bytes payload = reader.string();
        if (!transport_.send(payload))
            break;
        at += 4 + payload.size;
    }
    waiting_.erase(0, at);
}

}  // namespace sshx
