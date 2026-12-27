// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// The authentication of the user on the side of a server (RFC 4252), for an owner that knows who the client is from
// somewhere else: the address of a VPN, or the credentials of a socket. The method of the client and the secrets in it
// are not looked at. The owner only gets the name of the user, and decides now or later. Like the transport, it does no
// I/O.
//
//   sshx::ServerAuth auth(transport);
//   for each Event::Type::Packet with ServerAuth::handles(event.data):   the ServerAuthEvent Asked: accept() or refuse()
//   for each Event::Type::Writable of the transport:   auth.flush()
#pragma once

#include <cstdint>
#include <string>
#include <string_view>

#include "sshx/transport.hpp"

namespace sshx {

struct ServerAuthEvent
{
    enum class Type
    {
        None,    ///< the packet needs no decision
        Asked,   ///< the client wants to be `user`. Call accept() or refuse(), now or later.
        Failed,  ///< a bad packet: `user` is empty. The transport is disconnected.
    };
    Type type = Type::None;
    std::string_view user;  ///< valid until the next call of the transport
};

class ServerAuth
{
public:
    /// The transport must live longer than this object.
    explicit ServerAuth(Transport& transport) : transport_(transport) {}
    ServerAuth(const ServerAuth&) = delete;
    ServerAuth& operator=(const ServerAuth&) = delete;

    /// Whether `payload` is a packet for this layer: SERVICE_REQUEST, or a number from 50 to 79.
    static bool handles(Bytes payload) noexcept;
    ServerAuthEvent handle(Bytes payload) noexcept;
    /// Shows a text to the user, before the decision.
    void banner(std::string_view text);
    void accept();
    void refuse();
    /// Sends what could not go out.
    void flush() noexcept;

    /// The user is in: the channels can start.
    bool done() const noexcept { return done_; }

private:
    void queue(Bytes payload);

    Transport& transport_;
    std::string waiting_;  ///< packets that could not go out yet, each with its size in front
    unsigned attempts_ = 0;
    bool asked_ = false, done_ = false;
};

}  // namespace sshx
