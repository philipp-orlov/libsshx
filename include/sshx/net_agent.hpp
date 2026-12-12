// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// The connection to the SSH agent on a libnet loop: the unix socket of SSH_AUTH_SOCK. It sends one request at a time
// and gives the whole answer. Each call and each callback is on the thread of the loop.
#pragma once

#include <functional>
#include <memory>
#include <string>

#include "net/io_loop.hpp"
#include "sshx/agent.hpp"

namespace sshx {

class AgentConnection
{
public:
    /// `ok` false: the agent closed the connection or sent a bad message; the connection is closed. `message` is
    /// one message with its length in front, for agentReadIdentities or agentReadSignature. It is valid in the call.
    using Reply = std::function<void(bool ok, Bytes message)>;

    explicit AgentConnection(net::IoLoop& loop);
    /// Closes the connection. No callback runs after this.
    ~AgentConnection();
    AgentConnection(const AgentConnection&) = delete;
    AgentConnection& operator=(const AgentConnection&) = delete;

    /// Connects to the socket at `path`. `done(false)`: there is no agent at that path.
    void connect(const std::string& path, std::function<void(bool connected)> done);
    /// Sends `message` (agentIdentitiesRequest or agentSignRequest). False when the connection is not open or a
    /// request waits for its answer. The agent can wait for the user before it answers a sign request: the caller
    /// decides how long it waits.
    bool request(std::string message, Reply reply);

    struct State;

private:
    std::shared_ptr<State> state_;
};

}  // namespace sshx
