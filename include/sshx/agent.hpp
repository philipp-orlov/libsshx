// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// The messages of the SSH agent protocol (draft-ietf-sshagent) that a client needs: the list of the keys, and a
// signature. These functions make and read messages. They do no I/O: AgentConnection of net_agent.hpp does.
#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "sshx/wire.hpp"

namespace sshx {

/// The largest reply that the client accepts from an agent.
inline constexpr std::size_t kMaxAgentReply = 256 * 1024;

/// The flags of a sign request for an RSA key: which hash the signature has.
inline constexpr std::uint32_t kAgentRsaSha256 = 2;
inline constexpr std::uint32_t kAgentRsaSha512 = 4;

struct AgentIdentity
{
    std::string blob;     ///< the public key as it goes on the wire
    std::string comment;  ///< text from the agent: do not trust it
    /// The key type: the first string of the blob.
    std::string_view algorithm() const noexcept;
};

/// The request for the list of the keys, with its length in front.
std::string agentIdentitiesRequest();
/// The request to sign `data` with the key `keyBlob`, with its length in front.
std::string agentSignRequest(Bytes keyBlob, Bytes data, std::uint32_t flags);

/// The size of the first message in `data` with its 4 length bytes. 0: the length bytes are not all there.
/// std::size_t(-1): the message is longer than kMaxAgentReply or empty; close the connection.
std::size_t agentMessageSize(Bytes data) noexcept;

/// Reads the answer to agentIdentitiesRequest. `message`: one message with its length in front. False for a failure
/// answer or a bad message. It takes 1024 keys at most.
bool agentReadIdentities(Bytes message, std::vector<AgentIdentity>& out);
/// Reads the answer to agentSignRequest: the signature blob (the name of the algorithm, then the signature).
bool agentReadSignature(Bytes message, std::string& signature);

}  // namespace sshx
