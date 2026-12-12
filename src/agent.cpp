// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

#include "sshx/agent.hpp"

namespace sshx {

namespace {

enum : std::uint8_t
{
    kAgentRequestIdentities = 11,
    kAgentIdentitiesAnswer = 12,
    kAgentSignRequest = 13,
    kAgentSignResponse = 14,
};

void appendU32(std::string& out, std::size_t value)
{
    for (int shift = 24; shift >= 0; shift -= 8)
        out += char(std::uint8_t(value >> shift));
}

void appendString(std::string& out, Bytes bytes)
{
    appendU32(out, bytes.size);
    out.append(bytes.text());
}

/// The body of the message after the length, when the length agrees with the size.
bool body(Bytes message, std::uint8_t type, Reader& reader) noexcept
{
    Reader outer(message);
    const Bytes inner = outer.string();
    if (!outer.done() || inner.size == 0 || inner.data[0] != type)
        return false;
    reader = Reader(inner.data + 1, inner.size - 1);
    return true;
}

}  // namespace

std::string_view AgentIdentity::algorithm() const noexcept
{
    Reader reader(bytesOf(blob));
    return reader.string().text();
}

std::string agentIdentitiesRequest() { return std::string("\0\0\0\1\13", 5); }

std::string agentSignRequest(Bytes keyBlob, Bytes data, std::uint32_t flags)
{
    std::string out;
    appendU32(out, 1 + 4 + keyBlob.size + 4 + data.size + 4);
    out += char(kAgentSignRequest);
    appendString(out, keyBlob);
    appendString(out, data);
    appendU32(out, flags);
    return out;
}

std::size_t agentMessageSize(Bytes data) noexcept
{
    if (data.size < 4)
        return 0;
    const std::size_t length = Reader(data).u32();
    if (length == 0 || length > kMaxAgentReply)
        return std::size_t(-1);
    return 4 + length;
}

bool agentReadIdentities(Bytes message, std::vector<AgentIdentity>& out)
{
    out.clear();
    Reader reader(nullptr, 0);
    if (!body(message, kAgentIdentitiesAnswer, reader))
        return false;
    const std::uint32_t count = reader.u32();
    if (!reader.ok() || count > 1024)
        return false;
    for (std::uint32_t i = 0; i < count; ++i) {
        const Bytes blob = reader.string(), comment = reader.string();
        if (!reader.ok())
            break;
        out.push_back({std::string(blob.text()), std::string(comment.text())});
    }
    if (!reader.done()) {
        out.clear();
        return false;
    }
    return true;
}

bool agentReadSignature(Bytes message, std::string& signature)
{
    Reader reader(nullptr, 0);
    if (!body(message, kAgentSignResponse, reader))
        return false;
    const Bytes blob = reader.string();
    if (!reader.done() || blob.size == 0)
        return false;
    signature.assign(blob.text());
    return true;
}

}  // namespace sshx
