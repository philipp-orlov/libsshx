// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// The known_hosts file of OpenSSH (sshd(8), "SSH_KNOWN_HOSTS FILE FORMAT"): plain and hashed host names, patterns
// with * and ?, negated patterns, [host]:port, and the markers @revoked and @cert-authority. The library reads no
// file: the owner gives the text of each file.
#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "sshx/wire.hpp"

namespace sshx {

enum class HostKeyStatus
{
    Known,    ///< a line of the host has this key
    Unknown,  ///< no line of the host has a key of this type
    Changed,  ///< the host has another key of this type: refuse the connection
    Revoked,  ///< a @revoked line has this key: refuse the connection
};

class KnownHosts
{
public:
    /// Adds the lines of one file. It ignores a line that it cannot read, as OpenSSH does.
    void add(std::string_view text);
    std::size_t size() const noexcept { return entries_.size(); }

    /// The status of the key `keyBlob` for `host` (a name or an address, as the user gave it) on `port`. For a port
    /// that is not 22 the name in the file is "[host]:port"; a key that is known for the plain host is known for
    /// each port of it, as in OpenSSH.
    HostKeyStatus check(std::string_view host, std::uint16_t port, Bytes keyBlob) const;

    /// The host key algorithms of the keys that the file has for the host, for TransportConfig::hostKeyAlgorithms.
    /// Empty when the file has no key for the host that the library can use. With this list the server must show
    /// a key of a type that the file has, and cannot show a new key of another type.
    std::string algorithms(std::string_view host, std::uint16_t port) const;

    /// Whether a @cert-authority line of the host has the key `keyBlob`.
    bool isAuthority(std::string_view host, std::uint16_t port, Bytes keyBlob) const;

private:
    enum class Marker { None, Revoked, Authority };
    struct Entry
    {
        Marker marker;
        std::string hosts;  ///< the first field of the line
        std::string blob;
    };
    bool matches(const Entry& entry, const std::string& name) const;
    template <class Visit>
    void each(const std::string& name, Visit visit) const;

    std::vector<Entry> entries_;
};

/// The line to add to a known_hosts file for a new host key, with its newline: the plain host name, not hashed.
std::string knownHostsLine(std::string_view host, std::uint16_t port, Bytes keyBlob);

}  // namespace sshx
