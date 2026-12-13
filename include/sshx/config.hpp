// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

#pragma once

// The subset of ssh_config that libsshx reads. The reader has no I/O: the application gives the text of each file,
// and a function that reads the files of an Include line.
//
// Keywords: Host, Match host, Match user, Include, HostName, User, Port, IdentityFile, IdentitiesOnly, IdentityAgent,
// ProxyJump, UserKnownHostsFile, StrictHostKeyChecking, ServerAliveInterval, ServerAliveCountMax, ConnectTimeout,
// ForwardAgent, LocalForward, RemoteForward, SetEnv. Tokens: %h %p %r %u %d %%.
//
// As in OpenSSH, the first value of a keyword is the value. IdentityFile, LocalForward and RemoteForward collect
// each value. For each other keyword in a block that applies, the reader writes one warning with the file, the line
// and the keyword. A Match line with a criterion that is not "host" or "user" gets a warning, and its block does not
// apply.

#include <cstdint>
#include <functional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace sshx {

/// A file for the reader: its name (for warnings) and its text.
struct ConfigFile
{
    std::string name, text;
};

/// One LocalForward or RemoteForward line: listen on bindAddress:bindPort, connect to host:port. An empty
/// bindAddress is the default of the side that listens.
struct ConfigForward
{
    std::string bindAddress;
    std::uint16_t bindPort = 0;
    std::string host;
    std::uint16_t port = 0;
};

/// One host of a ProxyJump value. An empty user and port 0: the config of that host gives them.
struct ConfigJump
{
    std::string user, host;
    std::uint16_t port = 0;
};

enum class StrictHostKeys { Ask, Yes, No, AcceptNew };

/// The result for one host.
struct HostConfig
{
    std::string hostName;                         // the name to connect to
    std::string user;
    std::uint16_t port = 22;
    std::vector<std::string> identityFiles;       // tokens and "~/" replaced
    bool identitiesOnly = false;
    std::string identityAgent;                    // a socket path, "none", "SSH_AUTH_SOCK" or "$NAME"; empty: not set
    std::vector<ConfigJump> proxyJump;            // the first host is the first connection
    std::vector<std::string> userKnownHostsFiles; // empty: not set
    StrictHostKeys strictHostKeys = StrictHostKeys::Ask;
    unsigned serverAliveInterval = 0;             // seconds; 0: off
    unsigned serverAliveCountMax = 3;
    unsigned connectTimeout = 0;                  // seconds; 0: the default of the system
    bool forwardAgent = false;
    std::vector<ConfigForward> localForwards, remoteForwards;
    std::vector<std::pair<std::string, std::string>> setEnv;
    std::vector<std::string> warnings;            // "FILE line N: TEXT"
};

class Config
{
public:
    /// Gives the files that the pattern of an Include line names, in the sequence of OpenSSH (sorted). The pattern
    /// is absolute: the reader replaced "~/" and put `includeDirectory` before a relative pattern.
    using Include = std::function<std::vector<ConfigFile>(const std::string& pattern)>;

    /// `host`: the name that the user gave. `user`: the user name that the user gave, or empty. `localUser` and
    /// `home`: the user of this computer and the home directory (%u, %d, "~/").
    Config(std::string_view host, std::string_view user, std::string_view localUser, std::string_view home,
           Include include = {});

    /// Reads one file. Call it for the file of the user first, then for the file of the system.
    /// `includeDirectory` is the directory for relative Include patterns (~/.ssh or /etc/ssh).
    void read(const ConfigFile& file, std::string_view includeDirectory);

    /// The result: defaults for the values that no file set, and tokens replaced. Call it one time.
    HostConfig finish();

private:
    void readFile(const ConfigFile& file, bool active, unsigned depth);
    void line(const ConfigFile& file, unsigned number, std::string_view text, bool& active, bool outerActive, unsigned depth);
    void warn(const ConfigFile& file, unsigned number, const std::string& text);
    std::string expand(std::string_view value, bool hostOnly, const std::string& where);
    std::string path(std::string_view value, const std::string& where);

    std::string host_, localUser_, home_, includeDirectory_;
    Include include_;
    HostConfig out_;
    std::uint32_t seen_ = 0;
    unsigned files_ = 0;
    // File names with tokens stay as they are until finish(): %h, %p and %r need the result.
    std::vector<std::pair<std::string, std::string>> rawIdentities_, rawKnownHosts_;  // value, where
    std::string rawAgent_, rawAgentWhere_;
};

/// True when `text` matches the pattern list of a Host line: patterns with "*" and "?", divided by spaces or
/// commas; a pattern with "!" before it refuses the text.
bool matchHostPatterns(std::string_view patterns, std::string_view text) noexcept;

/// Reads a ProxyJump value: "[user@]host[:port]" divided by commas, or ssh:// forms. False for a bad value.
bool parseProxyJump(std::string_view value, std::vector<ConfigJump>& out);

/// Reads the value of -L or -R, and of LocalForward and RemoteForward with the two parts joined by ":":
/// "[bind_address:]port:host:hostport". An address with ":" is in "[" and "]". False for a bad value.
bool parseForward(std::string_view value, ConfigForward& out);

}  // namespace sshx
