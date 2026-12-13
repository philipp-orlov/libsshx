// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

#include "sshx/config.hpp"

#include <cctype>

namespace sshx {

namespace {

constexpr unsigned kMaxIncludeDepth = 16;   // as OpenSSH
constexpr unsigned kMaxFiles = 256;
constexpr std::size_t kMaxWarnings = 100;

enum Keyword : std::uint32_t
{
    kHostName = 1u << 0,
    kUser = 1u << 1,
    kPort = 1u << 2,
    kIdentitiesOnly = 1u << 3,
    kIdentityAgent = 1u << 4,
    kProxyJump = 1u << 5,
    kUserKnownHostsFile = 1u << 6,
    kStrictHostKeyChecking = 1u << 7,
    kServerAliveInterval = 1u << 8,
    kServerAliveCountMax = 1u << 9,
    kConnectTimeout = 1u << 10,
    kForwardAgent = 1u << 11,
    kSetEnv = 1u << 12,
};

std::string lower(std::string_view text)
{
    std::string out(text);
    for (char& c : out)
        c = char(std::tolower(static_cast<unsigned char>(c)));
    return out;
}

bool isBlank(char c) noexcept { return c == ' ' || c == '\t' || c == '\r' || c == '\f'; }

/// Divides a line into words as OpenSSH: blanks divide, double quotes keep blanks, "#" starts a comment. The first
/// word can end with "=". False for a quote with no end.
bool splitLine(std::string_view text, std::vector<std::string>& words)
{
    std::size_t at = 0;
    while (at < text.size()) {
        while (at < text.size() && (isBlank(text[at]) || (words.size() == 1 && text[at] == '=')))
            ++at;
        if (at == text.size() || text[at] == '#')
            break;
        std::string word;
        bool quoted = false;
        for (; at < text.size(); ++at) {
            const char c = text[at];
            if (c == '"') {
                quoted = !quoted;
            } else if (c == '\\' && at + 1 < text.size() && (text[at + 1] == '"' || text[at + 1] == '\\')) {
                word += text[++at];
            } else if (!quoted && (isBlank(c) || (words.empty() && c == '='))) {
                break;
            } else {
                word += c;
            }
        }
        if (quoted)
            return false;
        words.push_back(std::move(word));
    }
    return true;
}

bool matchPattern(std::string_view pattern, std::string_view text) noexcept
{
    // The loop with one point to go back to: no recursion, so a long pattern cannot use much stack or time.
    std::size_t p = 0, t = 0, star = std::string_view::npos, mark = 0;
    while (t < text.size()) {
        if (p < pattern.size() && (pattern[p] == '?' || pattern[p] == text[t])) {
            ++p;
            ++t;
        } else if (p < pattern.size() && pattern[p] == '*') {
            star = p++;
            mark = t;
        } else if (star != std::string_view::npos) {
            p = star + 1;
            t = ++mark;
        } else {
            return false;
        }
    }
    while (p < pattern.size() && pattern[p] == '*')
        ++p;
    return p == pattern.size();
}

bool readNumber(std::string_view text, unsigned long maximum, unsigned long& out) noexcept
{
    if (text.empty() || text.size() > 10)
        return false;
    unsigned long value = 0;
    for (const char c : text) {
        if (c < '0' || c > '9')
            return false;
        value = value * 10 + static_cast<unsigned long>(c - '0');
    }
    out = value;
    return value <= maximum;
}

bool readPort(std::string_view text, std::uint16_t& out) noexcept
{
    unsigned long value = 0;
    if (!readNumber(text, 65535, value) || value == 0)
        return false;
    out = std::uint16_t(value);
    return true;
}

/// A time of OpenSSH: seconds, or numbers with the units s, m, h, d, w ("1h30m").
bool readTime(std::string_view text, unsigned& out) noexcept
{
    unsigned long total = 0;
    std::size_t at = 0;
    if (text.empty())
        return false;
    while (at < text.size()) {
        std::size_t end = at;
        while (end < text.size() && text[end] >= '0' && text[end] <= '9')
            ++end;
        unsigned long value = 0;
        if (!readNumber(text.substr(at, end - at), 100000000, value))
            return false;
        unsigned long unit = 1;
        if (end < text.size()) {
            switch (std::tolower(static_cast<unsigned char>(text[end]))) {
                case 's': unit = 1; break;
                case 'm': unit = 60; break;
                case 'h': unit = 3600; break;
                case 'd': unit = 86400; break;
                case 'w': unit = 604800; break;
                default: return false;
            }
            ++end;
        }
        total += value * unit;
        if (total > 100000000)
            return false;
        at = end;
    }
    out = unsigned(total);
    return true;
}

bool readFlag(std::string_view text, bool& out)
{
    const std::string value = lower(text);
    if (value == "yes" || value == "true")
        out = true;
    else if (value == "no" || value == "false")
        out = false;
    else
        return false;
    return true;
}

/// Takes "host" or "[host]" from the start of `text`, to the next ":" or the end. False for a bad form.
bool takeAddress(std::string_view& text, std::string& out)
{
    if (!text.empty() && text[0] == '[') {
        const std::size_t end = text.find(']');
        if (end == std::string_view::npos)
            return false;
        out = std::string(text.substr(1, end - 1));
        text.remove_prefix(end + 1);
    } else {
        const std::size_t end = text.find(':');
        out = std::string(text.substr(0, end));
        text.remove_prefix(end == std::string_view::npos ? text.size() : end);
    }
    if (!text.empty()) {
        if (text[0] != ':')
            return false;
        text.remove_prefix(1);
        if (text.empty())
            return false;
    }
    return true;
}

}  // namespace

bool matchHostPatterns(std::string_view patterns, std::string_view text) noexcept
{
    bool matched = false;
    std::size_t at = 0;
    while (at < patterns.size()) {
        std::size_t end = at;
        while (end < patterns.size() && patterns[end] != ',' && !isBlank(patterns[end]))
            ++end;
        std::string_view pattern = patterns.substr(at, end - at);
        at = end + 1;
        if (pattern.empty())
            continue;
        const bool refuse = pattern[0] == '!';
        if (refuse)
            pattern.remove_prefix(1);
        if (matchPattern(pattern, text)) {
            if (refuse)
                return false;
            matched = true;
        }
    }
    return matched;
}

bool parseProxyJump(std::string_view value, std::vector<ConfigJump>& out)
{
    out.clear();
    std::size_t at = 0;
    while (at <= value.size()) {
        std::size_t end = value.find(',', at);
        if (end == std::string_view::npos)
            end = value.size();
        std::string_view item = value.substr(at, end - at);
        at = end + 1;
        if (item.substr(0, 6) == "ssh://") {
            item.remove_prefix(6);
            if (!item.empty() && item.back() == '/')
                item.remove_suffix(1);
        }
        ConfigJump jump;
        const std::size_t user = item.rfind('@');
        if (user != std::string_view::npos) {
            jump.user = std::string(item.substr(0, user));
            item.remove_prefix(user + 1);
            if (jump.user.empty())
                return false;
        }
        // "host", "host:port", "[address]:port", or an IPv6 address with no port.
        if (!item.empty() && item[0] != '[' && item.find(':') != item.rfind(':')) {
            jump.host = std::string(item);
        } else {
            if (!takeAddress(item, jump.host))
                return false;
            if (!item.empty() && !readPort(item, jump.port))
                return false;
        }
        if (jump.host.empty() || jump.host[0] == '-')
            return false;
        out.push_back(std::move(jump));
    }
    return !out.empty();
}

bool parseForward(std::string_view value, ConfigForward& out)
{
    // The parts, from the end: hostport, host, port, and possibly the bind address.
    std::string parts[4];
    int count = 0;
    while (!value.empty()) {
        if (count == 4 || !takeAddress(value, parts[count]))
            return false;
        ++count;
    }
    if (count != 3 && count != 4)
        return false;
    const int first = count - 3;
    out.bindAddress = first ? parts[0] : std::string();
    out.host = parts[first + 1];
    return readPort(parts[first], out.bindPort) && readPort(parts[first + 2], out.port) && !out.host.empty() &&
           !(first && out.bindAddress.empty());
}

Config::Config(std::string_view host, std::string_view user, std::string_view localUser, std::string_view home,
               Include include)
    : host_(host), localUser_(localUser), home_(home), include_(std::move(include))
{
    if (!user.empty()) {
        out_.user = std::string(user);
        seen_ |= kUser;
    }
}

void Config::warn(const ConfigFile& file, unsigned number, const std::string& text)
{
    if (out_.warnings.size() < kMaxWarnings)
        out_.warnings.push_back(file.name + " line " + std::to_string(number) + ": " + text);
}

void Config::read(const ConfigFile& file, std::string_view includeDirectory)
{
    includeDirectory_ = std::string(includeDirectory);
    readFile(file, true, 0);
}

void Config::readFile(const ConfigFile& file, bool outerActive, unsigned depth)
{
    if (++files_ > kMaxFiles)
        return;
    bool active = outerActive;
    std::string_view text = file.text;
    unsigned number = 0;
    while (!text.empty()) {
        const std::size_t end = text.find('\n');
        const std::string_view one = text.substr(0, end);
        text.remove_prefix(end == std::string_view::npos ? text.size() : end + 1);
        line(file, ++number, one, active, outerActive, depth);
    }
}

void Config::line(const ConfigFile& file, unsigned number, std::string_view text, bool& active, bool outerActive,
                  unsigned depth)
{
    std::vector<std::string> words;
    if (!splitLine(text, words)) {
        warn(file, number, "a quote has no end; the line is ignored");
        return;
    }
    if (words.empty())
        return;
    const std::string keyword = lower(words[0]);
    const std::size_t values = words.size() - 1;
    const auto first = [&](std::uint32_t flag) {
        // True when this line gives the value: the block applies and no line before gave one.
        if (!active || (seen_ & flag))
            return false;
        return true;
    };
    const auto bad = [&] { warn(file, number, "bad value for " + words[0] + "; the line is ignored"); };

    if (keyword == "host") {
        // A Host line in an included file cannot apply when the Include line does not.
        active = false;
        bool refused = false;
        for (std::size_t i = 1; i < words.size(); ++i) {
            const std::string_view pattern = words[i];
            if (!pattern.empty() && pattern[0] == '!') {
                refused = refused || matchHostPatterns(pattern.substr(1), host_);
            } else if (matchHostPatterns(pattern, host_)) {
                active = true;
            }
        }
        active = active && !refused && outerActive;
        return;
    }
    if (keyword == "match") {
        active = outerActive && values > 0;
        for (std::size_t i = 1; i < words.size() && active; i += 2) {
            const std::string criterion = lower(words[i]);
            if ((criterion != "host" && criterion != "user") || i + 1 >= words.size()) {
                warn(file, number, "Match " + words[i] + " is not supported; the block does not apply");
                active = false;
            } else if (criterion == "host") {
                active = matchHostPatterns(words[i + 1], (seen_ & kHostName) ? out_.hostName : host_);
            } else {
                active = matchHostPatterns(words[i + 1], (seen_ & kUser) ? out_.user : localUser_);
            }
        }
        if (values == 0)
            warn(file, number, "Match has no criterion; the block does not apply");
        return;
    }
    if (!active)
        return;
    if (values == 0) {
        warn(file, number, words[0] + " has no value; the line is ignored");
        return;
    }
    const std::string where = file.name + " line " + std::to_string(number);
    const std::string& value = words[1];

    if (keyword == "include") {
        if (depth >= kMaxIncludeDepth) {
            warn(file, number, "too many levels of Include; the line is ignored");
            return;
        }
        if (!include_)
            return;
        for (std::size_t i = 1; i < words.size(); ++i) {
            std::string pattern = path(words[i], where);
            if (pattern.empty() || pattern[0] != '/')
                pattern = includeDirectory_ + "/" + pattern;
            for (const ConfigFile& included : include_(pattern))
                readFile(included, active, depth + 1);
        }
    } else if (keyword == "hostname") {
        if (first(kHostName)) {
            seen_ |= kHostName;
            out_.hostName = expand(value, true, where);
        }
    } else if (keyword == "user") {
        if (first(kUser)) {
            seen_ |= kUser;
            out_.user = value;
        }
    } else if (keyword == "port") {
        if (first(kPort)) {
            if (readPort(value, out_.port))
                seen_ |= kPort;
            else
                bad();
        }
    } else if (keyword == "identityfile") {
        rawIdentities_.emplace_back(value, where);
    } else if (keyword == "identitiesonly") {
        if (first(kIdentitiesOnly)) {
            if (readFlag(value, out_.identitiesOnly))
                seen_ |= kIdentitiesOnly;
            else
                bad();
        }
    } else if (keyword == "identityagent") {
        if (first(kIdentityAgent)) {
            seen_ |= kIdentityAgent;
            rawAgent_ = value;
            rawAgentWhere_ = where;
        }
    } else if (keyword == "proxyjump") {
        if (first(kProxyJump)) {
            if (lower(value) == "none") {
                seen_ |= kProxyJump;
            } else if (parseProxyJump(value, out_.proxyJump)) {
                seen_ |= kProxyJump;
            } else {
                out_.proxyJump.clear();
                bad();
            }
        }
    } else if (keyword == "userknownhostsfile") {
        if (first(kUserKnownHostsFile)) {
            seen_ |= kUserKnownHostsFile;
            for (std::size_t i = 1; i < words.size(); ++i)
                rawKnownHosts_.emplace_back(words[i], where);
        }
    } else if (keyword == "stricthostkeychecking") {
        if (first(kStrictHostKeyChecking)) {
            const std::string choice = lower(value);
            seen_ |= kStrictHostKeyChecking;
            if (choice == "yes" || choice == "true")
                out_.strictHostKeys = StrictHostKeys::Yes;
            else if (choice == "no" || choice == "false" || choice == "off")
                out_.strictHostKeys = StrictHostKeys::No;
            else if (choice == "ask")
                out_.strictHostKeys = StrictHostKeys::Ask;
            else if (choice == "accept-new")
                out_.strictHostKeys = StrictHostKeys::AcceptNew;
            else {
                seen_ &= ~std::uint32_t(kStrictHostKeyChecking);
                bad();
            }
        }
    } else if (keyword == "serveraliveinterval") {
        if (first(kServerAliveInterval)) {
            if (readTime(value, out_.serverAliveInterval))
                seen_ |= kServerAliveInterval;
            else
                bad();
        }
    } else if (keyword == "serveralivecountmax") {
        if (first(kServerAliveCountMax)) {
            unsigned long count = 0;
            if (readNumber(value, 1000000, count)) {
                seen_ |= kServerAliveCountMax;
                out_.serverAliveCountMax = unsigned(count);
            } else {
                bad();
            }
        }
    } else if (keyword == "connecttimeout") {
        if (first(kConnectTimeout)) {
            if (lower(value) == "none" || readTime(value, out_.connectTimeout))
                seen_ |= kConnectTimeout;
            else
                bad();
        }
    } else if (keyword == "forwardagent") {
        if (first(kForwardAgent)) {
            if (readFlag(value, out_.forwardAgent))
                seen_ |= kForwardAgent;
            else
                warn(file, number, "ForwardAgent with a socket is not supported; the line is ignored");
        }
    } else if (keyword == "localforward" || keyword == "remoteforward") {
        ConfigForward forward;
        if (values == 2 && parseForward(value + ":" + words[2], forward))
            (keyword == "localforward" ? out_.localForwards : out_.remoteForwards).push_back(std::move(forward));
        else
            warn(file, number, words[0] + " with this form is not supported; the line is ignored");
    } else if (keyword == "setenv") {
        if (first(kSetEnv)) {
            seen_ |= kSetEnv;
            for (std::size_t i = 1; i < words.size(); ++i) {
                const std::size_t equal = words[i].find('=');
                if (equal == std::string::npos || equal == 0)
                    bad();
                else
                    out_.setEnv.emplace_back(words[i].substr(0, equal), words[i].substr(equal + 1));
            }
        }
    } else {
        warn(file, number, "the keyword " + words[0] + " is not supported; the line is ignored");
    }
}

std::string Config::expand(std::string_view value, bool hostOnly, const std::string& where)
{
    std::string out;
    for (std::size_t i = 0; i < value.size(); ++i) {
        if (value[i] != '%' || i + 1 == value.size()) {
            out += value[i];
            continue;
        }
        const char token = value[++i];
        if (token == '%')
            out += '%';
        else if (token == 'h')
            out += hostOnly ? host_ : out_.hostName;
        else if (token == 'p' && !hostOnly)
            out += std::to_string(out_.port);
        else if (token == 'r' && !hostOnly)
            out += out_.user;
        else if (token == 'u' && !hostOnly)
            out += localUser_;
        else if (token == 'd' && !hostOnly)
            out += home_;
        else {
            if (out_.warnings.size() < kMaxWarnings)
                out_.warnings.push_back(where + ": the token %" + std::string(1, token) + " is not supported here");
            out += '%';
            out += token;
        }
    }
    return out;
}

std::string Config::path(std::string_view value, const std::string& where)
{
    std::string out = expand(value, false, where);
    if (out == "~" || out.compare(0, 2, "~/") == 0)
        out = home_ + out.substr(1);
    return out;
}

HostConfig Config::finish()
{
    if (out_.hostName.empty())
        out_.hostName = host_;
    if (out_.user.empty())
        out_.user = localUser_;
    for (const auto& [value, where] : rawIdentities_) {
        std::string file = path(value, where);
        bool known = lower(value) == "none";
        for (const std::string& other : out_.identityFiles)
            known = known || other == file;
        if (!known)
            out_.identityFiles.push_back(std::move(file));
    }
    for (const auto& [value, where] : rawKnownHosts_)
        out_.userKnownHostsFiles.push_back(path(value, where));
    if (!rawAgent_.empty()) {
        const bool name = rawAgent_ == "none" || rawAgent_ == "SSH_AUTH_SOCK" || rawAgent_[0] == '$';
        out_.identityAgent = name ? rawAgent_ : path(rawAgent_, rawAgentWhere_);
    }
    return std::move(out_);
}

}  // namespace sshx
