// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

#include "sshx/known_hosts.hpp"

#include <cstring>

#include "base/encoding.hpp"
#include "crypt/hmac.hpp"
#include "hash/digests.hpp"
#include "sshx/host_key.hpp"

namespace sshx {

namespace {

constexpr std::size_t kMaxLine = 16 * 1024;

char lower(char c) noexcept { return c >= 'A' && c <= 'Z' ? char(c + 32) : c; }

std::string_view firstName(std::string_view list) noexcept { return list.substr(0, list.find(',')); }

/// The name of a host in the file: "host" for port 22, "[host]:port" for each other port. In lower case.
std::string fileName(std::string_view host, std::uint16_t port)
{
    std::string name(host);
    for (char& c : name)
        c = lower(c);
    return port == 22 ? name : "[" + name + "]:" + std::to_string(port);
}

/// Whether `text` matches `pattern`: * is each count of characters, ? is one character. No recursion: the loop
/// goes back to the last * when the text after it does not match.
bool matchPattern(std::string_view pattern, std::string_view text) noexcept
{
    std::size_t p = 0, t = 0, star = std::string_view::npos, mark = 0;
    while (t < text.size()) {
        if (p < pattern.size() && pattern[p] == '*') {
            star = p++;
            mark = t;
        } else if (p < pattern.size() && (pattern[p] == '?' || lower(pattern[p]) == text[t])) {
            ++p;
            ++t;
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

bool isBase64(std::string_view text) noexcept
{
    for (const char c : text) {
        if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/' || c == '='))
            return false;
    }
    return !text.empty();
}

std::string decode(std::string_view text)
{
    std::string out(base::base64MaxDecodedSize(text.size()), '\0');
    out.resize(base::base64Decode(text, reinterpret_cast<std::uint8_t*>(out.data())));
    return out;
}

/// A hashed host name: |1|salt|HMAC-SHA1(salt, name), the two in base64.
bool matchHashed(std::string_view field, const std::string& name)
{
    field.remove_prefix(3);
    const std::size_t bar = field.find('|');
    if (bar == std::string_view::npos || !isBase64(field.substr(0, bar)) || !isBase64(field.substr(bar + 1)))
        return false;
    const std::string salt = decode(field.substr(0, bar)), expected = decode(field.substr(bar + 1));
    std::uint8_t digest[hash::Sha1::kDigestBytes];
    crypto::Hmac<hash::Sha1> mac(salt.data(), salt.size());
    mac.update(name.data(), name.size());
    mac.finish(digest);
    return expected.size() == sizeof digest && std::memcmp(expected.data(), digest, sizeof digest) == 0;
}

/// The next field of `line`: the characters before a space or a tab. It removes the field and the blanks after it.
std::string_view takeField(std::string_view& line) noexcept
{
    const std::size_t end = line.find_first_of(" \t");
    const std::string_view field = line.substr(0, end);
    line.remove_prefix(end == std::string_view::npos ? line.size() : end);
    while (!line.empty() && (line[0] == ' ' || line[0] == '\t'))
        line.remove_prefix(1);
    return field;
}

Bytes bytesOf(const std::string& blob) noexcept
{
    return {reinterpret_cast<const std::uint8_t*>(blob.data()), blob.size()};
}

bool sameBlob(const std::string& blob, Bytes other) noexcept
{
    return blob.size() == other.size && (other.size == 0 || std::memcmp(blob.data(), other.data, other.size) == 0);
}

}  // namespace

void KnownHosts::add(std::string_view text)
{
    while (!text.empty()) {
        const std::size_t newline = text.find('\n');
        std::string_view line = text.substr(0, newline);
        text.remove_prefix(newline == std::string_view::npos ? text.size() : newline + 1);
        while (!line.empty() && (line.back() == '\r' || line.back() == ' ' || line.back() == '\t'))
            line.remove_suffix(1);
        while (!line.empty() && (line[0] == ' ' || line[0] == '\t'))
            line.remove_prefix(1);
        if (line.empty() || line[0] == '#' || line.size() > kMaxLine)
            continue;
        Entry entry;
        entry.marker = Marker::None;
        if (line[0] == '@') {
            const std::string_view marker = takeField(line);
            if (marker == "@revoked")
                entry.marker = Marker::Revoked;
            else if (marker == "@cert-authority")
                entry.marker = Marker::Authority;
            else
                continue;
        }
        const std::string_view hosts = takeField(line), type = takeField(line), key = takeField(line);
        if (hosts.empty() || type.empty() || !isBase64(key))
            continue;
        entry.blob = decode(key);
        if (keyBlobType(bytesOf(entry.blob)) != type)
            continue;
        entry.hosts = std::string(hosts);
        entries_.push_back(std::move(entry));
    }
}

bool KnownHosts::matches(const Entry& entry, const std::string& name) const
{
    const std::string_view hosts = entry.hosts;
    if (hosts.substr(0, 3) == "|1|")
        return matchHashed(hosts, name);
    // A list of patterns with commas between them. A pattern after ! that matches makes the line not match.
    bool found = false;
    std::string_view rest = hosts;
    while (!rest.empty()) {
        const std::size_t comma = rest.find(',');
        std::string_view pattern = rest.substr(0, comma);
        rest.remove_prefix(comma == std::string_view::npos ? rest.size() : comma + 1);
        const bool negated = !pattern.empty() && pattern[0] == '!';
        if (negated)
            pattern.remove_prefix(1);
        if (pattern.empty() || !matchPattern(pattern, name))
            continue;
        if (negated)
            return false;
        found = true;
    }
    return found;
}

template <class Visit>
void KnownHosts::each(const std::string& name, Visit visit) const
{
    for (const Entry& entry : entries_) {
        if (matches(entry, name))
            visit(entry);
    }
}

HostKeyStatus KnownHosts::check(std::string_view host, std::uint16_t port, Bytes keyBlob) const
{
    const std::string_view type = keyBlobType(keyBlob);
    bool known = false, changed = false, revoked = false;
    const auto visit = [&](const Entry& entry) {
        const bool same = sameBlob(entry.blob, keyBlob);
        if (entry.marker == Marker::Revoked)
            revoked = revoked || same;
        else if (entry.marker == Marker::None && same)
            known = true;
        else if (entry.marker == Marker::None && keyBlobType(bytesOf(entry.blob)) == type)
            changed = true;
    };
    each(fileName(host, port), visit);
    if (!known && !changed && port != 22)
        each(fileName(host, 22), visit);
    return revoked ? HostKeyStatus::Revoked : known ? HostKeyStatus::Known : changed ? HostKeyStatus::Changed : HostKeyStatus::Unknown;
}

std::string KnownHosts::algorithms(std::string_view host, std::uint16_t port) const
{
    std::string found;
    const auto visit = [&](const Entry& entry) {
        if (entry.marker != Marker::None)
            return;
        const std::string_view names = algorithmsOfKeyType(keyBlobType(bytesOf(entry.blob)));
        if (names.empty() || nameListHas(found, firstName(names)))
            return;
        if (!found.empty())
            found += ',';
        found += names;
    };
    each(fileName(host, port), visit);
    if (found.empty() && port != 22)
        each(fileName(host, 22), visit);
    // With an authority for the host: the certificate algorithms first. The host can also show a plain key, so
    // with no known key the list has each plain algorithm.
    bool authority = false;
    const auto mark = [&](const Entry& entry) { authority = authority || entry.marker == Marker::Authority; };
    each(fileName(host, port), mark);
    if (port != 22)
        each(fileName(host, 22), mark);
    if (authority)
        return std::string(kHostCertificateAlgorithms) + "," + (found.empty() ? std::string(kHostKeyAlgorithms) : orderedNames(found));
    return orderedNames(found);
}

/// The names of `found` in the sequence of the library, not of the file.
std::string KnownHosts::orderedNames(const std::string& found)
{
    std::string out;
    std::string_view all = kHostKeyAlgorithms;
    while (!all.empty()) {
        const std::string_view name = firstName(all);
        all.remove_prefix(name.size() == all.size() ? all.size() : name.size() + 1);
        if (nameListHas(found, name)) {
            if (!out.empty())
                out += ',';
            out += name;
        }
    }
    return out;
}

bool KnownHosts::isAuthority(std::string_view host, std::uint16_t port, Bytes keyBlob) const
{
    bool authority = false, revoked = false;
    const auto visit = [&](const Entry& entry) {
        const bool same = sameBlob(entry.blob, keyBlob);
        authority = authority || (entry.marker == Marker::Authority && same);
        revoked = revoked || (entry.marker == Marker::Revoked && same);
    };
    each(fileName(host, port), visit);
    if (port != 22)
        each(fileName(host, 22), visit);
    return authority && !revoked;
}

HostKeyStatus KnownHosts::checkCertificate(std::string_view host, std::uint16_t port, Bytes certificate, std::uint64_t now,
                                           std::string* reason) const
{
    const auto bad = [&](const char* text) {
        if (reason)
            *reason = text;
        return HostKeyStatus::BadCertificate;
    };
    Certificate parts;
    if (!readCertificate(certificate, parts))
        return bad("the certificate is not correct");
    if (parts.type != kHostCertificate)
        return bad("the certificate is not a host certificate");
    if (parts.criticalOptions.size != 0)
        return bad("the certificate has a critical option");
    if (now < parts.validAfter)
        return bad("the certificate is not good yet");
    if (now >= parts.validBefore)
        return bad("the time of the certificate is over");
    std::string name(host);
    for (char& c : name)
        c = lower(c);
    Reader principals(parts.principals);
    bool named = parts.principals.size == 0;
    while (!named && principals.left() != 0 && principals.ok())
        named = matchPattern(principals.string().text(), name);
    if (!named || !principals.ok())
        return bad("the certificate is not for this host");
    if (!verifyCertificate(parts))
        return bad("the signature of the authority is not good");

    // A @revoked line with the certificate, the key in it, or the authority.
    std::uint8_t plain[2048];
    const Bytes key{plain, certificateKeyBlob(parts, plain, sizeof plain)};
    bool revoked = false, authority = false;
    const auto visit = [&](const Entry& entry) {
        if (entry.marker == Marker::Revoked)
            revoked = revoked || sameBlob(entry.blob, certificate) || sameBlob(entry.blob, key) || sameBlob(entry.blob, parts.authority);
        else if (entry.marker == Marker::Authority)
            authority = authority || sameBlob(entry.blob, parts.authority);
    };
    each(fileName(host, port), visit);
    if (port != 22)
        each(fileName(host, 22), visit);
    if (revoked)
        return HostKeyStatus::Revoked;
    return authority ? HostKeyStatus::Known : bad("no @cert-authority line of the host has the authority of the certificate");
}

std::string knownHostsLine(std::string_view host, std::uint16_t port, Bytes keyBlob)
{
    std::string key(base::base64Size(keyBlob.size), '\0');
    base::base64Encode(keyBlob.data, keyBlob.size, key.data());
    return fileName(host, port) + " " + std::string(keyBlobType(keyBlob)) + " " + key + "\n";
}

}  // namespace sshx
