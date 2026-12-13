// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// fuzz_known_hosts: the known_hosts reader. The first byte gives the port; the bytes to the first zero byte are the
// host; the other bytes are the text of the file. The fuzzer asks for the status of one fixed key. It also gives the
// text as a certificate to the certificate reader and to checkCertificate.
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <string>

#include "sshx/host_key.hpp"
#include "sshx/known_hosts.hpp"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size)
{
    if (size < 2)
        return 0;
    const std::uint16_t port = data[0] & 1 ? 22 : std::uint16_t(2000 + data[0]);
    const auto* zero = static_cast<const std::uint8_t*>(std::memchr(data + 1, 0, size - 1));
    const std::size_t hostSize = zero ? std::size_t(zero - data - 1) : size - 1;
    const std::string host(reinterpret_cast<const char*>(data + 1), hostSize);
    const std::size_t at = zero ? 2 + hostSize : size;
    const std::string text(reinterpret_cast<const char*>(data + at), size - at);

    sshx::KnownHosts hosts;
    hosts.add(text);
    static const std::uint8_t kKey[] = {0, 0, 0, 11, 's', 's', 'h', '-', 'e', 'd', '2', '5', '5', '1', '9', 0, 0, 0, 4, 1, 2, 3, 4};
    const sshx::HostKeyStatus status = hosts.check(host, port, {kKey, sizeof kKey});
    const std::string algorithms = hosts.algorithms(host, port);
    hosts.isAuthority(host, port, {kKey, sizeof kKey});
    const sshx::Bytes blob{data + at, size - at};
    sshx::Certificate certificate;
    if (sshx::readCertificate(blob, certificate)) {
        std::uint8_t plain[4096];
        sshx::certificateKeyBlob(certificate, plain, sizeof plain);
        sshx::verifyCertificate(certificate);
    }
    // No authority line can make a certificate with a bad signature known.
    if (hosts.checkCertificate(host, port, blob, data[0]) == sshx::HostKeyStatus::Known)
        std::abort();
    static const std::uint8_t kSignature[] = {0, 0, 0, 11, 's', 's', 'h', '-', 'e', 'd', '2', '5', '5', '1', '9', 0, 0, 0, 1, 0};
    if (sshx::verifySignature("ssh-ed25519-cert-v01@openssh.com", blob, {kSignature, sizeof kSignature}, {kKey, sizeof kKey}))
        std::abort();
    // A known key is in a line of the host, so the host has algorithms.
    if (status == sshx::HostKeyStatus::Known && algorithms.empty())
        std::abort();
    // The line that the library writes is a line that the library reads.
    if (!host.empty() && host.find_first_of(" \t\r\n,*?!|#@[]") == std::string::npos) {
        sshx::KnownHosts own;
        own.add(sshx::knownHostsLine(host, port, {kKey, sizeof kKey}));
        if (own.check(host, port, {kKey, sizeof kKey}) != sshx::HostKeyStatus::Known)
            std::abort();
    }
    return 0;
}
