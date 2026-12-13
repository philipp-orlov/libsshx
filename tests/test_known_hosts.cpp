// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// KnownHosts: plain and hashed names, patterns, ports, markers, changed and revoked keys. The keys are public keys
// of throwaway ssh-keygen keys. Python's hmac module made the hashed names.
#include <string>

#include "base/encoding.hpp"
#include "fake_server.hpp"
#include "mini_test.hpp"
#include "sshx/host_key.hpp"
#include "sshx/known_hosts.hpp"

using sshx::HostKeyStatus;
using sshx::KnownHosts;

namespace {

// Public keys: two Ed25519 keys, an RSA key, an ECDSA P-256 key.
const std::string kEd1 = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDiHAsaAY3X2pYRECdOF3IsasSumA5jSWnXaDPFQ4fsX";
const std::string kEd2 = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIKMSXqrRwSBX+nGlNsp+b3aDPXZTYvoCypbtgN5l2m5";
const std::string kRsa =
    "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQCdo4xV2nVoidXQocMU+Ejp72eu/aLD0HFZjAJS1+YKPAZhKo2vP275aSehPi6x"
    "F0ZQwsus5xUrymzZE4koRToOzWyHQE3s7S2R3lzq8jxrqgRhcjPMVnDZ+6x+4QxmiguhrIFpimhFFfUZOlqNND4reKlCd0nuV9zX"
    "T+05cMP+qRc1RUjUyb1rqECui2UoAx84zIYRU39l15TRGTj8j6xHsEQwtoRcOjG1QB39xKIVa+lRhXKm+MElapEbwZdweQc530+A"
    "yIoldsbHnaruswf1xM2B/JTwX6uI+A5QR5/MkienIoEZfSN44GUwU+bt3x03BAMVHaphqEn3/oAw/lcpet19SMsuRbbvTo6JWpa+"
    "Ps5zuE9HWRPKpfbirPPLWaNnSayEpc8I3U+EerHOLC6Hh0fcZx6zS7NBrZo77LlSJn8tp48iYL8e4Zqau5MRWtIS1d2r0FxhTUZK"
    "+083XbZTgDhSLIapnbdG70fDpRWumlD++jgYXpa9cUKmLDzWf2U=";
const std::string kEcdsa =
    "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBAHRyIoVSMYHIQnH4EnKPKLu2f8i"
    "2UTpxBCdZZg8chC5BOonhBQ9uFka0flUDGYFiEeRAw0Hs+/7zjNgrD6xiHM=";

std::string blobOf(const std::string& key)
{
    return base::base64Decode(key.substr(key.find(' ') + 1));
}

HostKeyStatus check(const KnownHosts& hosts, const char* host, std::uint16_t port, const std::string& key)
{
    const std::string blob = blobOf(key);
    return hosts.check(host, port, {reinterpret_cast<const std::uint8_t*>(blob.data()), blob.size()});
}

}  // namespace

TEST(plainNames)
{
    KnownHosts hosts;
    hosts.add("# a comment\n\n"
              "alpha.example.com,10.0.0.5 " + kEd1 + " a comment with words\n"
              "  beta.example.com\t" + kRsa + "\r\n"
              "beta.example.com " + kEcdsa);  // no newline at the end
    CHECK_EQ(hosts.size(), std::size_t(3));
    CHECK(check(hosts, "alpha.example.com", 22, kEd1) == HostKeyStatus::Known);
    CHECK(check(hosts, "ALPHA.example.com", 22, kEd1) == HostKeyStatus::Known);
    CHECK(check(hosts, "10.0.0.5", 22, kEd1) == HostKeyStatus::Known);
    CHECK(check(hosts, "alpha.example.com", 22, kEd2) == HostKeyStatus::Changed);
    CHECK(check(hosts, "alpha.example.com", 22, kRsa) == HostKeyStatus::Unknown);  // no key of this type
    CHECK(check(hosts, "gamma.example.com", 22, kEd1) == HostKeyStatus::Unknown);
    CHECK(check(hosts, "alpha.example.co", 22, kEd1) == HostKeyStatus::Unknown);
    CHECK(check(hosts, "beta.example.com", 22, kRsa) == HostKeyStatus::Known);
    CHECK(check(hosts, "beta.example.com", 22, kEcdsa) == HostKeyStatus::Known);
    CHECK(check(hosts, "beta.example.com", 22, kEd1) == HostKeyStatus::Unknown);

    CHECK_EQ(hosts.algorithms("alpha.example.com", 22), std::string("ssh-ed25519"));
    CHECK_EQ(hosts.algorithms("beta.example.com", 22), std::string("ecdsa-sha2-nistp256,rsa-sha2-512,rsa-sha2-256"));
    CHECK_EQ(hosts.algorithms("gamma.example.com", 22), std::string());
}

TEST(ports)
{
    KnownHosts hosts;
    hosts.add("[alpha.example.com]:2222 " + kEd1 + "\n"
              "beta.example.com " + kEd2 + "\n"
              "[gamma.example.com]:2222 " + kEd1 + "\n"
              "gamma.example.com " + kEd2 + "\n");
    CHECK(check(hosts, "alpha.example.com", 2222, kEd1) == HostKeyStatus::Known);
    CHECK(check(hosts, "alpha.example.com", 2222, kEd2) == HostKeyStatus::Changed);
    CHECK(check(hosts, "alpha.example.com", 22, kEd1) == HostKeyStatus::Unknown);
    CHECK(check(hosts, "alpha.example.com", 2223, kEd1) == HostKeyStatus::Unknown);
    // A key of the plain host is known for each port that has no line of its own.
    CHECK(check(hosts, "beta.example.com", 2222, kEd2) == HostKeyStatus::Known);
    CHECK(check(hosts, "beta.example.com", 2222, kEd1) == HostKeyStatus::Changed);
    CHECK_EQ(hosts.algorithms("beta.example.com", 2222), std::string("ssh-ed25519"));
    // The line of the port decides when there is one.
    CHECK(check(hosts, "gamma.example.com", 2222, kEd1) == HostKeyStatus::Known);
    CHECK(check(hosts, "gamma.example.com", 2222, kEd2) == HostKeyStatus::Changed);
}

TEST(patterns)
{
    KnownHosts hosts;
    hosts.add("*.example.com,!bad.example.com,192.168.1.? " + kEd1 + "\n"
              "h*t*e " + kEd2 + "\n");
    CHECK(check(hosts, "a.example.com", 22, kEd1) == HostKeyStatus::Known);
    CHECK(check(hosts, "a.b.example.com", 22, kEd1) == HostKeyStatus::Known);
    CHECK(check(hosts, "example.com", 22, kEd1) == HostKeyStatus::Unknown);
    CHECK(check(hosts, "bad.example.com", 22, kEd1) == HostKeyStatus::Unknown);
    CHECK(check(hosts, "192.168.1.7", 22, kEd1) == HostKeyStatus::Known);
    CHECK(check(hosts, "192.168.1.77", 22, kEd1) == HostKeyStatus::Unknown);
    CHECK(check(hosts, "hostname", 22, kEd2) == HostKeyStatus::Known);
    CHECK(check(hosts, "hte", 22, kEd2) == HostKeyStatus::Known);
    CHECK(check(hosts, "hostnam", 22, kEd2) == HostKeyStatus::Unknown);
    // A pattern with many stars and a long name ends in a short time.
    KnownHosts slow;
    slow.add("*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*b " + kEd1 + "\n");
    CHECK(check(slow, std::string(4000, 'a').c_str(), 22, kEd1) == HostKeyStatus::Unknown);
}

TEST(hashedNames)
{
    // hashed.example.com with the first key, and [hashed.example.com]:2222 with the second key.
    KnownHosts hosts;
    hosts.add("|1|AAECAwQFBgcICQoLDA0ODxAREhM=|tfTk2zfUwEOJq8/nQE8s/gLfc58= ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDiHAsaAY3X2pYRECdOF3IsasSumA5jSWnXaDPFQ4fsX\n"
              "|1|KCkqKywtLi8wMTIzNDU2Nzg5Ojs=|XnHFNfIGyQGoI+gKdpQ/XVH+ykE= ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIKMSXqrRwSBX+nGlNsp+b3aDPXZTYvoCypbtgN5l2m5\n");
    CHECK_EQ(hosts.size(), std::size_t(2));
    CHECK(check(hosts, "hashed.example.com", 22, kEd1) == HostKeyStatus::Known);
    CHECK(check(hosts, "hashed.example.com", 22, kEd2) == HostKeyStatus::Changed);
    CHECK(check(hosts, "hashed.example.com", 2222, kEd2) == HostKeyStatus::Known);
    CHECK(check(hosts, "hashed.example.com", 2222, kEd1) == HostKeyStatus::Changed);
    CHECK(check(hosts, "other.example.com", 22, kEd1) == HostKeyStatus::Unknown);
    CHECK_EQ(hosts.algorithms("hashed.example.com", 22), std::string("ssh-ed25519"));
}

TEST(markers)
{
    KnownHosts hosts;
    hosts.add("alpha.example.com " + kEd1 + "\n"
              "@revoked * " + kEd1 + "\n"
              "@revoked beta.example.com " + kEd2 + "\n"
              "@cert-authority *.example.com " + kRsa + "\n"
              "@other alpha.example.com " + kEcdsa + "\n");
    CHECK_EQ(hosts.size(), std::size_t(4));
    // A revoked key is refused, also when a line knows it.
    CHECK(check(hosts, "alpha.example.com", 22, kEd1) == HostKeyStatus::Revoked);
    CHECK(check(hosts, "gamma.example.com", 22, kEd1) == HostKeyStatus::Revoked);
    CHECK(check(hosts, "beta.example.com", 22, kEd2) == HostKeyStatus::Revoked);
    CHECK(check(hosts, "alpha.example.com", 22, kEd2) == HostKeyStatus::Changed);
    // The key of a certificate authority is not a host key.
    CHECK(check(hosts, "alpha.example.com", 22, kRsa) == HostKeyStatus::Unknown);
    // With an authority for the host: the certificate algorithms, then the algorithms of the known keys, or each
    // plain algorithm when no key is known.
    const std::string certificates(sshx::kHostCertificateAlgorithms);
    CHECK_EQ(hosts.algorithms("alpha.example.com", 22), certificates + ",ssh-ed25519");
    CHECK_EQ(hosts.algorithms("gamma.example.com", 22), certificates + "," + std::string(sshx::kHostKeyAlgorithms));
    CHECK_EQ(hosts.algorithms("gamma.example.com", 2200), certificates + "," + std::string(sshx::kHostKeyAlgorithms));
    CHECK_EQ(hosts.algorithms("alpha.example.org", 22), std::string());
    const std::string rsa = blobOf(kRsa), ed = blobOf(kEd1);
    CHECK(hosts.isAuthority("alpha.example.com", 22, {reinterpret_cast<const std::uint8_t*>(rsa.data()), rsa.size()}));
    CHECK(!hosts.isAuthority("alpha.example.org", 22, {reinterpret_cast<const std::uint8_t*>(rsa.data()), rsa.size()}));
    CHECK(!hosts.isAuthority("alpha.example.com", 22, {reinterpret_cast<const std::uint8_t*>(ed.data()), ed.size()}));
}

TEST(certificates)
{
    using sshx_test::ByteVector;
    using sshx_test::CertificateOptions;
    const crypto::Ed25519Key authority = sshx_test::FakeServer::authority();
    std::uint8_t seed[32] = {1, 2, 3};
    const crypto::Ed25519Key hostKey(seed);
    const auto line = [](const ByteVector& blob) {
        std::string text(base::base64Size(blob.size()), '\0');
        base::base64Encode(blob.data(), blob.size(), text.data());
        return "ssh-ed25519 " + text + "\n";
    };
    const std::string authorityLine = line(sshx_test::ed25519Blob(authority.publicKey()));
    const std::string hostLine = line(sshx_test::ed25519Blob(hostKey.publicKey()));
    KnownHosts hosts;
    hosts.add("@cert-authority *.example.com,10.0.0.* " + authorityLine);
    std::string reason;
    const auto status = [&](const KnownHosts& known, const char* host, std::uint16_t port, const CertificateOptions& options,
                            std::uint64_t now = 1500) {
        const ByteVector certificate = sshx_test::makeCertificate(hostKey.publicKey(), authority, options);
        reason.clear();
        return known.checkCertificate(host, port, {certificate.data(), certificate.size()}, now, &reason);
    };

    CertificateOptions options;
    CHECK(status(hosts, "alpha.example.com", 22, options) == HostKeyStatus::Known);
    CHECK(status(hosts, "Alpha.Example.com", 2222, options) == HostKeyStatus::Known);  // the line of the plain host
    CHECK(status(hosts, "alpha.example.org", 22, options) == HostKeyStatus::BadCertificate);
    CHECK_EQ(reason, std::string("no @cert-authority line of the host has the authority of the certificate"));

    // The principals: the names of the hosts, with * and ?.
    options.principals = {"beta.example.com", "alpha.example.com"};
    CHECK(status(hosts, "alpha.example.com", 22, options) == HostKeyStatus::Known);
    CHECK(status(hosts, "ALPHA.example.com", 22, options) == HostKeyStatus::Known);
    CHECK(status(hosts, "gamma.example.com", 22, options) == HostKeyStatus::BadCertificate);
    CHECK_EQ(reason, std::string("the certificate is not for this host"));
    options.principals = {"*.example.com"};
    CHECK(status(hosts, "gamma.example.com", 22, options) == HostKeyStatus::Known);
    CHECK(status(hosts, "10.0.0.5", 22, options) == HostKeyStatus::BadCertificate);
    options.principals.clear();

    // The time: from validAfter to validBefore - 1.
    options.validAfter = 1000;
    options.validBefore = 2000;
    CHECK(status(hosts, "alpha.example.com", 22, options, 999) == HostKeyStatus::BadCertificate);
    CHECK_EQ(reason, std::string("the certificate is not good yet"));
    CHECK(status(hosts, "alpha.example.com", 22, options, 1000) == HostKeyStatus::Known);
    CHECK(status(hosts, "alpha.example.com", 22, options, 1999) == HostKeyStatus::Known);
    CHECK(status(hosts, "alpha.example.com", 22, options, 2000) == HostKeyStatus::BadCertificate);
    CHECK_EQ(reason, std::string("the time of the certificate is over"));
    options = CertificateOptions();

    options.type = 1;  // a user certificate
    CHECK(status(hosts, "alpha.example.com", 22, options) == HostKeyStatus::BadCertificate);
    CHECK_EQ(reason, std::string("the certificate is not a host certificate"));
    options = CertificateOptions();
    options.criticalOption = "force-command";
    CHECK(status(hosts, "alpha.example.com", 22, options) == HostKeyStatus::BadCertificate);
    CHECK_EQ(reason, std::string("the certificate has a critical option"));
    options = CertificateOptions();
    options.badSignature = true;
    CHECK(status(hosts, "alpha.example.com", 22, options) == HostKeyStatus::BadCertificate);
    CHECK_EQ(reason, std::string("the signature of the authority is not good"));
    options = CertificateOptions();

    // A certificate with one byte less or one byte more, and a plain key.
    ByteVector certificate = sshx_test::makeCertificate(hostKey.publicKey(), authority, options);
    CHECK(hosts.checkCertificate("alpha.example.com", 22, {certificate.data(), certificate.size() - 1}, 1500) == HostKeyStatus::BadCertificate);
    certificate.push_back(0);
    CHECK(hosts.checkCertificate("alpha.example.com", 22, {certificate.data(), certificate.size()}, 1500) == HostKeyStatus::BadCertificate);
    const ByteVector plain = sshx_test::ed25519Blob(hostKey.publicKey());
    CHECK(hosts.checkCertificate("alpha.example.com", 22, {plain.data(), plain.size()}, 1500, &reason) == HostKeyStatus::BadCertificate);
    CHECK_EQ(reason, std::string("the certificate is not correct"));

    // A certificate that its own key signed has no authority line.
    const ByteVector self = sshx_test::makeCertificate(hostKey.publicKey(), hostKey, options);
    CHECK(hosts.checkCertificate("alpha.example.com", 22, {self.data(), self.size()}, 1500) == HostKeyStatus::BadCertificate);
    // A known key of the host is not an authority.
    KnownHosts known;
    known.add("alpha.example.com " + hostLine);
    CHECK(known.checkCertificate("alpha.example.com", 22, {self.data(), self.size()}, 1500) == HostKeyStatus::BadCertificate);

    // @revoked: the authority, or the key in the certificate.
    KnownHosts revokedAuthority;
    revokedAuthority.add("@cert-authority * " + authorityLine + "@revoked * " + authorityLine);
    CHECK(status(revokedAuthority, "alpha.example.com", 22, options) == HostKeyStatus::Revoked);
    KnownHosts revokedKey;
    revokedKey.add("@cert-authority * " + authorityLine + "@revoked alpha.example.com " + hostLine);
    CHECK(status(revokedKey, "alpha.example.com", 22, options) == HostKeyStatus::Revoked);
    CHECK(status(revokedKey, "beta.example.com", 22, options) == HostKeyStatus::Known);
}

TEST(badLines)
{
    KnownHosts hosts;
    hosts.add("alpha.example.com\n"
              "alpha.example.com ssh-ed25519\n"
              "alpha.example.com ssh-ed25519 not*base64\n"
              "alpha.example.com ssh-rsa " + kEd1.substr(kEd1.find(' ') + 1) + "\n"  // the type is not the type of the key
              "alpha.example.com ssh-ed25519 AAAA\n"
              "|1|bad " + kEd1 + "\n"
              "|1|AAAA|BBBB " + kEd1 + "\n" +
              std::string(20000, 'x') + " " + kEd1 + "\n");
    CHECK_EQ(hosts.size(), std::size_t(2));  // the two lines with a bad hash have a good key
    CHECK(check(hosts, "alpha.example.com", 22, kEd1) == HostKeyStatus::Unknown);
    CHECK(check(hosts, "|1|bad", 22, kEd1) == HostKeyStatus::Unknown);
}

TEST(newLine)
{
    const std::string blob = blobOf(kEd1);
    const sshx::Bytes key{reinterpret_cast<const std::uint8_t*>(blob.data()), blob.size()};
    CHECK_EQ(sshx::knownHostsLine("Alpha.example.com", 22, key), "alpha.example.com " + kEd1 + "\n");
    CHECK_EQ(sshx::knownHostsLine("10.0.0.5", 2222, key), "[10.0.0.5]:2222 " + kEd1 + "\n");
    KnownHosts hosts;
    hosts.add(sshx::knownHostsLine("10.0.0.5", 2222, key));
    CHECK(hosts.check("10.0.0.5", 2222, key) == HostKeyStatus::Known);
}

int main()
{
    return tst::runAll("sshx_known_hosts");
}
