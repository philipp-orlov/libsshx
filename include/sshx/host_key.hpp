// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// The signature of a host key over the exchange hash (RFC 4253, RFC 5656, RFC 8332, RFC 8709).
#pragma once

#include <string_view>

#include "sshx/wire.hpp"

namespace sshx {

/// The host key algorithms of the library, the preferred one first.
inline constexpr std::string_view kHostKeyAlgorithms =
    "ssh-ed25519,ecdsa-sha2-nistp256,ecdsa-sha2-nistp384,ecdsa-sha2-nistp521,rsa-sha2-512,rsa-sha2-256";

/// The algorithms for a host key in a certificate (OpenSSH PROTOCOL.certkeys). The transport offers them only when
/// TransportConfig::hostKeyAlgorithms has them: a certificate is of use only with a @cert-authority line for the host.
inline constexpr std::string_view kHostCertificateAlgorithms =
    "ssh-ed25519-cert-v01@openssh.com,ecdsa-sha2-nistp256-cert-v01@openssh.com,"
    "ecdsa-sha2-nistp384-cert-v01@openssh.com,ecdsa-sha2-nistp521-cert-v01@openssh.com,"
    "rsa-sha2-512-cert-v01@openssh.com,rsa-sha2-256-cert-v01@openssh.com";

/// The key type of a public key blob: its first string. Empty for a bad blob.
std::string_view keyBlobType(Bytes keyBlob) noexcept;

/// The algorithms of kHostKeyAlgorithms that sign with a key of type `keyType`: "rsa-sha2-512,rsa-sha2-256" for
/// "ssh-rsa". Empty when the library has none.
std::string_view algorithmsOfKeyType(std::string_view keyType) noexcept;

/// Whether `signatureBlob` is the signature of `data` with the algorithm `algorithm` and the public key `keyBlob`.
/// False for an algorithm that the library does not have, for a blob that is not correct to its last byte, for an
/// RSA key of less than 2048 bits, and for a bad signature. For a certificate algorithm, `keyBlob` is the
/// certificate and the key is the key in it. The function does not check the certificate: see readCertificate.
bool verifySignature(std::string_view algorithm, Bytes keyBlob, Bytes signatureBlob, Bytes data) noexcept;

/// Whether a key type or an algorithm is for a certificate: it ends with "-cert-v01@openssh.com".
bool isCertificateType(std::string_view name) noexcept;

/// The parts of an OpenSSH certificate. Each part points into the blob.
struct Certificate
{
    std::string_view keyType;  ///< the type of the key in the certificate: "ssh-ed25519", "ssh-rsa", ...
    Bytes keyFields;           ///< the fields of that key, as in its public key blob after the type
    std::uint64_t serial = 0;
    std::uint32_t type = 0;    ///< 1: a user certificate, 2: a host certificate
    Bytes keyId;
    Bytes principals;          ///< strings one after the other; empty: each name
    std::uint64_t validAfter = 0, validBefore = 0;  ///< seconds since 1970: good from validAfter to validBefore - 1
    Bytes criticalOptions, extensions;
    Bytes authority;           ///< the public key blob of the authority that signed
    Bytes signedBytes, signature;
};

inline constexpr std::uint32_t kHostCertificate = 2;

/// Reads the parts of a certificate. False for a blob that is not a certificate of a key type of the library, or is
/// not correct to its last byte.
bool readCertificate(Bytes blob, Certificate& out) noexcept;

/// Whether the signature of the authority is good. The authority cannot be a certificate.
bool verifyCertificate(const Certificate& certificate) noexcept;

/// Writes the public key blob of the key in the certificate. Returns its size, or 0 when `capacity` is too small.
std::size_t certificateKeyBlob(const Certificate& certificate, std::uint8_t* out, std::size_t capacity) noexcept;

}  // namespace sshx
