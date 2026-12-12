// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// The signature of a host key over the exchange hash (RFC 4253, RFC 5656, RFC 8332, RFC 8709).
#pragma once

#include <string_view>

#include "sshx/wire.hpp"

namespace sshx {

/// The host key algorithms of the library, the preferred one first.
inline constexpr std::string_view kHostKeyAlgorithms = "ssh-ed25519,ecdsa-sha2-nistp256,rsa-sha2-512,rsa-sha2-256";

/// The key type of a public key blob: its first string. Empty for a bad blob.
std::string_view keyBlobType(Bytes keyBlob) noexcept;

/// The algorithms of kHostKeyAlgorithms that sign with a key of type `keyType`: "rsa-sha2-512,rsa-sha2-256" for
/// "ssh-rsa". Empty when the library has none.
std::string_view algorithmsOfKeyType(std::string_view keyType) noexcept;

/// Whether `signatureBlob` is the signature of `data` with the algorithm `algorithm` and the public key `keyBlob`.
/// False for an algorithm that the library does not have, for a blob that is not correct to its last byte, for an
/// RSA key of less than 2048 bits, and for a bad signature.
bool verifySignature(std::string_view algorithm, Bytes keyBlob, Bytes signatureBlob, Bytes data) noexcept;

}  // namespace sshx
