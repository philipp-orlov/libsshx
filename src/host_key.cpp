// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

#include "sshx/host_key.hpp"

#include <cstring>

#include "crypt/ed25519.hpp"
#include "crypt/p256.hpp"
#include "crypt/rsa.hpp"

namespace sshx {

namespace {

/// An mpint that is not negative.
bool positive(Bytes number) noexcept { return number.size == 0 || !(number.data[0] & 0x80); }

}  // namespace

std::string_view keyBlobType(Bytes keyBlob) noexcept
{
    Reader reader(keyBlob);
    const Bytes type = reader.string();
    return reader.ok() ? type.text() : std::string_view();
}

std::string_view algorithmsOfKeyType(std::string_view keyType) noexcept
{
    if (keyType == "ssh-rsa")
        return "rsa-sha2-512,rsa-sha2-256";
    if (keyType == "ssh-ed25519" || keyType == "ecdsa-sha2-nistp256")
        return keyType;
    return {};
}

bool verifySignature(std::string_view algorithm, Bytes keyBlob, Bytes signatureBlob, Bytes data) noexcept
{
    Reader key(keyBlob), signature(signatureBlob);
    const Bytes keyType = key.string(), signatureName = signature.string(), value = signature.string();
    if (!key.ok() || !signature.done() || !signatureName.equals(algorithm))
        return false;

    if (algorithm == "ssh-ed25519") {
        const Bytes publicKey = key.string();
        return key.done() && keyType.equals(algorithm) && publicKey.size == crypto::kEd25519PublicBytes &&
               value.size == crypto::kEd25519SignatureBytes &&
               crypto::ed25519Verify(publicKey.data, data.data, data.size, value.data);
    }
    if (algorithm == "ecdsa-sha2-nistp256") {
        const Bytes curve = key.string(), point = key.string();
        Reader numbers(value);
        const Bytes r = numbers.string(), s = numbers.string();
        return key.done() && numbers.done() && keyType.equals(algorithm) && curve.equals("nistp256") &&
               point.size == crypto::kP256PointBytes && positive(r) && positive(s) &&
               crypto::p256Verify(point.data, data.data, data.size, r.data, r.size, s.data, s.size);
    }
    if (algorithm == "rsa-sha2-512" || algorithm == "rsa-sha2-256") {
        Bytes exponent = key.string(), modulus = key.string();
        if (!key.done() || !keyType.equals("ssh-rsa") || !positive(exponent) || !positive(modulus))
            return false;
        while (modulus.size && !modulus.data[0])
            modulus = {modulus.data + 1, modulus.size - 1};
        // A server can send the signature without its first zero bytes (RFC 8332, section 3).
        std::uint8_t padded[crypto::kRsaMaxBits / 8] = {};
        if (modulus.size > sizeof padded || value.size > modulus.size || value.size == 0)
            return false;
        std::memcpy(padded + modulus.size - value.size, value.data, value.size);
        return crypto::rsaVerify(modulus.data, modulus.size, exponent.data, exponent.size,
                                 algorithm == "rsa-sha2-512" ? crypto::RsaDigest::Sha512 : crypto::RsaDigest::Sha256,
                                 data.data, data.size, padded, modulus.size);
    }
    return false;
}

}  // namespace sshx
