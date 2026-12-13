// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

#include "sshx/host_key.hpp"

#include <cstring>

#include "crypt/ed25519.hpp"
#include "crypt/p256.hpp"
#include "crypt/p384.hpp"
#include "crypt/p521.hpp"
#include "crypt/rsa.hpp"

namespace sshx {

namespace {

/// An mpint that is not negative.
bool positive(Bytes number) noexcept { return number.size == 0 || !(number.data[0] & 0x80); }

constexpr std::string_view kCertificateSuffix = "-cert-v01@openssh.com";
constexpr std::size_t kMaxKeyBlob = 2048;  ///< more than an RSA key of 8192 bits

using EcdsaVerify = bool (*)(const std::uint8_t*, const void*, std::size_t, const std::uint8_t*, std::size_t,
                             const std::uint8_t*, std::size_t) noexcept;
struct EcdsaCurve
{
    std::string_view algorithm, curve;
    std::size_t pointBytes;
    EcdsaVerify verify;
};
constexpr EcdsaCurve kCurves[] = {
    {"ecdsa-sha2-nistp256", "nistp256", crypto::kP256PointBytes, crypto::p256Verify},
    {"ecdsa-sha2-nistp384", "nistp384", crypto::kP384PointBytes, crypto::p384Verify},
    {"ecdsa-sha2-nistp521", "nistp521", crypto::kP521PointBytes, crypto::p521Verify},
};

const EcdsaCurve* curveOf(std::string_view algorithm) noexcept
{
    for (const EcdsaCurve& curve : kCurves) {
        if (curve.algorithm == algorithm)
            return &curve;
    }
    return nullptr;
}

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
    if (keyType == "ssh-ed25519" || curveOf(keyType))
        return keyType;
    return {};
}

bool verifySignature(std::string_view algorithm, Bytes keyBlob, Bytes signatureBlob, Bytes data) noexcept
{
    if (isCertificateType(algorithm)) {
        // The key in the certificate signs with the algorithm that the name has before "-cert".
        const std::string_view plain = algorithm.substr(0, algorithm.size() - kCertificateSuffix.size());
        Certificate certificate;
        std::uint8_t blob[kMaxKeyBlob];
        if (!readCertificate(keyBlob, certificate) || !nameListHas(algorithmsOfKeyType(certificate.keyType), plain))
            return false;
        const std::size_t size = certificateKeyBlob(certificate, blob, sizeof blob);
        return size != 0 && verifySignature(plain, {blob, size}, signatureBlob, data);
    }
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
    if (const EcdsaCurve* ecdsa = curveOf(algorithm)) {
        const Bytes curve = key.string(), point = key.string();
        Reader numbers(value);
        const Bytes r = numbers.string(), s = numbers.string();
        return key.done() && numbers.done() && keyType.equals(algorithm) && curve.equals(ecdsa->curve) &&
               point.size == ecdsa->pointBytes && positive(r) && positive(s) &&
               ecdsa->verify(point.data, data.data, data.size, r.data, r.size, s.data, s.size);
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

bool isCertificateType(std::string_view name) noexcept
{
    return name.size() > kCertificateSuffix.size() &&
           name.substr(name.size() - kCertificateSuffix.size()) == kCertificateSuffix;
}

bool readCertificate(Bytes blob, Certificate& out) noexcept
{
    Reader reader(blob);
    const std::string_view type = reader.string().text();
    if (!reader.ok() || !isCertificateType(type))
        return false;
    out.keyType = type.substr(0, type.size() - kCertificateSuffix.size());
    reader.string();  // the nonce
    // The count of the fields of the key: Ed25519 has the key; ECDSA the curve and the point; RSA e and n.
    const int fields = out.keyType == "ssh-ed25519" ? 1 : out.keyType == "ssh-rsa" || curveOf(out.keyType) ? 2 : 0;
    if (!reader.ok() || fields == 0)
        return false;
    const std::size_t begin = blob.size - reader.left();
    for (int i = 0; i < fields; ++i)
        reader.string();
    out.keyFields = {blob.data + begin, blob.size - reader.left() - begin};
    out.serial = reader.u64();
    out.type = reader.u32();
    out.keyId = reader.string();
    out.principals = reader.string();
    out.validAfter = reader.u64();
    out.validBefore = reader.u64();
    out.criticalOptions = reader.string();
    out.extensions = reader.string();
    reader.string();  // reserved
    out.authority = reader.string();
    out.signedBytes = {blob.data, blob.size - reader.left()};
    out.signature = reader.string();
    return reader.done();
}

bool verifyCertificate(const Certificate& certificate) noexcept
{
    Reader signature(certificate.signature);
    const std::string_view algorithm = signature.string().text();
    // A certificate as the authority has no algorithms here, so it fails.
    return signature.ok() && !algorithm.empty() &&
           nameListHas(algorithmsOfKeyType(keyBlobType(certificate.authority)), algorithm) &&
           verifySignature(algorithm, certificate.authority, certificate.signature, certificate.signedBytes);
}

std::size_t certificateKeyBlob(const Certificate& certificate, std::uint8_t* out, std::size_t capacity) noexcept
{
    Writer writer(out, capacity);
    writer.string(certificate.keyType);
    writer.raw(certificate.keyFields.data, certificate.keyFields.size);
    return writer.ok() ? writer.size() : 0;
}

}  // namespace sshx
