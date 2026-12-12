// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

#include "sshx/key_file.hpp"

#include <cstring>
#include <vector>

#include "base/encoding.hpp"
#include "crypt/aes.hpp"
#include "crypt/ed25519.hpp"
#include "crypt/random.hpp"
#include "pass/pass.hpp"
#include "sshx/wire.hpp"

namespace sshx {

namespace {

constexpr std::size_t kMaxKeyFile = 1024 * 1024;
constexpr std::uint32_t kMaxRounds = 2048;  // OpenSSH writes 16 or 24. One round is some milliseconds.

/// A buffer that clears its bytes at its end.
struct Secret
{
    explicit Secret(std::size_t size) : bytes(size) {}
    ~Secret() { crypto::secureClear(bytes.data(), bytes.size()); }
    std::vector<std::uint8_t> bytes;
};

}  // namespace

KeyFile::~KeyFile() { crypto::secureClear(seed, sizeof seed); }

KeyFileStatus readKeyFile(std::string_view text, std::string_view passphrase, KeyFile& out)
{
    static constexpr std::string_view kBegin = "-----BEGIN OPENSSH PRIVATE KEY-----";
    static constexpr std::string_view kEnd = "-----END OPENSSH PRIVATE KEY-----";
    if (text.size() > kMaxKeyFile)
        return KeyFileStatus::BadFormat;
    const std::size_t begin = text.find(kBegin);
    if (begin == std::string_view::npos)
        return KeyFileStatus::BadFormat;
    const std::size_t bodyAt = begin + kBegin.size();
    const std::size_t end = text.find(kEnd, bodyAt);
    if (end == std::string_view::npos)
        return KeyFileStatus::BadFormat;
    const std::string_view body = text.substr(bodyAt, end - bodyAt);
    Secret raw(base::base64MaxDecodedSize(body.size()));
    raw.bytes.resize(base::base64Decode(body, raw.bytes.data()));

    Reader file(raw.bytes.data(), raw.bytes.size());
    static const char kMagic[] = "openssh-key-v1";  // with its zero byte
    const Bytes magic = file.bytes(sizeof kMagic);
    if (!file.ok() || std::memcmp(magic.data, kMagic, sizeof kMagic) != 0)
        return KeyFileStatus::BadFormat;
    const Bytes cipher = file.string(), kdf = file.string(), kdfOptions = file.string();
    const std::uint32_t keyCount = file.u32();
    const Bytes publicBlob = file.string(), secret = file.string();
    if (!file.ok() || keyCount != 1)
        return KeyFileStatus::BadFormat;
    Reader publicReader(publicBlob);
    const Bytes type = publicReader.string();
    if (!publicReader.ok() || type.size == 0 || type.size > 64)
        return KeyFileStatus::BadFormat;

    std::size_t keyBytes = 0;
    const bool encrypted = !cipher.equals("none");
    if (!encrypted) {
        if (!kdf.equals("none") || kdfOptions.size != 0)
            return KeyFileStatus::BadFormat;
    } else if (cipher.equals("aes256-ctr")) {
        keyBytes = 32;
    } else if (cipher.equals("aes128-ctr")) {
        keyBytes = 16;
    }
    out.algorithm.assign(type.text());
    out.publicBlob.assign(publicBlob.text());
    out.encrypted = encrypted;
    if (encrypted && keyBytes == 0)
        return KeyFileStatus::UnsupportedCipher;  // an AEAD cipher has its tag after the last field
    const std::size_t block = encrypted ? 16 : 8;
    if (!file.done() || secret.size == 0 || secret.size % block != 0)
        return KeyFileStatus::BadFormat;
    if (!type.equals("ssh-ed25519"))
        return KeyFileStatus::UnsupportedKey;
    const Bytes publicKey = publicReader.string();
    if (!publicReader.done() || publicKey.size != 32)
        return KeyFileStatus::BadFormat;

    Secret plain(secret.size);
    if (encrypted) {
        if (!kdf.equals("bcrypt") || !crypto::aesAvailable())
            return KeyFileStatus::UnsupportedCipher;
        Reader options(kdfOptions);
        const Bytes salt = options.string();
        const std::uint32_t rounds = options.u32();
        if (!options.done() || salt.size == 0 || salt.size > 1024 || rounds == 0)
            return KeyFileStatus::BadFormat;
        if (rounds > kMaxRounds)
            return KeyFileStatus::UnsupportedCipher;
        if (passphrase.empty())
            return KeyFileStatus::NeedPassphrase;
        std::string keyAndIv = pass::bcryptPbkdf(passphrase, salt.text(), keyBytes + 16, rounds);
        const auto* bytes = reinterpret_cast<const std::uint8_t*>(keyAndIv.data());
        crypto::AesCtr(bytes, keyBytes, bytes + keyBytes).crypt(plain.bytes.data(), secret.data, secret.size);
        crypto::secureClear(keyAndIv.data(), keyAndIv.size());
    } else {
        std::memcpy(plain.bytes.data(), secret.data, secret.size);
    }

    Reader reader(plain.bytes.data(), plain.bytes.size());
    const std::uint32_t check1 = reader.u32(), check2 = reader.u32();
    if (!reader.ok() || check1 != check2)
        return encrypted ? KeyFileStatus::WrongPassphrase : KeyFileStatus::BadFormat;
    const Bytes privateType = reader.string(), privatePublic = reader.string(), privateKey = reader.string();
    const Bytes comment = reader.string(), padding = reader.rest();
    if (!reader.ok() || !privateType.equals("ssh-ed25519") || privatePublic.size != 32 || privateKey.size != 64 ||
        comment.size > 1024 || padding.size >= block)
        return KeyFileStatus::BadFormat;
    for (std::size_t i = 0; i < padding.size; ++i)
        if (padding.data[i] != i + 1)
            return KeyFileStatus::BadFormat;
    // The private part is the seed, then the public key. The three copies of the public key and the seed must agree.
    const crypto::Ed25519Key key(privateKey.data);
    if (std::memcmp(privatePublic.data, publicKey.data, 32) != 0 || std::memcmp(privateKey.data + 32, publicKey.data, 32) != 0 ||
        std::memcmp(key.publicKey(), publicKey.data, 32) != 0)
        return KeyFileStatus::BadFormat;
    std::memcpy(out.seed, privateKey.data, 32);
    out.comment.assign(comment.text());
    return KeyFileStatus::Ok;
}

}  // namespace sshx
