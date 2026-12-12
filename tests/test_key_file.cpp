// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// The key file reader against files of ssh-keygen: a key with no passphrase, encrypted keys, a cipher and a key type
// that the reader does not have, and damaged files.
#include <cstring>
#include <string>

#include "base/encoding.hpp"
#include "crypt/aes.hpp"
#include "crypt/ed25519.hpp"
#include "mini_test.hpp"
#include "sshx/key_file.hpp"
#include "test_keys.hpp"

using sshx::KeyFile;
using sshx::KeyFileStatus;

namespace {

std::string unbase64(std::string_view text)
{
    std::string out(base::base64MaxDecodedSize(text.size()), '\0');
    out.resize(base::base64Decode(text, out.data()));
    return out;
}

/// The seed of the key gives the public key of the blob.
bool seedFits(const KeyFile& key)
{
    const crypto::Ed25519Key ed(key.seed);
    return key.publicBlob.size() == 51 && std::memcmp(ed.publicKey(), key.publicBlob.data() + 19, 32) == 0;
}

}  // namespace

TEST(plainKey)
{
    KeyFile key;
    CHECK(sshx::readKeyFile(sshx_test::kPlainKey, "", key) == KeyFileStatus::Ok);
    CHECK_EQ(key.algorithm, std::string("ssh-ed25519"));
    CHECK_EQ(key.publicBlob, unbase64(sshx_test::kPlainPublic));
    CHECK_EQ(key.comment, std::string("plain@test"));
    CHECK(!key.encrypted);
    CHECK(seedFits(key));
    // Text around the key, and a passphrase that the file does not need, change nothing.
    KeyFile again;
    CHECK(sshx::readKeyFile("a comment\n" + std::string(sshx_test::kPlainKey) + "more text\n", "not used", again) == KeyFileStatus::Ok);
    CHECK(std::memcmp(key.seed, again.seed, 32) == 0);
}

TEST(encryptedKey)
{
    if (!crypto::aesAvailable())
        return;
    const struct
    {
        const char *file, *publicKey, *comment;
    } rows[] = {{sshx_test::kLockedKey, sshx_test::kLockedPublic, "locked@test"},
                {sshx_test::kLocked128Key, sshx_test::kLocked128Public, "locked128"}};
    for (const auto& row : rows) {
        KeyFile none;
        CHECK(sshx::readKeyFile(row.file, "", none) == KeyFileStatus::NeedPassphrase);
        CHECK(none.encrypted);
        CHECK_EQ(none.publicBlob, unbase64(row.publicKey));  // the public key needs no passphrase
        KeyFile wrong;
        CHECK(sshx::readKeyFile(row.file, "Secret", wrong) == KeyFileStatus::WrongPassphrase);
        KeyFile key;
        CHECK(sshx::readKeyFile(row.file, "secret", key) == KeyFileStatus::Ok);
        CHECK_EQ(key.comment, std::string(row.comment));
        CHECK(seedFits(key));
    }
}

TEST(notSupported)
{
    KeyFile gcm;
    CHECK(sshx::readKeyFile(sshx_test::kGcmKey, "secret", gcm) == KeyFileStatus::UnsupportedCipher);
    CHECK_EQ(gcm.publicBlob, unbase64(sshx_test::kGcmPublic));
    KeyFile ecdsa;
    CHECK(sshx::readKeyFile(sshx_test::kEcdsaKey, "", ecdsa) == KeyFileStatus::UnsupportedKey);
    CHECK_EQ(ecdsa.algorithm, std::string("ecdsa-sha2-nistp256"));
    CHECK_EQ(ecdsa.publicBlob, unbase64(sshx_test::kEcdsaPublic));
}

TEST(damagedFiles)
{
    KeyFile key;
    CHECK(sshx::readKeyFile("", "", key) == KeyFileStatus::BadFormat);
    CHECK(sshx::readKeyFile("-----BEGIN OPENSSH PRIVATE KEY-----\n", "", key) == KeyFileStatus::BadFormat);
    CHECK(sshx::readKeyFile("-----BEGIN RSA PRIVATE KEY-----\nAAAA\n-----END RSA PRIVATE KEY-----\n", "", key) == KeyFileStatus::BadFormat);

    // The file with one byte of its body changed, for each byte: no crash, and an Ok result has a seed that fits.
    const std::string good = sshx_test::kPlainKey;
    const std::size_t bodyAt = good.find('\n') + 1, bodyEnd = good.find("-----END");
    const std::string body = unbase64(good.substr(bodyAt, bodyEnd - bodyAt));
    std::string encoded(base::base64Size(body.size()), '\0');
    unsigned okCount = 0;
    for (std::size_t i = 0; i < body.size(); ++i) {
        std::string changed = body;
        changed[i] = char(changed[i] ^ 0x21);
        base::base64Encode(changed.data(), changed.size(), encoded.data());
        KeyFile out;
        const KeyFileStatus status = sshx::readKeyFile(good.substr(0, bodyAt) + encoded + "\n" + good.substr(bodyEnd), "", out);
        if (status == KeyFileStatus::Ok) {
            ++okCount;
            CHECK(seedFits(out));
        }
    }
    CHECK(okCount <= 16);  // only a change in the comment or in the two check numbers leaves a good file
    // Each shorter body is bad.
    for (std::size_t size = 0; size < body.size(); size += 3) {
        encoded.resize(base::base64Size(size));
        base::base64Encode(body.data(), size, encoded.data());
        KeyFile out;
        CHECK(sshx::readKeyFile(good.substr(0, bodyAt) + encoded + "\n" + good.substr(bodyEnd), "", out) != KeyFileStatus::Ok);
    }
}

int main() { return tst::runAll("sshx_key_file"); }
