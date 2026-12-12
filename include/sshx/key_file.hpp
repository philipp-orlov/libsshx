// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// The private key file of OpenSSH ("-----BEGIN OPENSSH PRIVATE KEY-----", the format openssh-key-v1).
// The client signs with Ed25519 keys only. For a key of another type the file still gives the public key, so the
// agent can sign with it.
#pragma once

#include <cstdint>
#include <string>
#include <string_view>

namespace sshx {

enum class KeyFileStatus
{
    Ok,
    BadFormat,          ///< not a key file of this format, or a field is bad
    NeedPassphrase,     ///< the file is encrypted and the passphrase was empty
    WrongPassphrase,
    UnsupportedCipher,  ///< not aes256-ctr or aes128-ctr with bcrypt, more than 2048 rounds, or a processor with no AES
    UnsupportedKey,     ///< not an Ed25519 key: `algorithm` and `publicBlob` are set, `seed` is not
};

struct KeyFile
{
    KeyFile() = default;
    ~KeyFile();
    KeyFile(const KeyFile&) = delete;
    KeyFile& operator=(const KeyFile&) = delete;

    std::string algorithm;   ///< the key type, "ssh-ed25519" for example
    std::string publicBlob;  ///< the public key as it goes on the wire
    std::string comment;     ///< set with Ok only: the comment is in the encrypted part
    bool encrypted = false;
    std::uint8_t seed[32] = {};  ///< the Ed25519 seed, with Ok only. The destructor clears it.
};

/// Reads the text of a key file. `algorithm`, `publicBlob` and `encrypted` are set for each status but BadFormat.
KeyFileStatus readKeyFile(std::string_view text, std::string_view passphrase, KeyFile& out);

}  // namespace sshx
