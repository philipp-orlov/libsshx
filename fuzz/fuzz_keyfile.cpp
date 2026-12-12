// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// fuzz_keyfile: the key file reader. The first input byte selects the case:
//   even: the other bytes are the text of the file.
//   odd:  the other bytes are the body of the file; the fuzzer puts the base64 armor around them, so it works on the
//         fields and not on the base64 text.
// Bit 1 of the first byte gives a passphrase or none.
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <string>

#include "base/encoding.hpp"
#include "crypt/ed25519.hpp"
#include "sshx/key_file.hpp"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size)
{
    if (size < 1)
        return 0;
    std::string text;
    if (data[0] % 2 == 0) {
        text.assign(reinterpret_cast<const char*>(data + 1), size - 1);
    } else {
        std::string body(base::base64Size(size - 1), '\0');
        base::base64Encode(data + 1, size - 1, body.data());
        text = "-----BEGIN OPENSSH PRIVATE KEY-----\n" + body + "\n-----END OPENSSH PRIVATE KEY-----\n";
    }
    sshx::KeyFile key;
    const sshx::KeyFileStatus status = sshx::readKeyFile(text, (data[0] & 2) ? "secret" : "", key);
    if (status == sshx::KeyFileStatus::Ok) {
        // A good file has a seed that gives the public key of the file.
        const crypto::Ed25519Key ed(key.seed);
        if (key.publicBlob.size() != 51 || std::memcmp(ed.publicKey(), key.publicBlob.data() + 19, 32) != 0)
            std::abort();
    }
    return 0;
}
