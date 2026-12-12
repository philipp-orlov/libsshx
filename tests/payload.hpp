// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// Makes a payload for a test from fields.
#pragma once

#include <cstdint>
#include <string_view>

#include "fake_server.hpp"

namespace sshx_test {

struct Payload
{
    ByteVector bytes;
    Payload& byte(std::uint8_t value)
    {
        bytes.push_back(value);
        return *this;
    }
    Payload& u32(std::uint32_t value)
    {
        for (int shift = 24; shift >= 0; shift -= 8)
            bytes.push_back(std::uint8_t(value >> shift));
        return *this;
    }
    Payload& string(std::string_view text)
    {
        u32(std::uint32_t(text.size()));
        bytes.insert(bytes.end(), text.begin(), text.end());
        return *this;
    }
};

}  // namespace sshx_test
