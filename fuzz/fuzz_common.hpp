// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// What the fuzzers share: a source of "random" bytes that repeats, and a loop that takes each event of a transport.
#pragma once

#include <cstddef>
#include <cstdint>
#include <cstdlib>

#include "sshx/transport.hpp"

namespace sshx_fuzz {

/// Not random: the same bytes in each run, so a crash repeats. Each fuzzer sets `counter` to 0 at its start.
inline std::uint32_t counter = 0;
inline void repeatable(void* out, std::size_t size)
{
    auto* p = static_cast<std::uint8_t*>(out);
    for (std::size_t i = 0; i < size; ++i) {
        counter = counter * 1664525u + 1013904223u;
        p[i] = std::uint8_t(counter >> 24);
    }
}

/// Takes each event. Reads each byte that an event gives, so AddressSanitizer checks the views. Accepts the host key.
inline void drain(sshx::Transport& transport)
{
    for (int count = 0;; ++count) {
        const sshx::Event event = transport.next();
        if (event.type == sshx::Event::Type::None)
            break;
        unsigned sum = 0;
        for (std::size_t i = 0; i < event.data.size; ++i)
            sum += event.data.data[i];
        for (const char c : event.text)
            sum += static_cast<unsigned char>(c);
        static volatile unsigned sink;
        sink = sink + sum;
        if (event.type == sshx::Event::Type::HostKey)
            transport.acceptHostKey();
        if (count > 1000000)
            std::abort();  // the transport must not give events with no end for a finite input
    }
    if (transport.ended() && transport.next().type != sshx::Event::Type::None)
        std::abort();
}

/// Gives `data` to the transport in pieces, as a socket does.
inline void feed(sshx::Transport& transport, const std::uint8_t* data, std::size_t size, std::size_t piece)
{
    for (std::size_t at = 0; at < size && !transport.ended();) {
        const std::size_t count = size - at < piece ? size - at : piece;
        const std::size_t taken = transport.receive(data + at, count);
        drain(transport);
        if (taken == 0 && !transport.ended())
            std::abort();  // a full buffer with no event: the connection would stop
        at += taken;
    }
}

}  // namespace sshx_fuzz
