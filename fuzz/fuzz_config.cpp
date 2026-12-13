// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// fuzz_config: the ssh_config reader. The first byte selects the host; the other bytes are the file. An Include
// line gives the same file again, so the limits for Include get their test too.
#include <cstddef>
#include <cstdint>
#include <string>

#include "sshx/config.hpp"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size)
{
    if (size < 1)
        return 0;
    static const char* const hosts[] = {"a", "box.example.com", "", "*", "x y"};
    const std::string text(reinterpret_cast<const char*>(data + 1), size - 1);
    sshx::Config config(hosts[data[0] % 5], data[0] & 0x80 ? "user" : "", "me", "/home/me", [&](const std::string& pattern) {
        std::vector<sshx::ConfigFile> out;
        out.push_back({pattern, text});
        if (pattern.size() % 2)
            out.push_back({"second", text});
        return out;
    });
    config.read({"config", text}, "/home/me/.ssh");
    config.read({"system", text}, "/etc/ssh");
    const sshx::HostConfig result = config.finish();
    std::vector<sshx::ConfigJump> jumps;
    sshx::parseProxyJump(text, jumps);
    sshx::ConfigForward forward;
    sshx::parseForward(text, forward);
    return 0;
}
