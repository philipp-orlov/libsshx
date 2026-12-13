// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// fuzz_sftp: the SFTP reader. The first byte selects the case:
//   even: the client is ready and has one request of each kind in flight; the other bytes come from the server.
//   odd:  a download and an upload run against the fake server, and the other bytes change the answers: each input
//         byte is added to one byte of the stream of the server.
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>

#include "../tests/fake_sftp.hpp"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size)
{
    if (size < 1)
        return 0;
    sshx_test::SftpLink link;
    link.client.init();
    link.call();
    const auto drain = [&](sshx::SftpTransfer* transfer) {
        for (;;) {
            const sshx::SftpEvent event = link.client.next();
            if (event.type == sshx::SftpEvent::Type::None)
                break;
            if (event.type == sshx::SftpEvent::Type::Names) {
                sshx::SftpNames names(event);
                sshx::SftpName name;
                while (names.next(name)) {
                }
            }
            if (transfer)
                transfer->handle(event);
        }
    };
    if (data[0] % 2 == 0) {
        link.client.stat("/a");
        link.client.open("/a", sshx::kSftpRead);
        link.client.read(sshx::bytesOf("h1"), 0, 100);
        link.client.readDirectory(sshx::bytesOf("h1"));
        link.client.statVfs("/");
        link.client.limits();
        link.client.homeDirectory("user");
        link.client.realPath(".");
        std::size_t at = 1;
        while (at < size) {
            at += link.client.receive(data + at, size - at);
            drain(nullptr);
            if (link.client.failed())
                break;
        }
        return 0;
    }
    link.server.files["/file"] = std::string(200000, 'x');
    link.server.maxRead = 5000;
    std::string local;
    sshx::SftpTransfer transfer(link.client);
    if (data[0] & 2) {
        transfer.download("/file", [&](std::uint64_t offset, const std::uint8_t* bytes, std::size_t count) {
            if (offset + count > 300000)
                return false;
            if (local.size() < offset + count)
                local.resize(std::size_t(offset) + count);
            std::memcpy(local.data() + offset, bytes, count);
            return true;
        });
    } else {
        transfer.upload("/up", [](std::uint64_t offset, std::uint8_t* out, std::size_t space) -> long long {
            if (offset >= 150000)
                return 0;
            std::memset(out, 'y', space);
            return static_cast<long long>(space);
        });
    }
    std::size_t used = 1;
    for (int round = 0; round < 200 && !transfer.done() && !link.client.failed(); ++round) {
        transfer.pump();
        link.toServer();
        std::vector<std::uint8_t> bytes;
        bytes.swap(link.server.out);
        // Each input pair changes one byte of this part of the stream.
        while (used + 2 < size && !bytes.empty() && data[used] < 16) {
            bytes[(std::size_t(data[used]) * 256 + data[used + 1]) % bytes.size()] += data[used + 2];
            used += 3;
        }
        if (used < size)
            ++used;
        std::size_t at = 0;
        while (at < bytes.size() && !link.client.failed()) {
            at += link.client.receive(bytes.data() + at, bytes.size() - at);
            drain(&transfer);
        }
    }
    return 0;
}
