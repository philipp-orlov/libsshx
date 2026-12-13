// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// Sftp and SftpTransfer against the fake server of fake_sftp.hpp: each request, the extensions, the limit of 64
// requests, copies with answers in another sequence and with short reads, and bad packets.
#include <algorithm>
#include <string>

#include "fake_sftp.hpp"
#include "mini_test.hpp"

using sshx::SftpEvent;
using sshx::SftpStatus;
using sshx_test::SftpLink;
using Type = sshx::SftpEvent::Type;

namespace {

std::string pattern(std::size_t size)
{
    std::string out(size, '\0');
    for (std::size_t i = 0; i < size; ++i)
        out[i] = char((i * 31 + i / 7) & 0xff);
    return out;
}

void start(SftpLink& link)
{
    link.client.init();
    const SftpEvent event = link.call();
    CHECK(event.type == Type::Version);
    CHECK(link.client.ready());
}

/// Runs a copy to its end.
void run(SftpLink& link, sshx::SftpTransfer& transfer)
{
    for (int round = 0; round < 100000 && !transfer.done(); ++round) {
        transfer.pump();
        link.toServer();
        link.toClient([&](const SftpEvent& event) { transfer.handle(event); });
    }
}

}  // namespace

TEST(requests)
{
    SftpLink link;
    CHECK_EQ(link.client.stat("/x"), 0u);  // not before the Version event
    start(link);
    CHECK(link.client.has("statvfs@openssh.com"));
    CHECK(!link.client.has("other@example.com"));

    // A file: open, write, status, read, close.
    std::uint32_t id = link.client.open("/a.txt", sshx::kSftpWrite | sshx::kSftpCreate);
    SftpEvent event = link.call();
    CHECK(event.type == Type::Handle);
    CHECK_EQ(event.id, id);
    const std::string handle(event.data.text());
    id = link.client.write(sshx::bytesOf(handle), 0, "hello world", 11);
    event = link.call();
    CHECK(event.type == Type::Status && event.status == SftpStatus::Ok && event.id == id);
    link.client.handleStat(sshx::bytesOf(handle));
    event = link.call();
    CHECK(event.type == Type::Attributes);
    CHECK(event.attributes.hasSize && event.attributes.size == 11);
    CHECK(!event.attributes.isDirectory());
    link.client.read(sshx::bytesOf(handle), 6, 100);
    event = link.call();
    CHECK(event.type == Type::Data);
    CHECK_EQ(std::string(event.data.text()), std::string("world"));
    link.client.read(sshx::bytesOf(handle), 11, 100);
    event = link.call();
    CHECK(event.type == Type::Status && event.status == SftpStatus::Eof);
    link.client.sync(sshx::bytesOf(handle));
    CHECK(link.call().status == SftpStatus::Ok);
    CHECK_EQ(link.server.synced, 1u);
    link.client.close(sshx::bytesOf(handle));
    CHECK(link.call().status == SftpStatus::Ok);
    CHECK_EQ(link.client.inFlight(), 0u);

    // Paths.
    link.client.stat("/a.txt");
    event = link.call();
    CHECK(event.type == Type::Attributes && event.attributes.size == 11 && event.attributes.modifyTime == 1700000001);
    link.client.linkStat("/none");
    event = link.call();
    CHECK(event.type == Type::Status && event.status == SftpStatus::NoSuchFile);
    CHECK_EQ(std::string(event.text), std::string("No such file"));
    link.client.makeDirectory("/d");
    CHECK(link.call().status == SftpStatus::Ok);
    link.client.stat("/d");
    CHECK(link.call().attributes.isDirectory());
    link.client.rename("/a.txt", "/d/b.txt");
    CHECK(link.call().status == SftpStatus::Ok);
    link.client.setPermissions("/d/b.txt", 0600);
    CHECK(link.call().status == SftpStatus::Ok);
    link.client.setTimes("/d/b.txt", 1, 2);
    CHECK(link.call().status == SftpStatus::Ok);
    link.client.realPath(".");
    event = link.call();
    CHECK(event.type == Type::Names && event.count == 1);
    sshx::SftpName name;
    CHECK(sshx::SftpNames(event).next(name));
    CHECK_EQ(std::string(name.name), std::string("/home/test"));
    link.client.readLink("/l");
    event = link.call();
    CHECK(sshx::SftpNames(event).next(name));
    CHECK_EQ(std::string(name.name), std::string("target-of-/l"));

    // A directory list.
    link.server.files["/d/c.txt"] = "12345";
    link.server.directories.insert("/d/sub");
    link.client.openDirectory("/d");
    event = link.call();
    CHECK(event.type == Type::Handle);
    const std::string directory(event.data.text());
    link.client.readDirectory(sshx::bytesOf(directory));
    event = link.call();
    CHECK(event.type == Type::Names);
    CHECK_EQ(event.count, 3u);
    sshx::SftpNames names(event);
    std::string seen;
    while (names.next(name))
        seen += std::string(name.name) + (name.attributes.isDirectory() ? "/ " : " ");
    CHECK_EQ(seen, std::string("b.txt c.txt sub/ "));
    link.client.readDirectory(sshx::bytesOf(directory));
    CHECK(link.call().status == SftpStatus::Eof);
    link.client.close(sshx::bytesOf(directory));
    link.call();

    link.client.remove("/d/c.txt");
    CHECK(link.call().status == SftpStatus::Ok);
    link.client.removeDirectory("/d/sub");
    CHECK(link.call().status == SftpStatus::Ok);
    CHECK(link.server.files.count("/d/c.txt") == 0 && link.server.directories.count("/d/sub") == 0);
}

TEST(extensions)
{
    SftpLink link;
    start(link);
    link.client.statVfs("/");
    SftpEvent event = link.call();
    CHECK(event.type == Type::StatVfs);
    CHECK_EQ(event.vfs.blockSize, std::uint64_t(1000));
    CHECK_EQ(event.vfs.maxNameLength, std::uint64_t(11000));
    link.client.limits();
    event = link.call();
    CHECK(event.type == Type::Limits);
    CHECK_EQ(event.limits.maxRead, std::uint64_t(261120));
    CHECK_EQ(event.limits.maxOpenHandles, std::uint64_t(1019));
    link.client.homeDirectory("root");
    event = link.call();
    sshx::SftpName name;
    CHECK(sshx::SftpNames(event).next(name));
    CHECK_EQ(std::string(name.name), std::string("/home/root"));

    // copy-data between two open files.
    link.server.files["/from"] = "0123456789";
    link.client.open("/from", sshx::kSftpRead);
    const std::string from(link.call().data.text());
    link.client.open("/to", sshx::kSftpWrite | sshx::kSftpCreate);
    const std::string to(link.call().data.text());
    link.client.copyData(sshx::bytesOf(from), 2, 5, sshx::bytesOf(to), 1);
    CHECK(link.call().status == SftpStatus::Ok);
    CHECK_EQ(link.server.files["/to"], std::string("\0" "23456", 6));

    // The rename with the extension replaces a file; the rename of the protocol does not.
    link.server.files["/one"] = "1";
    link.server.files["/two"] = "2";
    link.client.rename("/one", "/two");
    CHECK(link.call().status == SftpStatus::Ok);
    CHECK_EQ(link.server.files["/two"], std::string("1"));

    SftpLink plain;
    plain.server.extensions = "";
    start(plain);
    CHECK(!plain.client.has("posix-rename@openssh.com"));
    CHECK_EQ(plain.client.statVfs("/"), 0u);
    CHECK_EQ(plain.client.limits(), 0u);
    CHECK_EQ(plain.client.homeDirectory("root"), 0u);
    plain.server.files["/one"] = "1";
    plain.server.files["/two"] = "2";
    plain.client.rename("/one", "/two");
    CHECK(plain.call().status == SftpStatus::Failure);
    plain.client.rename("/one", "/three");
    CHECK(plain.call().status == SftpStatus::Ok);
}

TEST(requestLimit)
{
    SftpLink link;
    start(link);
    for (unsigned i = 0; i < sshx::kSftpMaxRequests; ++i)
        CHECK(link.client.stat("/x") != 0);
    CHECK_EQ(link.client.stat("/x"), 0u);  // 64 requests wait for their answer
    CHECK_EQ(link.client.inFlight(), sshx::kSftpMaxRequests);
    unsigned answers = 0;
    link.toServer();
    link.toClient([&](const SftpEvent& event) { answers += event.type == Type::Status; });
    CHECK_EQ(answers, sshx::kSftpMaxRequests);
    CHECK_EQ(link.client.inFlight(), 0u);
    CHECK(link.client.stat("/x") != 0);
    // A write of more than one part is refused.
    const std::string large(sshx::kSftpChunk + 1, 'x');
    CHECK_EQ(link.client.write(sshx::bytesOf("h"), 0, large.data(), large.size()), 0u);
}

TEST(transfers)
{
    for (const bool reorder : {false, true}) {
        for (const std::size_t maxRead : {std::size_t(1) << 20, std::size_t(1000), std::size_t(32767)}) {
            for (const std::size_t size : {std::size_t(0), std::size_t(1), std::size_t(32768), std::size_t(32769), std::size_t(3000000)}) {
                SftpLink link;
                link.server.reorder = reorder;
                link.server.maxRead = maxRead;
                link.chunk = 70000;
                start(link);
                const std::string content = pattern(size);

                sshx::SftpTransfer up(link.client);
                up.upload("/file", [&](std::uint64_t offset, std::uint8_t* out, std::size_t space) -> long long {
                    const std::size_t count = std::min(space, content.size() - std::size_t(offset));
                    std::memcpy(out, content.data() + offset, count);
                    return static_cast<long long>(count);
                }, 0600);
                run(link, up);
                CHECK(up.ok());
                CHECK_EQ(up.bytes(), std::uint64_t(size));
                CHECK(link.server.files["/file"] == content);

                std::string local;
                sshx::SftpTransfer down(link.client);
                down.download("/file", [&](std::uint64_t offset, const std::uint8_t* data, std::size_t count) {
                    if (local.size() < offset + count)
                        local.resize(std::size_t(offset) + count);
                    std::memcpy(local.data() + offset, data, count);
                    return true;
                });
                run(link, down);
                CHECK(down.ok());
                CHECK_EQ(down.bytes(), std::uint64_t(size));
                CHECK(local == content);
                CHECK_EQ(link.client.inFlight(), 0u);
                if (size == 3000000)
                    CHECK(link.server.maxInFlightSeen > 32);  // the copy has many requests in flight
            }
        }
    }
}

TEST(transferFailures)
{
    SftpLink link;
    start(link);
    // No such file.
    sshx::SftpTransfer none(link.client);
    none.download("/none", [](std::uint64_t, const std::uint8_t*, std::size_t) { return true; });
    run(link, none);
    CHECK(none.done() && !none.ok());
    CHECK_EQ(none.error(), std::string("cannot open /none: No such file"));
    // The server refuses a write.
    link.server.failWriteAt = 100000;
    const std::string content = pattern(500000);
    sshx::SftpTransfer full(link.client);
    full.upload("/full", [&](std::uint64_t offset, std::uint8_t* out, std::size_t space) -> long long {
        const std::size_t count = std::min(space, content.size() - std::size_t(offset));
        std::memcpy(out, content.data() + offset, count);
        return static_cast<long long>(count);
    });
    run(link, full);
    CHECK(full.done() && !full.ok());
    CHECK_EQ(full.error(), std::string("cannot write /full: disk full"));
    // The answers that were in flight come, and the object works again.
    for (int round = 0; round < 10; ++round) {
        link.toServer();
        link.toClient([&](const SftpEvent& event) { full.handle(event); });
    }
    CHECK_EQ(link.client.inFlight(), 0u);
    // The local file cannot be read, or cannot be written.
    sshx::SftpTransfer unreadable(link.client);
    unreadable.upload("/u", [](std::uint64_t, std::uint8_t*, std::size_t) -> long long { return -1; });
    run(link, unreadable);
    CHECK_EQ(unreadable.error(), std::string("cannot read the local file"));
    link.server.files["/data"] = pattern(100000);
    sshx::SftpTransfer unwritable(link.client);
    unwritable.download("/data", [](std::uint64_t, const std::uint8_t*, std::size_t) { return false; });
    run(link, unwritable);
    CHECK_EQ(unwritable.error(), std::string("cannot write the local file"));
}

TEST(badPackets)
{
    const auto failure = [](const std::vector<std::uint8_t>& bytes, bool init = true, bool request = false) {
        SftpLink link;
        if (init)
            start(link);
        if (request) {
            link.client.stat("/x");  // request number 1
            link.toServer();
            link.server.out.clear();
        }
        link.client.receive(bytes.data(), bytes.size());
        const SftpEvent event = link.client.next();
        CHECK(link.client.next().type == Type::None);  // nothing after a failure
        return event.type == Type::Failed ? std::string(event.text) : std::string("(no failure)");
    };
    CHECK_EQ(failure({0, 0, 0, 0}), std::string("bad SFTP packet length"));
    CHECK_EQ(failure({0, 4, 0, 1, 0}), std::string("bad SFTP packet length"));  // more than 256 KiB
    CHECK_EQ(failure({0, 0, 0, 5, 2, 0, 0, 0, 3}), std::string("an SFTP version packet at the wrong time"));
    CHECK_EQ(failure({0, 0, 0, 5, 2, 0, 0, 0, 3}, false), std::string("an SFTP version packet at the wrong time"));
    CHECK_EQ(failure({0, 0, 0, 9, 101, 0, 0, 0, 9, 0, 0, 0, 0}), std::string("an SFTP answer to no request"));
    CHECK_EQ(failure({0, 0, 0, 2, 101, 0}), std::string("an SFTP answer to no request"));
    CHECK_EQ(failure({0, 0, 0, 7, 101, 0, 0, 0, 1, 0, 0}, true, true), std::string("bad SFTP packet"));
    CHECK_EQ(failure({0, 0, 0, 9, 103, 0, 0, 0, 1, 0, 0, 0, 9}, true, true), std::string("bad SFTP packet"));
    CHECK_EQ(failure({0, 0, 0, 9, 104, 0, 0, 0, 1, 0, 0, 0, 2}, true, true), std::string("bad SFTP name list"));
    CHECK_EQ(failure({0, 0, 0, 5, 201, 0, 0, 0, 1}, true, true), std::string("an SFTP extended answer to a request that has none"));
    CHECK_EQ(failure({0, 0, 0, 5, 77, 0, 0, 0, 1}, true, true), std::string("an SFTP packet of a type that is not known"));
    // A version that is not 3.
    SftpLink link;
    link.client.init();
    const std::uint8_t version[] = {0, 0, 0, 5, 2, 0, 0, 0, 2};
    link.client.receive(version, sizeof version);
    CHECK_EQ(std::string(link.client.next().text), std::string("the server does not speak SFTP version 3"));
}

int main()
{
    return tst::runAll("sshx_sftp");
}
