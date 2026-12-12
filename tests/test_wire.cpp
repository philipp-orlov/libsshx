// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

#include <string>

#include "mini_test.hpp"
#include "sshx/wire.hpp"

using sshx::Bytes;
using sshx::Reader;
using sshx::Writer;

TEST(writesAndReadsEachType)
{
    std::uint8_t buffer[64];
    Writer writer(buffer, sizeof buffer);
    writer.byte(7);
    writer.boolean(true);
    writer.u32(0x01020304u);
    writer.u64(0x0102030405060708u);
    writer.string("abc");
    CHECK(writer.ok());
    CHECK_EQ(writer.size(), std::size_t(1 + 1 + 4 + 8 + 4 + 3));
    const std::uint8_t expected[] = {7, 1, 1, 2, 3, 4, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0, 3, 'a', 'b', 'c'};
    CHECK(std::memcmp(buffer, expected, sizeof expected) == 0);

    Reader reader(writer.bytes());
    CHECK_EQ(reader.byte(), std::uint8_t(7));
    CHECK(reader.boolean());
    CHECK_EQ(reader.u32(), 0x01020304u);
    CHECK_EQ(reader.u64(), std::uint64_t(0x0102030405060708u));
    CHECK(reader.string().equals("abc"));
    CHECK(reader.done());
}

TEST(readPastTheEndFailsAndStays)
{
    const std::uint8_t data[] = {0, 0, 0, 5, 'a', 'b'};  // a string of 5 bytes, but only 2 are there
    Reader reader(data, sizeof data);
    CHECK_EQ(reader.string().size, std::size_t(0));
    CHECK(!reader.ok());
    CHECK_EQ(reader.byte(), std::uint8_t(0));  // the 'a' is not given after a failure
    CHECK_EQ(reader.left(), std::size_t(0));
    CHECK(!reader.done());

    const std::uint8_t huge[] = {0xff, 0xff, 0xff, 0xff, 1};
    Reader second(huge, sizeof huge);
    CHECK_EQ(second.string().size, std::size_t(0));
    CHECK(!second.ok());

    Reader third(data, 3);
    CHECK_EQ(third.u32(), 0u);
    CHECK(!third.ok());

    Reader extra(data, 1);
    CHECK(extra.ok());
    CHECK(!extra.done());  // a byte is left
}

TEST(writePastTheEndFails)
{
    std::uint8_t buffer[6] = {};
    Writer writer(buffer, sizeof buffer);
    writer.u32(1);
    writer.string("abc");  // 7 bytes do not fit the 2 that are left
    CHECK(!writer.ok());
    CHECK_EQ(writer.size(), std::size_t(4));
    writer.byte(9);  // the failure stays
    CHECK_EQ(buffer[4], std::uint8_t(0));
}

TEST(mpint)
{
    // RFC 4251, section 5: the examples that are not negative.
    struct Row
    {
        std::vector<std::uint8_t> number, encoded;
    };
    const Row rows[] = {
        {{}, {0, 0, 0, 0}},
        {{0, 0}, {0, 0, 0, 0}},
        {{0x09, 0xa3, 0x78, 0xf9, 0xb2, 0xe3, 0x32, 0xa7}, {0, 0, 0, 8, 0x09, 0xa3, 0x78, 0xf9, 0xb2, 0xe3, 0x32, 0xa7}},
        {{0x80}, {0, 0, 0, 2, 0, 0x80}},
        {{0, 0, 0x7f, 1}, {0, 0, 0, 2, 0x7f, 1}},
    };
    for (const Row& row : rows) {
        std::uint8_t buffer[32];
        Writer writer(buffer, sizeof buffer);
        writer.mpint(row.number.data(), row.number.size());
        CHECK(writer.ok());
        CHECK(std::vector<std::uint8_t>(buffer, buffer + writer.size()) == row.encoded);
    }
}

TEST(nameLists)
{
    CHECK(sshx::nameListHas("a,bb,ccc", "a"));
    CHECK(sshx::nameListHas("a,bb,ccc", "bb"));
    CHECK(sshx::nameListHas("a,bb,ccc", "ccc"));
    CHECK(!sshx::nameListHas("a,bb,ccc", "b"));
    CHECK(!sshx::nameListHas("a,bb,ccc", "cc"));
    CHECK(!sshx::nameListHas("", "a"));
    CHECK(!sshx::nameListHas("a,bb", ""));
    // The first name of the client that the server has wins, not the first name of the server.
    CHECK_EQ(std::string(sshx::chooseName("x,y,z", "z,y")), std::string("y"));
    CHECK_EQ(std::string(sshx::chooseName("x,y", "a,b")), std::string());
    CHECK_EQ(std::string(sshx::chooseName("", "a")), std::string());
}

int main() { return tst::runAll("sshx_wire"); }
