// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// The data types of the SSH wire format (RFC 4251, section 5): a reader that checks each bound, and a writer into a
// buffer of a fixed size. No allocation.
#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string_view>

namespace sshx {

/// A view of bytes. It owns nothing.
struct Bytes
{
    const std::uint8_t* data = nullptr;
    std::size_t size = 0;

    std::string_view text() const noexcept { return {reinterpret_cast<const char*>(data), size}; }
    bool equals(std::string_view other) const noexcept { return text() == other; }
};

inline Bytes bytesOf(std::string_view text) noexcept
{
    return {reinterpret_cast<const std::uint8_t*>(text.data()), text.size()};
}

/// Reads fields from a packet. A read past the end gives zero or an empty view and makes the reader fail; the failure
/// stays. Read all fields, then call ok() or done() one time.
class Reader
{
public:
    Reader(const std::uint8_t* data, std::size_t size) noexcept : at_(data), left_(size) {}
    explicit Reader(Bytes bytes) noexcept : Reader(bytes.data, bytes.size) {}

    std::uint8_t byte() noexcept
    {
        const Bytes b = bytes(1);
        return b.size ? b.data[0] : std::uint8_t(0);
    }
    bool boolean() noexcept { return byte() != 0; }
    std::uint32_t u32() noexcept
    {
        const Bytes b = bytes(4);
        if (!b.size)
            return 0;
        return (std::uint32_t(b.data[0]) << 24) | (std::uint32_t(b.data[1]) << 16) | (std::uint32_t(b.data[2]) << 8) |
               b.data[3];
    }
    std::uint64_t u64() noexcept
    {
        const std::uint64_t high = u32();
        return (high << 32) | u32();
    }
    /// A string: a 32-bit length, then the bytes.
    Bytes string() noexcept { return bytes(u32()); }
    /// `count` bytes with no length in front.
    Bytes bytes(std::size_t count) noexcept
    {
        if (!ok_ || count > left_) {
            ok_ = false;
            left_ = 0;
            return {};
        }
        const Bytes out{at_, count};
        at_ += count;
        left_ -= count;
        return out;
    }
    Bytes rest() noexcept { return bytes(left_); }

    std::size_t left() const noexcept { return left_; }
    /// No read went past the end.
    bool ok() const noexcept { return ok_; }
    /// No read went past the end, and no byte is left.
    bool done() const noexcept { return ok_ && left_ == 0; }

private:
    const std::uint8_t* at_;
    std::size_t left_;
    bool ok_ = true;
};

/// Writes fields into a buffer of `capacity` bytes. A write past the end writes nothing and makes the writer fail.
class Writer
{
public:
    Writer(std::uint8_t* out, std::size_t capacity) noexcept : out_(out), capacity_(capacity) {}

    void byte(std::uint8_t value) noexcept { raw(&value, 1); }
    void boolean(bool value) noexcept { byte(value ? 1 : 0); }
    void u32(std::uint32_t value) noexcept
    {
        const std::uint8_t b[4] = {std::uint8_t(value >> 24), std::uint8_t(value >> 16), std::uint8_t(value >> 8),
                                   std::uint8_t(value)};
        raw(b, 4);
    }
    void u64(std::uint64_t value) noexcept
    {
        u32(std::uint32_t(value >> 32));
        u32(std::uint32_t(value));
    }
    void string(const void* data, std::size_t size) noexcept
    {
        u32(std::uint32_t(size));
        raw(data, size);
    }
    void string(std::string_view text) noexcept { string(text.data(), text.size()); }
    void string(Bytes bytes) noexcept { string(bytes.data, bytes.size); }
    /// An mpint from a big-endian number that is not negative: no zero bytes in front, and one zero byte when the
    /// top bit is set.
    void mpint(const std::uint8_t* bigEndian, std::size_t size) noexcept
    {
        while (size && *bigEndian == 0) {
            ++bigEndian;
            --size;
        }
        const bool pad = size && (*bigEndian & 0x80);
        u32(std::uint32_t(size + pad));
        if (pad)
            byte(0);
        raw(bigEndian, size);
    }
    void raw(const void* data, std::size_t size) noexcept
    {
        if (!ok_ || size > capacity_ - size_) {
            ok_ = false;
            return;
        }
        if (size)
            std::memcpy(out_ + size_, data, size);
        size_ += size;
    }

    const std::uint8_t* data() const noexcept { return out_; }
    std::size_t size() const noexcept { return size_; }
    bool ok() const noexcept { return ok_; }
    Bytes bytes() const noexcept { return {out_, size_}; }

private:
    std::uint8_t* out_;
    std::size_t capacity_, size_ = 0;
    bool ok_ = true;
};

/// Whether the name-list `list` (names with commas between them) has `name`.
inline bool nameListHas(std::string_view list, std::string_view name) noexcept
{
    while (!list.empty()) {
        const std::size_t comma = list.find(',');
        if (list.substr(0, comma) == name)
            return true;
        if (comma == std::string_view::npos)
            break;
        list.remove_prefix(comma + 1);
    }
    return false;
}

/// The first name of `ours` that `theirs` has too: the choice of the client (RFC 4253, section 7.1). Empty for none.
inline std::string_view chooseName(std::string_view ours, std::string_view theirs) noexcept
{
    while (!ours.empty()) {
        const std::size_t comma = ours.find(',');
        const std::string_view name = ours.substr(0, comma);
        if (nameListHas(theirs, name))
            return name;
        if (comma == std::string_view::npos)
            break;
        ours.remove_prefix(comma + 1);
    }
    return {};
}

}  // namespace sshx
