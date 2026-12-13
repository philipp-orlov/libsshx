// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// The SFTP protocol of a client, version 3 (draft-ietf-secsh-filexfer-02), with the OpenSSH extensions
// posix-rename, statvfs, fsync, limits, copy-data and home-directory. The object does no I/O: the owner moves the
// bytes between it and a channel with the subsystem "sftp". It allocates its two buffers when it starts.
//
//   sshx::Sftp sftp;
//   sftp.init();
//   for (;;) {
//       write sftp.output() to the channel, then sftp.consumeOutput(written);
//       consumed = sftp.receive(bytes of the channel);
//       while ((event = sftp.next()).type != sshx::SftpEvent::Type::None) { handle the event }
//   }
#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <string_view>

#include "sshx/wire.hpp"

namespace sshx {

/// The largest SFTP packet that the client accepts.
inline constexpr std::size_t kSftpMaxPacket = 256 * 1024;
/// How many requests can wait for their answer at one time.
inline constexpr unsigned kSftpMaxRequests = 64;
/// The most bytes of one read or write request. Each SFTP server accepts this size.
inline constexpr std::uint32_t kSftpChunk = 32768;

enum class SftpStatus : std::uint32_t
{
    Ok = 0,
    Eof = 1,
    NoSuchFile = 2,
    PermissionDenied = 3,
    Failure = 4,
    BadMessage = 5,
    NoConnection = 6,
    ConnectionLost = 7,
    Unsupported = 8,
};

/// The flags of open().
enum SftpOpen : std::uint32_t
{
    kSftpRead = 1,
    kSftpWrite = 2,
    kSftpAppend = 4,
    kSftpCreate = 8,
    kSftpTruncate = 16,
    kSftpExclusive = 32,
};

struct SftpAttributes
{
    bool hasSize = false, hasIds = false, hasPermissions = false, hasTimes = false;
    std::uint64_t size = 0;
    std::uint32_t uid = 0, gid = 0;
    std::uint32_t permissions = 0;  ///< the mode of POSIX, with the file type bits
    std::uint32_t accessTime = 0, modifyTime = 0;  ///< seconds from 1970
    bool isDirectory() const noexcept { return hasPermissions && (permissions & 0170000) == 0040000; }
    bool isLink() const noexcept { return hasPermissions && (permissions & 0170000) == 0120000; }
};

struct SftpName
{
    std::string_view name;
    std::string_view longName;  ///< a line as of "ls -l"
    SftpAttributes attributes;
};

struct SftpStatVfs
{
    std::uint64_t blockSize = 0, fragmentSize = 0, blocks = 0, freeBlocks = 0, availableBlocks = 0;
    std::uint64_t files = 0, freeFiles = 0, availableFiles = 0, id = 0, flags = 0, maxNameLength = 0;
};

struct SftpLimits
{
    std::uint64_t maxPacket = 0, maxRead = 0, maxWrite = 0, maxOpenHandles = 0;
};

struct SftpEvent
{
    enum class Type
    {
        None,        ///< no event now: give more bytes
        Version,     ///< the answer to init(): requests work now. `code` is the version.
        Status,      ///< `status` and `text`: the result of a request with no other answer, or an error
        Handle,      ///< `data`: the handle of open() or openDirectory()
        Data,        ///< `data`: the bytes of read()
        Names,       ///< `count` names in `data`: read them with SftpNames
        Attributes,  ///< `attributes`
        StatVfs,     ///< `vfs`
        Limits,      ///< `limits`
        Failed,      ///< a bad packet: `text`. The object takes no more bytes.
    };
    Type type = Type::None;
    std::uint32_t id = 0;  ///< the number that the request returned
    SftpStatus status = SftpStatus::Ok;
    std::uint32_t code = 0, count = 0;
    Bytes data;             ///< valid until the next call of next() or receive()
    std::string_view text;  ///< valid until the next call of next() or receive()
    SftpAttributes attributes;
    SftpStatVfs vfs;
    SftpLimits limits;
};

/// Reads the names of a Names event.
class SftpNames
{
public:
    explicit SftpNames(const SftpEvent& event) noexcept : reader_(event.data), left_(event.count) {}
    bool next(SftpName& out) noexcept;

private:
    Reader reader_;
    std::uint32_t left_;
};

class Sftp
{
public:
    Sftp();
    ~Sftp();
    Sftp(const Sftp&) = delete;
    Sftp& operator=(const Sftp&) = delete;

    // ---- input ----
    /// Takes bytes of the channel. Returns how many it took: less than `size` when its buffer is full. Then call
    /// next() until it gives None, and give the other bytes.
    std::size_t receive(const std::uint8_t* data, std::size_t size) noexcept;
    SftpEvent next() noexcept;

    // ---- output ----
    /// The bytes to write to the channel. They stay at their address until consumeOutput.
    Bytes output() const noexcept { return {out_.get() + outBegin_, outEnd_ - outBegin_}; }
    void consumeOutput(std::size_t size) noexcept;

    /// Sends the version of the client. The Version event follows. Send no request before it.
    void init() noexcept;
    bool ready() const noexcept { return ready_; }
    bool failed() const noexcept { return failed_; }
    /// How many requests wait for their answer.
    unsigned inFlight() const noexcept { return inFlight_; }
    /// Whether the server has the extension: "statvfs@openssh.com" for example.
    bool has(std::string_view extension) const noexcept;

    // ---- requests ----
    // Each request returns its number, which the event of its answer has. It returns 0 when it cannot send now:
    // before the Version event, with 64 requests that wait for their answer, with no space in the output, or after
    // a failure. The answer is the event in the comment, or a Status event with the error.

    std::uint32_t open(std::string_view path, std::uint32_t flags, std::uint32_t permissions = 0644) noexcept;  // Handle
    std::uint32_t close(Bytes handle) noexcept;                                                                 // Status
    /// `size`: not more than kSftpChunk. The server can give less. Status Eof at the end of the file.
    std::uint32_t read(Bytes handle, std::uint64_t offset, std::uint32_t size) noexcept;                        // Data
    /// `size`: not more than kSftpChunk.
    std::uint32_t write(Bytes handle, std::uint64_t offset, const void* data, std::size_t size) noexcept;       // Status
    std::uint32_t stat(std::string_view path) noexcept;                  // Attributes; follows links
    std::uint32_t linkStat(std::string_view path) noexcept;              // Attributes; does not follow a link
    std::uint32_t handleStat(Bytes handle) noexcept;                     // Attributes
    std::uint32_t setPermissions(std::string_view path, std::uint32_t permissions) noexcept;                   // Status
    std::uint32_t setTimes(std::string_view path, std::uint32_t accessTime, std::uint32_t modifyTime) noexcept;  // Status
    std::uint32_t openDirectory(std::string_view path) noexcept;         // Handle
    std::uint32_t readDirectory(Bytes handle) noexcept;                  // Names; Status Eof after the last name
    std::uint32_t remove(std::string_view path) noexcept;                // Status
    std::uint32_t makeDirectory(std::string_view path, std::uint32_t permissions = 0755) noexcept;             // Status
    std::uint32_t removeDirectory(std::string_view path) noexcept;       // Status
    std::uint32_t realPath(std::string_view path) noexcept;              // Names with 1 name: the absolute path
    std::uint32_t readLink(std::string_view path) noexcept;              // Names with 1 name: the target
    /// Replaces `to` when it is there, with the extension posix-rename. Without the extension: the rename of the
    /// protocol, which fails when `to` is there.
    std::uint32_t rename(std::string_view from, std::string_view to) noexcept;                                  // Status
    // The extensions. A request returns 0 when the server does not have its extension.
    std::uint32_t statVfs(std::string_view path) noexcept;               // StatVfs
    std::uint32_t sync(Bytes handle) noexcept;                           // Status
    std::uint32_t limits() noexcept;                                     // Limits
    /// Copies bytes between two open files on the server. `size` 0: to the end of the file.
    std::uint32_t copyData(Bytes from, std::uint64_t fromOffset, std::uint64_t size, Bytes to, std::uint64_t toOffset) noexcept;  // Status
    /// The home directory of the user `user` of the server.
    std::uint32_t homeDirectory(std::string_view user) noexcept;         // Names with 1 name

private:
    enum class Kind : std::uint8_t { Free, Plain, StatVfs, Limits };
    struct Slot
    {
        std::uint32_t id = 0;
        Kind kind = Kind::Free;
    };

    Writer begin(std::uint8_t type, std::uint32_t& id) noexcept;
    std::uint32_t end(const Writer& writer, std::uint32_t id, Kind kind = Kind::Plain) noexcept;
    std::uint32_t pathRequest(std::uint8_t type, std::string_view path) noexcept;
    std::uint32_t handleRequest(std::uint8_t type, Bytes handle) noexcept;
    Writer beginExtended(std::string_view name, std::uint32_t& id) noexcept;
    SftpEvent fail(std::string_view text) noexcept;
    SftpEvent parse(Bytes packet) noexcept;

    std::unique_ptr<std::uint8_t[]> in_, out_;
    std::size_t inBegin_ = 0, inEnd_ = 0, outBegin_ = 0, outEnd_ = 0;
    Slot slots_[kSftpMaxRequests];
    unsigned inFlight_ = 0;
    std::uint32_t nextId_ = 1;
    bool ready_ = false, failed_ = false, initSent_ = false;
    std::uint32_t extensions_ = 0;
};

/// Copies one file from or to the server, with up to 64 requests in flight. The owner reads and writes the local
/// file in the two functions. One object makes one copy.
class SftpTransfer
{
public:
    /// Reads up to `size` bytes of the local file at `offset`. Returns the count, 0 at the end, -1 for an error.
    using ReadLocal = std::function<long long(std::uint64_t offset, std::uint8_t* out, std::size_t size)>;
    /// Writes bytes to the local file at `offset`. False for an error.
    using WriteLocal = std::function<bool(std::uint64_t offset, const std::uint8_t* data, std::size_t size)>;

    /// `sftp` must live longer than this object, and be ready.
    explicit SftpTransfer(Sftp& sftp);
    ~SftpTransfer();

    void download(std::string_view remotePath, WriteLocal write);
    void upload(std::string_view remotePath, ReadLocal read, std::uint32_t permissions = 0644);

    /// Give each event of the Sftp object. True when the event was an answer to this copy.
    bool handle(const SftpEvent& event);
    /// Sends requests while the Sftp object takes them. Call it after handle(), and when the output has space again.
    void pump();

    bool done() const noexcept { return state_ == State::Done || state_ == State::Failed; }
    bool ok() const noexcept { return state_ == State::Done; }
    const std::string& error() const noexcept { return error_; }
    /// The bytes that are at their destination.
    std::uint64_t bytes() const noexcept { return bytes_; }

private:
    enum class State { Idle, Opening, Running, Closing, Done, Failed };
    struct Pending
    {
        std::uint32_t id = 0;  ///< 0 with a size: a read to send again
        std::uint64_t offset = 0;
        std::uint32_t size = 0;
    };
    void failWith(std::string text);
    Pending* find(std::uint32_t id) noexcept;

    Sftp& sftp_;
    State state_ = State::Idle;
    bool upload_ = false, endSeen_ = false, openWanted_ = false, closeWanted_ = false;
    std::string path_, handle_, error_;
    std::uint32_t permissions_ = 0, requestId_ = 0;
    ReadLocal read_;
    WriteLocal write_;
    Pending pending_[kSftpMaxRequests];
    unsigned pendingCount_ = 0, resendCount_ = 0;
    std::uint64_t nextOffset_ = 0, bytes_ = 0;
    std::unique_ptr<std::uint8_t[]> chunk_;  ///< upload: the bytes of the local file that wait for a free request
    std::size_t chunkSize_ = 0;
};

}  // namespace sshx
