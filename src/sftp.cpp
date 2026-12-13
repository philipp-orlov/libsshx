// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

#include "sshx/sftp.hpp"

#include <cstring>

namespace sshx {

namespace {

constexpr std::size_t kInCapacity = 4 + kSftpMaxPacket;
constexpr std::size_t kOutCapacity = kSftpMaxRequests * (kSftpChunk + 1024);

enum : std::uint8_t
{
    kInit = 1,
    kVersion = 2,
    kOpen = 3,
    kClose = 4,
    kRead = 5,
    kWrite = 6,
    kLstat = 7,
    kFstat = 8,
    kSetstat = 9,
    kOpendir = 11,
    kReaddir = 12,
    kRemove = 13,
    kMkdir = 14,
    kRmdir = 15,
    kRealpath = 16,
    kStat = 17,
    kRename = 18,
    kReadlink = 19,
    kStatus = 101,
    kHandle = 102,
    kData = 103,
    kName = 104,
    kAttrs = 105,
    kExtended = 200,
    kExtendedReply = 201,
};

enum : std::uint32_t
{
    kAttrSize = 1,
    kAttrIds = 2,
    kAttrPermissions = 4,
    kAttrTimes = 8,
    kAttrExtended = 0x80000000u,
};

// The extensions, each with its bit in extensions_.
constexpr std::string_view kExtensions[] = {"posix-rename@openssh.com", "statvfs@openssh.com", "fsync@openssh.com",
                                            "limits@openssh.com",       "copy-data",           "home-directory"};

std::uint32_t loadBe32(const std::uint8_t* p) noexcept
{
    return (std::uint32_t(p[0]) << 24) | (std::uint32_t(p[1]) << 16) | (std::uint32_t(p[2]) << 8) | p[3];
}

SftpAttributes readAttributes(Reader& reader) noexcept
{
    SftpAttributes a;
    const std::uint32_t flags = reader.u32();
    if (flags & kAttrSize) {
        a.hasSize = true;
        a.size = reader.u64();
    }
    if (flags & kAttrIds) {
        a.hasIds = true;
        a.uid = reader.u32();
        a.gid = reader.u32();
    }
    if (flags & kAttrPermissions) {
        a.hasPermissions = true;
        a.permissions = reader.u32();
    }
    if (flags & kAttrTimes) {
        a.hasTimes = true;
        a.accessTime = reader.u32();
        a.modifyTime = reader.u32();
    }
    if (flags & kAttrExtended) {
        const std::uint32_t count = reader.u32();
        for (std::uint32_t i = 0; i < count && reader.ok(); ++i) {
            reader.string();
            reader.string();
        }
    }
    return a;
}

}  // namespace

bool SftpNames::next(SftpName& out) noexcept
{
    if (left_ == 0)
        return false;
    --left_;
    out.name = reader_.string().text();
    out.longName = reader_.string().text();
    out.attributes = readAttributes(reader_);
    return reader_.ok();
}

Sftp::Sftp() : in_(new std::uint8_t[kInCapacity]), out_(new std::uint8_t[kOutCapacity]) {}

Sftp::~Sftp() = default;

// ---- input ----------------------------------------------------------------------------------------------------------

std::size_t Sftp::receive(const std::uint8_t* data, std::size_t size) noexcept
{
    if (failed_)
        return size;
    if (inBegin_ == inEnd_) {
        inBegin_ = inEnd_ = 0;
    } else if (inBegin_ && kInCapacity - inEnd_ < size) {
        std::memmove(in_.get(), in_.get() + inBegin_, inEnd_ - inBegin_);
        inEnd_ -= inBegin_;
        inBegin_ = 0;
    }
    const std::size_t count = size < kInCapacity - inEnd_ ? size : kInCapacity - inEnd_;
    if (count)
        std::memcpy(in_.get() + inEnd_, data, count);
    inEnd_ += count;
    return count;
}

SftpEvent Sftp::fail(std::string_view text) noexcept
{
    failed_ = true;
    SftpEvent event;
    event.type = SftpEvent::Type::Failed;
    event.text = text;
    return event;
}

SftpEvent Sftp::next() noexcept
{
    if (failed_ || inEnd_ - inBegin_ < 4)
        return {};
    const std::uint8_t* at = in_.get() + inBegin_;
    const std::uint32_t length = loadBe32(at);
    // The length is checked before the object waits for that many bytes.
    if (length == 0 || length > kSftpMaxPacket)
        return fail("bad SFTP packet length");
    if (inEnd_ - inBegin_ < 4 + std::size_t(length))
        return {};
    inBegin_ += 4 + std::size_t(length);
    return parse({at + 4, length});
}

SftpEvent Sftp::parse(Bytes packet) noexcept
{
    Reader reader(packet);
    const std::uint8_t type = reader.byte();
    SftpEvent event;
    if (type == kVersion) {
        if (!initSent_ || ready_)
            return fail("an SFTP version packet at the wrong time");
        event.code = reader.u32();
        while (reader.ok() && reader.left()) {
            const std::string_view name = reader.string().text();
            reader.string();
            for (std::size_t i = 0; i < sizeof kExtensions / sizeof kExtensions[0]; ++i)
                if (name == kExtensions[i])
                    extensions_ |= 1u << i;
        }
        if (!reader.done() || event.code != 3)
            return fail("the server does not speak SFTP version 3");
        ready_ = true;
        event.type = SftpEvent::Type::Version;
        return event;
    }
    event.id = reader.u32();
    Slot* slot = nullptr;
    for (Slot& s : slots_)
        if (s.kind != Kind::Free && s.id == event.id)
            slot = &s;
    if (!reader.ok() || !slot)
        return fail("an SFTP answer to no request");
    const Kind kind = slot->kind;
    slot->kind = Kind::Free;
    --inFlight_;

    switch (type) {
        case kStatus:
            event.type = SftpEvent::Type::Status;
            event.status = SftpStatus(reader.u32());
            if (reader.left()) {  // a server of an old version sends no text
                event.text = reader.string().text();
                reader.string();
            }
            break;
        case kHandle:
            event.type = SftpEvent::Type::Handle;
            event.data = reader.string();
            if (event.data.size > 256)
                return fail("an SFTP handle of more than 256 bytes");
            break;
        case kData:
            event.type = SftpEvent::Type::Data;
            event.data = reader.string();
            break;
        case kName: {
            event.type = SftpEvent::Type::Names;
            event.count = reader.u32();
            event.data = reader.rest();
            // Check each name now: the owner then reads them with no failure.
            Reader check(event.data);
            for (std::uint32_t i = 0; i < event.count; ++i) {
                check.string();
                check.string();
                readAttributes(check);
                if (!check.ok())
                    return fail("bad SFTP name list");
            }
            if (!check.done())
                return fail("bad SFTP name list");
            break;
        }
        case kAttrs:
            event.type = SftpEvent::Type::Attributes;
            event.attributes = readAttributes(reader);
            break;
        case kExtendedReply:
            if (kind == Kind::StatVfs) {
                event.type = SftpEvent::Type::StatVfs;
                std::uint64_t* fields[] = {&event.vfs.blockSize, &event.vfs.fragmentSize, &event.vfs.blocks, &event.vfs.freeBlocks,
                                           &event.vfs.availableBlocks, &event.vfs.files, &event.vfs.freeFiles, &event.vfs.availableFiles,
                                           &event.vfs.id, &event.vfs.flags, &event.vfs.maxNameLength};
                for (std::uint64_t* field : fields)
                    *field = reader.u64();
            } else if (kind == Kind::Limits) {
                event.type = SftpEvent::Type::Limits;
                event.limits.maxPacket = reader.u64();
                event.limits.maxRead = reader.u64();
                event.limits.maxWrite = reader.u64();
                event.limits.maxOpenHandles = reader.u64();
            } else {
                return fail("an SFTP extended answer to a request that has none");
            }
            break;
        default: return fail("an SFTP packet of a type that is not known");
    }
    if (!reader.done())
        return fail("bad SFTP packet");
    return event;
}

// ---- output ---------------------------------------------------------------------------------------------------------

void Sftp::consumeOutput(std::size_t size) noexcept
{
    outBegin_ += size < outEnd_ - outBegin_ ? size : outEnd_ - outBegin_;
    if (outBegin_ == outEnd_)
        outBegin_ = outEnd_ = 0;
}

void Sftp::init() noexcept
{
    if (initSent_)
        return;
    const std::uint8_t packet[9] = {0, 0, 0, 5, kInit, 0, 0, 0, 3};
    std::memcpy(out_.get() + outEnd_, packet, sizeof packet);
    outEnd_ += sizeof packet;
    initSent_ = true;
}

bool Sftp::has(std::string_view extension) const noexcept
{
    for (std::size_t i = 0; i < sizeof kExtensions / sizeof kExtensions[0]; ++i)
        if (extension == kExtensions[i])
            return (extensions_ >> i) & 1;
    return false;
}

/// A writer for the packet after its length, with the type and the number of the request. It has no space when the
/// request cannot go out now.
Writer Sftp::begin(std::uint8_t type, std::uint32_t& id) noexcept
{
    id = 0;
    if (!ready_ || failed_ || inFlight_ >= kSftpMaxRequests)
        return Writer(nullptr, 0);
    if (outBegin_ && kOutCapacity - outEnd_ < kSftpChunk + 1024) {
        std::memmove(out_.get(), out_.get() + outBegin_, outEnd_ - outBegin_);
        outEnd_ -= outBegin_;
        outBegin_ = 0;
    }
    if (kOutCapacity - outEnd_ < 4)
        return Writer(nullptr, 0);
    id = nextId_++;
    if (nextId_ == 0)
        nextId_ = 1;
    Writer writer(out_.get() + outEnd_ + 4, kOutCapacity - outEnd_ - 4);
    writer.byte(type);
    writer.u32(id);
    return writer;
}

std::uint32_t Sftp::end(const Writer& writer, std::uint32_t id, Kind kind) noexcept
{
    if (!writer.ok() || id == 0)
        return 0;
    const std::size_t size = writer.size();
    std::uint8_t* length = out_.get() + outEnd_;
    length[0] = std::uint8_t(size >> 24);
    length[1] = std::uint8_t(size >> 16);
    length[2] = std::uint8_t(size >> 8);
    length[3] = std::uint8_t(size);
    outEnd_ += 4 + size;
    for (Slot& slot : slots_) {
        if (slot.kind == Kind::Free) {
            slot.id = id;
            slot.kind = kind;
            break;
        }
    }
    ++inFlight_;
    return id;
}

std::uint32_t Sftp::pathRequest(std::uint8_t type, std::string_view path) noexcept
{
    std::uint32_t id;
    Writer writer = begin(type, id);
    writer.string(path);
    return end(writer, id);
}

std::uint32_t Sftp::handleRequest(std::uint8_t type, Bytes handle) noexcept
{
    std::uint32_t id;
    Writer writer = begin(type, id);
    writer.string(handle);
    return end(writer, id);
}

Writer Sftp::beginExtended(std::string_view name, std::uint32_t& id) noexcept
{
    if (!has(name)) {
        id = 0;
        return Writer(nullptr, 0);
    }
    Writer writer = begin(kExtended, id);
    writer.string(name);
    return writer;
}

std::uint32_t Sftp::open(std::string_view path, std::uint32_t flags, std::uint32_t permissions) noexcept
{
    std::uint32_t id;
    Writer writer = begin(kOpen, id);
    writer.string(path);
    writer.u32(flags);
    writer.u32(kAttrPermissions);
    writer.u32(permissions);
    return end(writer, id);
}

std::uint32_t Sftp::close(Bytes handle) noexcept { return handleRequest(kClose, handle); }

std::uint32_t Sftp::read(Bytes handle, std::uint64_t offset, std::uint32_t size) noexcept
{
    std::uint32_t id;
    Writer writer = begin(kRead, id);
    writer.string(handle);
    writer.u64(offset);
    writer.u32(size < kSftpChunk ? size : kSftpChunk);
    return end(writer, id);
}

std::uint32_t Sftp::write(Bytes handle, std::uint64_t offset, const void* data, std::size_t size) noexcept
{
    if (size > kSftpChunk)
        return 0;
    std::uint32_t id;
    Writer writer = begin(kWrite, id);
    writer.string(handle);
    writer.u64(offset);
    writer.string(data, size);
    return end(writer, id);
}

std::uint32_t Sftp::stat(std::string_view path) noexcept { return pathRequest(kStat, path); }
std::uint32_t Sftp::linkStat(std::string_view path) noexcept { return pathRequest(kLstat, path); }
std::uint32_t Sftp::handleStat(Bytes handle) noexcept { return handleRequest(kFstat, handle); }

std::uint32_t Sftp::setPermissions(std::string_view path, std::uint32_t permissions) noexcept
{
    std::uint32_t id;
    Writer writer = begin(kSetstat, id);
    writer.string(path);
    writer.u32(kAttrPermissions);
    writer.u32(permissions);
    return end(writer, id);
}

std::uint32_t Sftp::setTimes(std::string_view path, std::uint32_t accessTime, std::uint32_t modifyTime) noexcept
{
    std::uint32_t id;
    Writer writer = begin(kSetstat, id);
    writer.string(path);
    writer.u32(kAttrTimes);
    writer.u32(accessTime);
    writer.u32(modifyTime);
    return end(writer, id);
}

std::uint32_t Sftp::openDirectory(std::string_view path) noexcept { return pathRequest(kOpendir, path); }
std::uint32_t Sftp::readDirectory(Bytes handle) noexcept { return handleRequest(kReaddir, handle); }
std::uint32_t Sftp::remove(std::string_view path) noexcept { return pathRequest(kRemove, path); }

std::uint32_t Sftp::makeDirectory(std::string_view path, std::uint32_t permissions) noexcept
{
    std::uint32_t id;
    Writer writer = begin(kMkdir, id);
    writer.string(path);
    writer.u32(kAttrPermissions);
    writer.u32(permissions);
    return end(writer, id);
}

std::uint32_t Sftp::removeDirectory(std::string_view path) noexcept { return pathRequest(kRmdir, path); }
std::uint32_t Sftp::realPath(std::string_view path) noexcept { return pathRequest(kRealpath, path); }
std::uint32_t Sftp::readLink(std::string_view path) noexcept { return pathRequest(kReadlink, path); }

std::uint32_t Sftp::rename(std::string_view from, std::string_view to) noexcept
{
    std::uint32_t id;
    Writer writer = has("posix-rename@openssh.com") ? beginExtended("posix-rename@openssh.com", id) : begin(kRename, id);
    writer.string(from);
    writer.string(to);
    return end(writer, id);
}

std::uint32_t Sftp::statVfs(std::string_view path) noexcept
{
    std::uint32_t id;
    Writer writer = beginExtended("statvfs@openssh.com", id);
    writer.string(path);
    return end(writer, id, Kind::StatVfs);
}

std::uint32_t Sftp::sync(Bytes handle) noexcept
{
    std::uint32_t id;
    Writer writer = beginExtended("fsync@openssh.com", id);
    writer.string(handle);
    return end(writer, id);
}

std::uint32_t Sftp::limits() noexcept
{
    std::uint32_t id;
    Writer writer = beginExtended("limits@openssh.com", id);
    return end(writer, id, Kind::Limits);
}

std::uint32_t Sftp::copyData(Bytes from, std::uint64_t fromOffset, std::uint64_t size, Bytes to, std::uint64_t toOffset) noexcept
{
    std::uint32_t id;
    Writer writer = beginExtended("copy-data", id);
    writer.string(from);
    writer.u64(fromOffset);
    writer.u64(size);
    writer.string(to);
    writer.u64(toOffset);
    return end(writer, id);
}

std::uint32_t Sftp::homeDirectory(std::string_view user) noexcept
{
    std::uint32_t id;
    Writer writer = beginExtended("home-directory", id);
    writer.string(user);
    return end(writer, id);
}

// ---- SftpTransfer ---------------------------------------------------------------------------------------------------

SftpTransfer::SftpTransfer(Sftp& sftp) : sftp_(sftp) {}

SftpTransfer::~SftpTransfer() = default;

void SftpTransfer::download(std::string_view remotePath, WriteLocal write)
{
    path_ = std::string(remotePath);
    write_ = std::move(write);
    upload_ = false;
    state_ = State::Opening;
    openWanted_ = true;
    pump();
}

void SftpTransfer::upload(std::string_view remotePath, ReadLocal read, std::uint32_t permissions)
{
    path_ = std::string(remotePath);
    read_ = std::move(read);
    permissions_ = permissions;
    upload_ = true;
    chunk_.reset(new std::uint8_t[kSftpChunk]);
    state_ = State::Opening;
    openWanted_ = true;
    pump();
}

void SftpTransfer::failWith(std::string text)
{
    if (state_ == State::Failed || state_ == State::Done)
        return;
    error_ = std::move(text);
    // The handle of the server is closed when the request can go out; the copy does not wait for the answer.
    if (!handle_.empty())
        sftp_.close(bytesOf(handle_));
    state_ = State::Failed;
}

SftpTransfer::Pending* SftpTransfer::find(std::uint32_t id) noexcept
{
    for (Pending& pending : pending_)
        if (pending.id == id && pending.size)
            return &pending;
    return nullptr;
}

bool SftpTransfer::handle(const SftpEvent& event)
{
    using Type = SftpEvent::Type;
    if (event.type == Type::Failed) {
        failWith("the SFTP connection failed: " + std::string(event.text));
        return false;
    }
    if (event.id == 0)
        return false;
    const auto status = [&event] {
        return event.text.empty() ? "SFTP status " + std::to_string(std::uint32_t(event.status)) : std::string(event.text);
    };
    if (state_ == State::Opening && event.id == requestId_) {
        requestId_ = 0;
        if (event.type != Type::Handle) {
            failWith("cannot open " + path_ + ": " + status());
            return true;
        }
        handle_.assign(event.data.text());
        state_ = State::Running;
        return true;
    }
    if (state_ == State::Closing && event.id == requestId_) {
        requestId_ = 0;
        handle_.clear();
        if (event.type == Type::Status && event.status == SftpStatus::Ok)
            state_ = State::Done;
        else
            failWith("cannot close " + path_ + ": " + status());
        return true;
    }
    Pending* pending = find(event.id);
    if (!pending)
        return false;
    const Pending request = *pending;
    pending->size = 0;
    pending->id = 0;
    --pendingCount_;
    if (state_ != State::Running)
        return true;  // an answer that came after a failure
    if (upload_) {
        if (event.type == Type::Status && event.status == SftpStatus::Ok)
            bytes_ += request.size;
        else
            failWith("cannot write " + path_ + ": " + status());
        return true;
    }
    if (event.type == Type::Status && event.status == SftpStatus::Eof) {
        endSeen_ = true;
        return true;
    }
    if (event.type != Type::Data || event.data.size > request.size) {
        failWith("cannot read " + path_ + ": " + status());
        return true;
    }
    if (event.data.size == 0) {
        endSeen_ = true;
        return true;
    }
    if (!write_(request.offset, event.data.data, event.data.size)) {
        failWith("cannot write the local file");
        return true;
    }
    bytes_ += event.data.size;
    if (event.data.size < request.size) {
        // The server gave less than the request: ask for the other bytes of this part.
        for (Pending& free : pending_) {
            if (free.size == 0) {
                free.id = 0;
                free.offset = request.offset + event.data.size;
                free.size = request.size - std::uint32_t(event.data.size);
                ++resendCount_;
                break;
            }
        }
    }
    return true;
}

void SftpTransfer::pump()
{
    if (state_ == State::Opening && openWanted_) {
        requestId_ = upload_ ? sftp_.open(path_, kSftpWrite | kSftpCreate | kSftpTruncate, permissions_) : sftp_.open(path_, kSftpRead);
        openWanted_ = requestId_ == 0;
        return;
    }
    if (state_ == State::Closing && closeWanted_) {
        requestId_ = sftp_.close(bytesOf(handle_));
        closeWanted_ = requestId_ == 0;
        return;
    }
    if (state_ != State::Running)
        return;
    const Bytes handle = bytesOf(handle_);
    // Parts that the server answered with less bytes go first.
    for (Pending& pending : pending_) {
        if (resendCount_ == 0)
            break;
        if (pending.size && pending.id == 0) {
            pending.id = sftp_.read(handle, pending.offset, pending.size);
            if (pending.id == 0)
                return;
            --resendCount_;
            ++pendingCount_;
        }
    }
    while (!endSeen_ && pendingCount_ + resendCount_ < kSftpMaxRequests) {
        Pending* free = nullptr;
        for (Pending& pending : pending_)
            if (pending.size == 0)
                free = &pending;
        if (upload_) {
            if (chunkSize_ == 0) {
                const long long got = read_(nextOffset_, chunk_.get(), kSftpChunk);
                if (got < 0) {
                    failWith("cannot read the local file");
                    return;
                }
                if (got == 0) {
                    endSeen_ = true;
                    break;
                }
                chunkSize_ = std::size_t(got);
            }
            const std::uint32_t id = sftp_.write(handle, nextOffset_, chunk_.get(), chunkSize_);
            if (id == 0)
                return;
            *free = {id, nextOffset_, std::uint32_t(chunkSize_)};
            nextOffset_ += chunkSize_;
            chunkSize_ = 0;
        } else {
            const std::uint32_t id = sftp_.read(handle, nextOffset_, kSftpChunk);
            if (id == 0)
                return;
            *free = {id, nextOffset_, kSftpChunk};
            nextOffset_ += kSftpChunk;
        }
        ++pendingCount_;
    }
    if (endSeen_ && pendingCount_ == 0 && resendCount_ == 0) {
        state_ = State::Closing;
        closeWanted_ = true;
        pump();
    }
}

}  // namespace sshx
