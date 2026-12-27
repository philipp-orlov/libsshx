// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

#include "sshx/sftp_server.hpp"

#include <dirent.h>
#include <fcntl.h>
#include <grp.h>
#include <pwd.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <unistd.h>

#include <cerrno>
#include <climits>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <memory>
#include <string>
#include <vector>

#include "sshx/sftp.hpp"
#include "sshx/wire.hpp"

namespace sshx {

namespace {

constexpr std::size_t kInCapacity = 4 + kSftpMaxPacket;
constexpr std::size_t kMaxTransfer = kSftpMaxPacket - 1024;  ///< of one read or write request
constexpr std::size_t kOutCapacity = 2 * (4 + kSftpMaxPacket);
constexpr std::size_t kMaxHandles = 256;

enum Request : std::uint8_t
{
    kInit = 1,
    kOpen = 3,
    kClose = 4,
    kRead = 5,
    kWrite = 6,
    kLstat = 7,
    kFstat = 8,
    kSetstat = 9,
    kFsetstat = 10,
    kOpendir = 11,
    kReaddir = 12,
    kRemove = 13,
    kMkdir = 14,
    kRmdir = 15,
    kRealpath = 16,
    kStat = 17,
    kRename = 18,
    kReadlink = 19,
    kSymlink = 20,
    kExtended = 200,
};

enum Answer : std::uint8_t
{
    kVersion = 2,
    kStatus = 101,
    kHandle = 102,
    kData = 103,
    kName = 104,
    kAttrs = 105,
    kExtendedReply = 201,
};

struct Attributes
{
    bool hasSize = false, hasIds = false, hasPermissions = false, hasTimes = false;
    std::uint64_t size = 0;
    std::uint32_t uid = 0, gid = 0, permissions = 0, accessTime = 0, modifyTime = 0;
};

Attributes readAttributes(Reader& reader) noexcept
{
    Attributes a;
    const std::uint32_t flags = reader.u32();
    if ((a.hasSize = flags & 1))
        a.size = reader.u64();
    if ((a.hasIds = flags & 2)) {
        a.uid = reader.u32();
        a.gid = reader.u32();
    }
    if ((a.hasPermissions = flags & 4))
        a.permissions = reader.u32();
    if ((a.hasTimes = flags & 8)) {
        a.accessTime = reader.u32();
        a.modifyTime = reader.u32();
    }
    if (flags & 0x80000000u) {
        const std::uint32_t count = reader.u32();
        for (std::uint32_t i = 0; i < count && reader.ok(); ++i) {
            reader.string();
            reader.string();
        }
    }
    return a;
}

void writeAttributes(Writer& writer, const struct stat& s) noexcept
{
    writer.u32(1 | 2 | 4 | 8);
    writer.u64(std::uint64_t(s.st_size));
    writer.u32(s.st_uid);
    writer.u32(s.st_gid);
    writer.u32(s.st_mode);
    writer.u32(std::uint32_t(s.st_atime));
    writer.u32(std::uint32_t(s.st_mtime));
}

class Server
{
public:
    Server(int in, int out) : inFd_(in), outFd_(out), in_(new std::uint8_t[kInCapacity]), out_(new std::uint8_t[kOutCapacity]) {}
    ~Server()
    {
        for (Handle& h : handles_)
            h.close();
    }

    int run()
    {
        for (;;) {
            std::size_t at = 0;
            while (inSize_ - at >= 4) {
                Reader length(in_.get() + at, 4);
                const std::size_t size = length.u32();
                if (size == 0 || size > kSftpMaxPacket)
                    return 1;
                if (inSize_ - at - 4 < size)
                    break;
                if (kOutCapacity - outSize_ < 4 + kSftpMaxPacket && !flush())
                    return 1;
                Writer writer(out_.get() + outSize_ + 4, kSftpMaxPacket);
                if (!handle(Reader(in_.get() + at + 4, size), writer))
                    return 1;
                Writer(out_.get() + outSize_, 4).u32(std::uint32_t(writer.size()));
                outSize_ += 4 + writer.size();
                at += 4 + size;
            }
            std::memmove(in_.get(), in_.get() + at, inSize_ - at);
            inSize_ -= at;
            // The answers go out together, before the process waits.
            if (!flush())
                return 1;
            const ssize_t got = ::read(inFd_, in_.get() + inSize_, kInCapacity - inSize_);
            if (got < 0 && errno == EINTR)
                continue;
            if (got <= 0)
                return got == 0 && inSize_ == 0 ? 0 : 1;
            inSize_ += std::size_t(got);
        }
    }

private:
    struct Handle
    {
        int fd = -1;
        DIR* directory = nullptr;
        bool append = false;
        bool used() const noexcept { return fd >= 0 || directory; }
        int close() noexcept
        {
            const int code = directory ? ::closedir(directory) : fd >= 0 ? ::close(fd) : 0;
            *this = Handle();
            return code;
        }
    };

    bool flush() noexcept
    {
        std::size_t at = 0;
        while (at < outSize_) {
            const ssize_t put = ::write(outFd_, out_.get() + at, outSize_ - at);
            if (put < 0 && errno == EINTR)
                continue;
            if (put <= 0)
                return false;
            at += std::size_t(put);
        }
        outSize_ = 0;
        return true;
    }

    static void status(Writer& out, std::uint32_t id, SftpStatus code, const char* text) noexcept
    {
        out.byte(kStatus);
        out.u32(id);
        out.u32(std::uint32_t(code));
        out.string(text);
        out.string("");
    }
    /// A status from the result of a system call, with errno.
    static void result(Writer& out, std::uint32_t id, int code) noexcept
    {
        if (code == 0)
            return status(out, id, SftpStatus::Ok, "Success");
        const int why = errno;
        const SftpStatus s = why == ENOENT || why == ENOTDIR || why == EBADF || why == ELOOP ? SftpStatus::NoSuchFile
                             : why == EPERM || why == EACCES || why == EFAULT                 ? SftpStatus::PermissionDenied
                             : why == ENAMETOOLONG || why == EINVAL                           ? SftpStatus::BadMessage
                             : why == ENOSYS || why == EOPNOTSUPP                             ? SftpStatus::Unsupported
                                                                                              : SftpStatus::Failure;
        status(out, id, s, std::strerror(why));
    }

    static bool path(Reader& reader, std::string& out)
    {
        const Bytes text = reader.string();
        out.assign(text.text());
        if (out.empty())
            out = ".";
        return reader.ok() && out.find('\0') == std::string::npos;
    }
    void newHandle(Writer& out, std::uint32_t id, Handle handle)
    {
        for (std::size_t i = 0; i < kMaxHandles; ++i) {
            if (i == handles_.size())
                handles_.emplace_back();
            if (handles_[i].used())
                continue;
            handles_[i] = handle;
            out.byte(kHandle);
            out.u32(id);
            out.u32(4);
            out.u32(std::uint32_t(i));
            return;
        }
        handle.close();
        errno = EMFILE;
        result(out, id, -1);
    }
    /// The open file or directory of a request, or null with errno.
    Handle* find(Reader& reader, bool directory) noexcept
    {
        Reader number(reader.string());
        const std::uint32_t i = number.u32();
        errno = EBADF;
        if (!number.done() || i >= handles_.size() || !handles_[i].used() || (handles_[i].directory != nullptr) != directory)
            return nullptr;
        return &handles_[i];
    }

    static int apply(const Attributes& a, const char* name, int fd, bool follow) noexcept
    {
        const int flags = follow ? 0 : AT_SYMLINK_NOFOLLOW;
        if (a.hasSize && (!follow || (fd >= 0 ? ::ftruncate(fd, off_t(a.size)) : ::truncate(name, off_t(a.size)))))
            return -1;
        if (a.hasTimes) {
            timespec times[2] = {};
            times[0].tv_sec = a.accessTime;
            times[1].tv_sec = a.modifyTime;
            if (fd >= 0 ? ::futimens(fd, times) : ::utimensat(AT_FDCWD, name, times, flags))
                return -1;
        }
        // The owner before the mode: a new owner takes the set-user-id bit away.
        if (a.hasIds && (fd >= 0 ? ::fchown(fd, a.uid, a.gid) : ::fchownat(AT_FDCWD, name, a.uid, a.gid, flags)))
            return -1;
        if (a.hasPermissions && (fd >= 0 ? ::fchmod(fd, a.permissions & 07777) : ::fchmodat(AT_FDCWD, name, a.permissions & 07777, flags)))
            return -1;
        return 0;
    }

    void open(Reader& reader, Writer& out, std::uint32_t id)
    {
        std::string name;
        const bool good = path(reader, name);
        const std::uint32_t flags = reader.u32();
        const Attributes a = readAttributes(reader);
        if (!good || !reader.done())
            return status(out, id, SftpStatus::BadMessage, "bad request");
        int mode = flags & kSftpRead ? (flags & kSftpWrite ? O_RDWR : O_RDONLY) : O_WRONLY;
        mode |= (flags & kSftpAppend ? O_APPEND : 0) | (flags & kSftpCreate ? O_CREAT : 0) | (flags & kSftpTruncate ? O_TRUNC : 0) |
                (flags & kSftpExclusive ? O_EXCL : 0) | O_CLOEXEC;
        Handle h;
        h.fd = ::open(name.c_str(), mode, a.hasPermissions ? a.permissions & 07777 : 0666);
        h.append = flags & kSftpAppend;
        if (h.fd < 0)
            return result(out, id, -1);
        newHandle(out, id, h);
    }

    void read(Reader& reader, Writer& out, std::uint32_t id)
    {
        Handle* h = find(reader, false);
        const std::uint64_t offset = reader.u64();
        std::size_t size = reader.u32();
        if (!h || !reader.done())
            return result(out, id, -1);
        size = size < kMaxTransfer ? size : kMaxTransfer;
        // Straight into the answer: the type, the id and the size are in front.
        std::uint8_t* data = out_.get() + outSize_ + 4 + 9;
        ssize_t got;
        do
            got = ::pread(h->fd, data, size, off_t(offset));
        while (got < 0 && errno == EINTR);
        if (got < 0 && errno == ESPIPE)
            got = ::read(h->fd, data, size);
        if (got < 0)
            return result(out, id, -1);
        if (got == 0 && size)
            return status(out, id, SftpStatus::Eof, "End of file");
        out.byte(kData);
        out.u32(id);
        out.string(data, std::size_t(got));
    }

    void write(Reader& reader, Writer& out, std::uint32_t id)
    {
        Handle* h = find(reader, false);
        std::uint64_t offset = reader.u64();
        Bytes data = reader.string();
        if (!h || !reader.done())
            return result(out, id, -1);
        while (data.size) {
            ssize_t put = h->append ? ::write(h->fd, data.data, data.size) : ::pwrite(h->fd, data.data, data.size, off_t(offset));
            if (put < 0 && errno == ESPIPE)
                put = ::write(h->fd, data.data, data.size);
            if (put < 0 && errno == EINTR)
                continue;
            if (put <= 0)
                return result(out, id, -1);
            data.data += put;
            data.size -= std::size_t(put);
            offset += std::uint64_t(put);
        }
        result(out, id, 0);
    }

    /// A line as of "ls -l".
    static std::string longName(const std::string& name, const struct stat& s)
    {
        static const char kinds[] = "?pc?d?b?-?l?s???";
        char mode[11] = {kinds[s.st_mode >> 12 & 15]}, when[32] = "", line[512];
        for (int i = 0; i < 9; ++i)
            mode[1 + i] = s.st_mode >> (8 - i) & 1 ? "rwx"[i % 3] : '-';
        if (s.st_mode & S_ISUID)
            mode[3] = mode[3] == 'x' ? 's' : 'S';
        if (s.st_mode & S_ISGID)
            mode[6] = mode[6] == 'x' ? 's' : 'S';
        if (s.st_mode & S_ISVTX)
            mode[9] = mode[9] == 'x' ? 't' : 'T';
        const time_t t = s.st_mtime, now = ::time(nullptr);
        tm local{};
        if (::localtime_r(&t, &local))
            std::strftime(when, sizeof when, now - t > 182 * 86400 || t > now ? "%b %e  %Y" : "%b %e %H:%M", &local);
        std::snprintf(line, sizeof line, "%s %4lu %-8s %-8s %8llu %s ", mode, static_cast<unsigned long>(s.st_nlink),
                      userName(s.st_uid).c_str(), groupName(s.st_gid).c_str(), static_cast<unsigned long long>(s.st_size), when);
        return line + name;
    }
    // The names of the last user and group: the files of a directory mostly have the same ones.
    static const std::string& userName(uid_t id)
    {
        static std::string name;
        static uid_t of = uid_t(-1);
        if (name.empty() || of != id) {
            const passwd* p = ::getpwuid(id);
            name = p ? p->pw_name : std::to_string(id);
            of = id;
        }
        return name;
    }
    static const std::string& groupName(gid_t id)
    {
        static std::string name;
        static gid_t of = gid_t(-1);
        if (name.empty() || of != id) {
            const group* g = ::getgrgid(id);
            name = g ? g->gr_name : std::to_string(id);
            of = id;
        }
        return name;
    }

    void readDirectory(Reader& reader, Writer& out, std::uint32_t id)
    {
        Handle* h = find(reader, true);
        if (!h || !reader.done())
            return result(out, id, -1);
        std::uint8_t* packet = out_.get() + outSize_ + 4;
        std::uint32_t count = 0;
        Writer names(packet + 9, kMaxTransfer);
        while (count < 128 && names.size() < 64 * 1024) {
            errno = 0;
            const dirent* e = ::readdir(h->directory);
            if (!e) {
                if (errno && count == 0)
                    return result(out, id, -1);
                break;
            }
            struct stat s;
            if (::fstatat(::dirfd(h->directory), e->d_name, &s, AT_SYMLINK_NOFOLLOW))
                continue;  // it is gone
            const std::string name = e->d_name;
            names.string(name);
            names.string(longName(name, s));
            writeAttributes(names, s);
            ++count;
        }
        if (count == 0)
            return status(out, id, SftpStatus::Eof, "End of directory");
        out.byte(kName);
        out.u32(id);
        out.u32(count);
        out.raw(names.data(), names.size());
    }

    static void oneName(Writer& out, std::uint32_t id, const std::string& name) noexcept
    {
        out.byte(kName);
        out.u32(id);
        out.u32(1);
        out.string(name);
        out.string(name);
        out.u32(0);  // no attributes
    }
    /// The full name; its last part need not be there.
    static bool fullName(const std::string& name, std::string& out)
    {
        char resolved[PATH_MAX];
        if (::realpath(name.c_str(), resolved)) {
            out = resolved;
            return true;
        }
        if (errno != ENOENT)
            return false;
        std::string trimmed = name;
        while (trimmed.size() > 1 && trimmed.back() == '/')
            trimmed.pop_back();
        const std::size_t slash = trimmed.rfind('/');
        const std::string parent = slash == std::string::npos ? "." : slash == 0 ? "/" : trimmed.substr(0, slash);
        const std::string last = slash == std::string::npos ? trimmed : trimmed.substr(slash + 1);
        if (last == "." || last == ".." || !::realpath(parent.c_str(), resolved)) {
            errno = ENOENT;
            return false;
        }
        out = resolved;
        if (out != "/")
            out += '/';
        out += last;
        return true;
    }

    static void statistics(Writer& out, std::uint32_t id, int code, const struct statvfs& s) noexcept
    {
        if (code)
            return result(out, id, code);
        out.byte(kExtendedReply);
        out.u32(id);
        for (const std::uint64_t value :
             {std::uint64_t(s.f_bsize), std::uint64_t(s.f_frsize), std::uint64_t(s.f_blocks), std::uint64_t(s.f_bfree),
              std::uint64_t(s.f_bavail), std::uint64_t(s.f_files), std::uint64_t(s.f_ffree), std::uint64_t(s.f_favail),
              std::uint64_t(s.f_fsid), std::uint64_t((s.f_flag & ST_RDONLY ? 1 : 0) | (s.f_flag & ST_NOSUID ? 2 : 0)),
              std::uint64_t(s.f_namemax)})
            out.u64(value);
    }

    void extended(Reader& reader, Writer& out, std::uint32_t id)
    {
        const std::string_view name = reader.string().text();
        std::string a, b;
        struct statvfs vfs = {};
        const auto bad = [&] { status(out, id, SftpStatus::BadMessage, "bad request"); };
        if (name == "posix-rename@openssh.com" || name == "hardlink@openssh.com") {
            if (!path(reader, a) || !path(reader, b) || !reader.done())
                return bad();
            return result(out, id, name[0] == 'p' ? ::rename(a.c_str(), b.c_str()) : ::link(a.c_str(), b.c_str()));
        }
        if (name == "statvfs@openssh.com") {
            if (!path(reader, a) || !reader.done())
                return bad();
            return statistics(out, id, ::statvfs(a.c_str(), &vfs), vfs);
        }
        if (name == "fstatvfs@openssh.com" || name == "fsync@openssh.com") {
            const Handle* h = find(reader, false);
            if (!h || !reader.done())
                return result(out, id, -1);
            return name[1] == 's' && name[2] == 'y' ? result(out, id, ::fsync(h->fd)) : statistics(out, id, ::fstatvfs(h->fd, &vfs), vfs);
        }
        if (name == "lsetstat@openssh.com") {
            const bool good = path(reader, a);
            const Attributes attributes = readAttributes(reader);
            return good && reader.done() ? result(out, id, apply(attributes, a.c_str(), -1, false)) : bad();
        }
        if (name == "limits@openssh.com") {
            out.byte(kExtendedReply);
            out.u32(id);
            for (const std::uint64_t value : {std::uint64_t(kSftpMaxPacket), std::uint64_t(kMaxTransfer), std::uint64_t(kMaxTransfer), std::uint64_t(kMaxHandles)})
                out.u64(value);
            return;
        }
        if (name == "home-directory") {
            const std::string user(reader.string().text());
            const passwd* p = user.empty() ? ::getpwuid(::getuid()) : ::getpwnam(user.c_str());
            if (!p) {
                errno = ENOENT;
                return result(out, id, -1);
            }
            return oneName(out, id, p->pw_dir);
        }
        status(out, id, SftpStatus::Unsupported, "no such extension");
    }

    bool handle(Reader reader, Writer& out)
    {
        const std::uint8_t type = reader.byte();
        if (type == kInit) {
            out.byte(kVersion);
            out.u32(3);
            for (const char* name : {"posix-rename@openssh.com", "statvfs@openssh.com", "fstatvfs@openssh.com"}) {
                out.string(name);
                out.string(name[0] == 'p' ? "1" : "2");
            }
            for (const char* name : {"hardlink@openssh.com", "fsync@openssh.com", "lsetstat@openssh.com", "limits@openssh.com", "home-directory"}) {
                out.string(name);
                out.string("1");
            }
            return initialized_ = true;
        }
        const std::uint32_t id = reader.u32();
        if (!reader.ok() || !initialized_)
            return false;
        std::string a, b;
        struct stat s;
        const auto bad = [&] { status(out, id, SftpStatus::BadMessage, "bad request"); };
        const auto attributes = [&](int code) {
            if (code)
                return result(out, id, code);
            out.byte(kAttrs);
            out.u32(id);
            writeAttributes(out, s);
        };
        switch (type) {
            case kOpen: open(reader, out, id); break;
            case kRead: read(reader, out, id); break;
            case kWrite: write(reader, out, id); break;
            case kReaddir: readDirectory(reader, out, id); break;
            case kExtended: extended(reader, out, id); break;
            case kClose: {
                Reader both = reader;
                Handle* h = find(reader, false);
                if (!h)
                    h = find(both, true);
                result(out, id, h ? h->close() : -1);
                break;
            }
            case kFstat: {
                const Handle* h = find(reader, false);
                attributes(h ? ::fstat(h->fd, &s) : -1);
                break;
            }
            case kFsetstat: {
                const Handle* h = find(reader, false);
                const Attributes change = readAttributes(reader);
                if (h && !reader.done())
                    bad();
                else
                    result(out, id, h ? apply(change, "", h->fd, true) : -1);
                break;
            }
            case kSetstat: {
                const bool good = path(reader, a);
                const Attributes change = readAttributes(reader);
                if (!good || !reader.done())
                    bad();
                else
                    result(out, id, apply(change, a.c_str(), -1, true));
                break;
            }
            case kMkdir: {
                const bool good = path(reader, a);
                const Attributes mode = readAttributes(reader);
                if (!good || !reader.done())
                    bad();
                else
                    result(out, id, ::mkdir(a.c_str(), mode.hasPermissions ? mode.permissions & 07777 : 0777));
                break;
            }
            case kRename:
            case kSymlink:
                if (!path(reader, a) || !path(reader, b) || !reader.done()) {
                    bad();
                } else if (type == kSymlink) {
                    result(out, id, ::symlink(a.c_str(), b.c_str()));  // the target is first, as OpenSSH has it
                } else if (::lstat(b.c_str(), &s) == 0) {
                    status(out, id, SftpStatus::Failure, "the new name exists");  // version 3 does not replace a file
                } else {
                    result(out, id, ::rename(a.c_str(), b.c_str()));
                }
                break;
            case kLstat:
            case kStat:
            case kOpendir:
            case kRemove:
            case kRmdir:
            case kRealpath:
            case kReadlink:
                if (!path(reader, a) || !reader.done()) {
                    bad();
                } else if (type == kLstat || type == kStat) {
                    attributes(type == kStat ? ::stat(a.c_str(), &s) : ::lstat(a.c_str(), &s));
                } else if (type == kOpendir) {
                    Handle h;
                    h.directory = ::opendir(a.c_str());
                    if (h.directory)
                        newHandle(out, id, h);
                    else
                        result(out, id, -1);
                } else if (type == kRemove) {
                    result(out, id, ::unlink(a.c_str()));
                } else if (type == kRmdir) {
                    result(out, id, ::rmdir(a.c_str()));
                } else if (type == kRealpath) {
                    if (fullName(a, b))
                        oneName(out, id, b);
                    else
                        result(out, id, -1);
                } else {
                    char target[PATH_MAX];
                    const ssize_t size = ::readlink(a.c_str(), target, sizeof target);
                    if (size < 0)
                        result(out, id, -1);
                    else
                        oneName(out, id, std::string(target, std::size_t(size)));
                }
                break;
            default: status(out, id, SftpStatus::Unsupported, "no such request"); break;
        }
        return out.ok();
    }

    int inFd_, outFd_;
    std::unique_ptr<std::uint8_t[]> in_, out_;
    std::size_t inSize_ = 0, outSize_ = 0;
    std::vector<Handle> handles_;
    bool initialized_ = false;
};

}  // namespace

int serveSftp(int in, int out)
{
    Server server(in, out);
    return server.run();
}

}  // namespace sshx
