// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// A small SFTP server for the tests and the fuzzers: files and directories in memory. It has no channel: the test
// moves the bytes.
#pragma once

#include <cstdint>
#include <map>
#include <set>
#include <string>
#include <vector>

#include "sshx/sftp.hpp"
#include "sshx/wire.hpp"

namespace sshx_test {

class FakeSftp
{
public:
    std::map<std::string, std::string> files;
    std::set<std::string> directories{"/"};
    std::vector<std::uint8_t> out;  ///< the bytes for the client
    std::string extensions = "posix-rename@openssh.com,statvfs@openssh.com,fsync@openssh.com,limits@openssh.com,copy-data,home-directory";
    std::size_t maxRead = 1 << 20;  ///< the most bytes of one read answer
    std::size_t failWriteAt = ~std::size_t(0);  ///< a write at this offset or after it fails
    unsigned requests = 0, maxInFlightSeen = 0, synced = 0;
    bool reorder = false;  ///< answer the requests of one receive call in the reverse sequence

    void receive(const std::uint8_t* data, std::size_t size)
    {
        in_.insert(in_.end(), data, data + size);
        std::vector<std::vector<std::uint8_t>> answers;
        unsigned batch = 0;
        while (in_.size() >= 4) {
            const std::size_t length = (std::size_t(in_[0]) << 24) | (std::size_t(in_[1]) << 16) | (std::size_t(in_[2]) << 8) | in_[3];
            if (in_.size() < 4 + length)
                break;
            const std::vector<std::uint8_t> packet(in_.begin() + 4, in_.begin() + 4 + std::ptrdiff_t(length));
            in_.erase(in_.begin(), in_.begin() + 4 + std::ptrdiff_t(length));
            answers.push_back(handle(packet));
            ++batch;
        }
        if (batch > maxInFlightSeen)
            maxInFlightSeen = batch;
        if (reorder)
            for (std::size_t i = answers.size(); i-- > 0;)
                out.insert(out.end(), answers[i].begin(), answers[i].end());
        else
            for (const auto& answer : answers)
                out.insert(out.end(), answer.begin(), answer.end());
    }

private:
    struct Open
    {
        std::string path;
        bool directory = false, listed = false;
    };

    static std::vector<std::uint8_t> packet(const sshx::Writer& writer)
    {
        const std::size_t size = writer.size();
        std::vector<std::uint8_t> out = {std::uint8_t(size >> 24), std::uint8_t(size >> 16), std::uint8_t(size >> 8), std::uint8_t(size)};
        out.insert(out.end(), writer.data(), writer.data() + size);
        return out;
    }
    static std::vector<std::uint8_t> status(std::uint32_t id, sshx::SftpStatus code, const char* text = "")
    {
        std::uint8_t buffer[256];
        sshx::Writer writer(buffer, sizeof buffer);
        writer.byte(101);
        writer.u32(id);
        writer.u32(std::uint32_t(code));
        writer.string(text);
        writer.string("");
        return packet(writer);
    }
    void attributes(sshx::Writer& writer, const std::string& path) const
    {
        const bool directory = directories.count(path) != 0;
        writer.u32(1 | 4 | 8);
        writer.u64(directory ? 4096 : files.at(path).size());
        writer.u32(directory ? 040755 : 0100644);
        writer.u32(1700000000);
        writer.u32(1700000001);
    }
    std::vector<std::uint8_t> name(std::uint32_t id, const std::string& text) const
    {
        std::vector<std::uint8_t> buffer(text.size() * 2 + 64);
        sshx::Writer writer(buffer.data(), buffer.size());
        writer.byte(104);
        writer.u32(id);
        writer.u32(1);
        writer.string(text);
        writer.string(text);
        writer.u32(0);
        return packet(writer);
    }

    std::vector<std::uint8_t> handle(const std::vector<std::uint8_t>& request)
    {
        using sshx::SftpStatus;
        sshx::Reader reader(request.data(), request.size());
        const std::uint8_t type = reader.byte();
        std::vector<std::uint8_t> buffer(sshx::kSftpMaxPacket);
        sshx::Writer writer(buffer.data(), buffer.size());
        if (type == 1) {
            writer.byte(2);
            writer.u32(3);
            std::string list = extensions;
            while (!list.empty()) {
                const std::size_t comma = list.find(',');
                writer.string(list.substr(0, comma));
                writer.string("1");
                list = comma == std::string::npos ? "" : list.substr(comma + 1);
            }
            return packet(writer);
        }
        ++requests;
        const std::uint32_t id = reader.u32();
        const auto path = [&] { return std::string(reader.string().text()); };
        const auto opened = [&]() -> Open* {
            const auto found = handles_.find(std::string(reader.string().text()));
            return found == handles_.end() ? nullptr : &found->second;
        };
        const auto newHandle = [&](const Open& open) {
            const std::string text = "h" + std::to_string(++lastHandle_);
            handles_[text] = open;
            writer.byte(102);
            writer.u32(id);
            writer.string(text);
            return packet(writer);
        };
        switch (type) {
            case 3: {  // open
                const std::string file = path();
                const std::uint32_t flags = reader.u32();
                if (directories.count(file))
                    return status(id, SftpStatus::Failure, "is a directory");
                if (!files.count(file)) {
                    if (!(flags & sshx::kSftpCreate))
                        return status(id, SftpStatus::NoSuchFile, "No such file");
                    files[file];
                } else if (flags & sshx::kSftpTruncate) {
                    files[file].clear();
                }
                return newHandle({file, false, false});
            }
            case 4: {  // close
                const std::string text(reader.string().text());
                return status(id, handles_.erase(text) ? SftpStatus::Ok : SftpStatus::Failure);
            }
            case 5: {  // read
                const Open* open = opened();
                const std::uint64_t offset = reader.u64();
                std::size_t size = reader.u32();
                if (!open)
                    return status(id, SftpStatus::Failure, "bad handle");
                const std::string& content = files[open->path];
                if (offset >= content.size())
                    return status(id, SftpStatus::Eof);
                size = std::min({size, maxRead, content.size() - std::size_t(offset)});
                writer.byte(103);
                writer.u32(id);
                writer.string(content.data() + offset, size);
                return packet(writer);
            }
            case 6: {  // write
                const Open* open = opened();
                const std::uint64_t offset = reader.u64();
                const sshx::Bytes data = reader.string();
                if (!open || offset >= failWriteAt)
                    return status(id, SftpStatus::Failure, "disk full");
                std::string& content = files[open->path];
                if (content.size() < offset + data.size)
                    content.resize(std::size_t(offset) + data.size);
                content.replace(std::size_t(offset), data.size, std::string(data.text()));
                return status(id, SftpStatus::Ok);
            }
            case 7:
            case 17: {  // lstat, stat
                const std::string file = path();
                if (!files.count(file) && !directories.count(file))
                    return status(id, SftpStatus::NoSuchFile, "No such file");
                writer.byte(105);
                writer.u32(id);
                attributes(writer, file);
                return packet(writer);
            }
            case 8: {  // fstat
                const Open* open = opened();
                if (!open)
                    return status(id, SftpStatus::Failure);
                writer.byte(105);
                writer.u32(id);
                attributes(writer, open->path);
                return packet(writer);
            }
            case 9: return status(id, SftpStatus::Ok);  // setstat
            case 11: {                                  // opendir
                const std::string directory = path();
                if (!directories.count(directory))
                    return status(id, SftpStatus::NoSuchFile, "No such file");
                return newHandle({directory, true, false});
            }
            case 12: {  // readdir
                Open* open = opened();
                if (!open || !open->directory)
                    return status(id, SftpStatus::Failure);
                if (open->listed)
                    return status(id, SftpStatus::Eof);
                open->listed = true;
                const std::string prefix = open->path == "/" ? "/" : open->path + "/";
                std::vector<std::string> names;
                for (const auto& file : files)
                    if (file.first.compare(0, prefix.size(), prefix) == 0 && file.first.find('/', prefix.size()) == std::string::npos)
                        names.push_back(file.first);
                for (const auto& directory : directories)
                    if (directory != "/" && directory.compare(0, prefix.size(), prefix) == 0 && directory.find('/', prefix.size()) == std::string::npos)
                        names.push_back(directory);
                writer.byte(104);
                writer.u32(id);
                writer.u32(std::uint32_t(names.size()));
                for (const std::string& full : names) {
                    writer.string(full.substr(prefix.size()));
                    writer.string("-rw-r--r-- " + full.substr(prefix.size()));
                    attributes(writer, full);
                }
                return packet(writer);
            }
            case 13: return status(id, files.erase(path()) ? SftpStatus::Ok : SftpStatus::NoSuchFile);  // remove
            case 14: {                                                                                   // mkdir
                const std::string directory = path();
                if (directories.count(directory) || files.count(directory))
                    return status(id, SftpStatus::Failure, "exists");
                directories.insert(directory);
                return status(id, SftpStatus::Ok);
            }
            case 15: return status(id, directories.erase(path()) ? SftpStatus::Ok : SftpStatus::NoSuchFile);  // rmdir
            case 16: {                                                                                         // realpath
                const std::string file = path();
                return name(id, file == "." ? "/home/test" : file);
            }
            case 18: {  // rename: fails when the new name is there
                const std::string from = path(), to = path();
                if (!files.count(from) || files.count(to))
                    return status(id, SftpStatus::Failure);
                files[to] = files[from];
                files.erase(from);
                return status(id, SftpStatus::Ok);
            }
            case 19: return name(id, "target-of-" + path());  // readlink
            case 200: {
                const std::string extension(reader.string().text());
                if (extension == "posix-rename@openssh.com") {
                    const std::string from = path(), to = path();
                    if (!files.count(from))
                        return status(id, SftpStatus::NoSuchFile);
                    files[to] = files[from];
                    files.erase(from);
                    return status(id, SftpStatus::Ok);
                }
                if (extension == "statvfs@openssh.com") {
                    writer.byte(201);
                    writer.u32(id);
                    for (std::uint64_t i = 1; i <= 11; ++i)
                        writer.u64(i * 1000);
                    return packet(writer);
                }
                if (extension == "limits@openssh.com") {
                    writer.byte(201);
                    writer.u32(id);
                    for (const std::uint64_t value : {262144u, 261120u, 261120u, 1019u})
                        writer.u64(value);
                    return packet(writer);
                }
                if (extension == "fsync@openssh.com") {
                    ++synced;
                    return status(id, opened() ? SftpStatus::Ok : SftpStatus::Failure);
                }
                if (extension == "copy-data") {
                    const Open* from = opened();
                    const std::uint64_t fromOffset = reader.u64();
                    std::uint64_t size = reader.u64();
                    const Open* to = opened();
                    const std::uint64_t toOffset = reader.u64();
                    if (!from || !to || fromOffset > files[from->path].size())
                        return status(id, SftpStatus::Failure);
                    const std::string part = files[from->path].substr(std::size_t(fromOffset), size ? std::size_t(size) : std::string::npos);
                    std::string& content = files[to->path];
                    if (content.size() < toOffset + part.size())
                        content.resize(std::size_t(toOffset) + part.size());
                    content.replace(std::size_t(toOffset), part.size(), part);
                    return status(id, SftpStatus::Ok);
                }
                if (extension == "home-directory")
                    return name(id, "/home/" + (reader.left() > 4 ? path() : std::string("test")));
                return status(id, SftpStatus::Unsupported);
            }
            default: return status(id, SftpStatus::Unsupported);
        }
    }

    std::vector<std::uint8_t> in_;
    std::map<std::string, Open> handles_;
    unsigned lastHandle_ = 0;
};

/// An Sftp object and a fake server, and the bytes between them.
struct SftpLink
{
    sshx::Sftp client;
    FakeSftp server;
    std::size_t chunk = ~std::size_t(0);  ///< the most bytes that the client gets in one receive call

    /// Moves the output of the client to the server. Returns whether there were bytes.
    bool toServer()
    {
        const sshx::Bytes bytes = client.output();
        if (!bytes.size)
            return false;
        server.receive(bytes.data, bytes.size);
        client.consumeOutput(bytes.size);
        return true;
    }

    /// Gives the bytes of the server to the client and calls `onEvent` for each event.
    template <class OnEvent>
    void toClient(OnEvent onEvent)
    {
        std::vector<std::uint8_t> bytes;
        bytes.swap(server.out);
        std::size_t at = 0;
        while (at < bytes.size()) {
            const std::size_t part = std::min(chunk, bytes.size() - at);
            at += client.receive(bytes.data() + at, part);
            for (;;) {
                const sshx::SftpEvent event = client.next();
                if (event.type == sshx::SftpEvent::Type::None)
                    break;
                onEvent(event);
            }
        }
    }

    /// Sends what the client has, and returns the one event of the answer.
    sshx::SftpEvent call()
    {
        sshx::SftpEvent result;
        toServer();
        toClient([&](const sshx::SftpEvent& event) { result = event; });
        return result;
    }
};

}  // namespace sshx_test
