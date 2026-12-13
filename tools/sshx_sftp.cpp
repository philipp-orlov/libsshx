// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// sshx_sftp HOST PORT USER KEYFILE get REMOTE LOCAL | put LOCAL REMOTE | check DIRECTORY: the interoperability check
// of SFTP. It logs in with the key file and opens the subsystem "sftp". "get" and "put" copy one file. "check" runs
// each other request in the directory DIRECTORY of the server, which must be there and empty, and prints one line
// for each request. Exit code 0 when each step passed. It accepts each host key: it is a test tool.
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <functional>
#include <sstream>
#include <string>
#include <vector>

#include "net/connect.hpp"
#include "sshx/auth.hpp"
#include "sshx/channel.hpp"
#include "sshx/net_transport.hpp"
#include "sshx/sftp.hpp"

namespace {

using Type = sshx::SftpEvent::Type;

struct Step
{
    const char* name;
    std::function<std::uint32_t()> send;
    std::function<bool(const sshx::SftpEvent&)> check;
};

struct Run
{
    net::IoLoop loop;
    std::unique_ptr<sshx::NetTransport> link;
    std::unique_ptr<sshx::Auth> auth;
    std::unique_ptr<sshx::Channels> channels;
    std::unique_ptr<sshx::Sftp> sftp;
    std::unique_ptr<sshx::SftpTransfer> transfer;
    sshx::KeyFile key;
    std::string user, mode, first, second;
    std::fstream file;
    std::uint32_t channel = 0;
    int result = -1;
    // check
    std::vector<Step> steps;
    std::size_t stepAt = 0;
    std::uint32_t stepId = 0;
    std::string fileHandle, otherHandle, directoryHandle, names;

    void finish(int code, const char* text = nullptr, std::string_view detail = {})
    {
        if (result >= 0)
            return;
        if (text)
            std::fprintf(stderr, "%s%.*s\n", text, int(detail.size()), detail.data());
        result = code;
        if (link && !link->transport().ended())
            link->transport().disconnect(sshx::Disconnect::ByApplication, "done");
    }

    /// Moves the output of the SFTP object to the channel, as much as the window of the server takes.
    void flushSftp()
    {
        for (;;) {
            const sshx::Bytes out = sftp->output();
            if (!out.size)
                return;
            const std::size_t taken = channels->write(channel, out.data, out.size);
            sftp->consumeOutput(taken);
            if (taken < out.size)
                return;  // a Writable event calls this function again
        }
    }

    void advance()
    {
        if (transfer) {
            transfer->pump();
            if (transfer->done()) {
                if (mode == "put")
                    file.clear();  // the read at the end of the file set the fail state
                file.close();
                if (transfer->ok() && !file.fail()) {
                    std::printf("bytes %llu\n", static_cast<unsigned long long>(transfer->bytes()));
                    finish(0);
                } else {
                    finish(1, "the copy failed: ", transfer->ok() ? "the local file" : transfer->error());
                }
            }
        } else if (sftp && sftp->ready() && stepId == 0 && mode == "check") {
            if (stepAt == steps.size()) {
                finish(0);
            } else if ((stepId = steps[stepAt].send()) == 0) {
                std::printf("FAIL  %s (the request did not go out)\n", steps[stepAt].name);
                finish(1);
            }
        }
        if (sftp && result < 0)
            flushSftp();
    }

    void onSftp(const sshx::SftpEvent& event)
    {
        if (event.type == Type::Failed) {
            finish(1, "bad SFTP packet: ", event.text);
        } else if (event.type == Type::Version) {
            if (mode == "get") {
                file.open(second, std::ios::binary | std::ios::out | std::ios::trunc);
                transfer = std::make_unique<sshx::SftpTransfer>(*sftp);
                transfer->download(first, [this](std::uint64_t offset, const std::uint8_t* data, std::size_t size) {
                    file.seekp(std::streamoff(offset));
                    file.write(reinterpret_cast<const char*>(data), std::streamsize(size));
                    return !file.fail();
                });
            } else if (mode == "put") {
                file.open(first, std::ios::binary | std::ios::in);
                if (!file) {
                    finish(1, "cannot open ", first);
                    return;
                }
                transfer = std::make_unique<sshx::SftpTransfer>(*sftp);
                transfer->upload(second, [this](std::uint64_t offset, std::uint8_t* out, std::size_t size) -> long long {
                    file.clear();
                    file.seekg(std::streamoff(offset));
                    file.read(reinterpret_cast<char*>(out), std::streamsize(size));
                    return file.bad() ? -1 : static_cast<long long>(file.gcount());
                });
            }
        } else if (transfer) {
            transfer->handle(event);
        } else if (event.id == stepId && stepId != 0) {
            const Step& step = steps[stepAt];
            const bool ok = step.check(event);
            std::printf("%s  %s", ok ? "ok  " : "FAIL", step.name);
            if (!ok)
                std::printf(" (event %d, status %u, %.*s)", int(event.type), unsigned(event.status), int(event.text.size()), event.text.data());
            std::printf("\n");
            if (!ok) {
                finish(1);
                return;
            }
            stepId = 0;
            ++stepAt;
        }
    }

    void makeSteps()
    {
        const std::string dir = first;
        const auto okStatus = [](const sshx::SftpEvent& e) { return e.type == Type::Status && e.status == sshx::SftpStatus::Ok; };
        const auto oneName = [this](const sshx::SftpEvent& e) {
            sshx::SftpName name;
            if (e.type != Type::Names || e.count != 1 || !sshx::SftpNames(e).next(name))
                return false;
            names = std::string(name.name);
            return true;
        };
        const auto handle = [](std::string& out) {
            return [&out](const sshx::SftpEvent& e) {
                out = std::string(e.data.text());
                return e.type == Type::Handle;
            };
        };
        steps = {
            {"realpath", [=] { return sftp->realPath(dir + "/."); }, [=](const sshx::SftpEvent& e) { return oneName(e) && names == dir; }},
            {"mkdir", [=] { return sftp->makeDirectory(dir + "/sub", 0700); }, okStatus},
            {"mkdir again fails", [=] { return sftp->makeDirectory(dir + "/sub"); },
             [](const sshx::SftpEvent& e) { return e.type == Type::Status && e.status == sshx::SftpStatus::Failure; }},
            {"stat of a directory", [=] { return sftp->stat(dir + "/sub"); },
             [](const sshx::SftpEvent& e) { return e.type == Type::Attributes && e.attributes.isDirectory() && (e.attributes.permissions & 0777) == 0700; }},
            {"open, create", [=] { return sftp->open(dir + "/a.txt", sshx::kSftpRead | sshx::kSftpWrite | sshx::kSftpCreate | sshx::kSftpExclusive, 0640); },
             handle(fileHandle)},
            {"open, exclusive, fails for a file that is there", [=] { return sftp->open(dir + "/a.txt", sshx::kSftpWrite | sshx::kSftpCreate | sshx::kSftpExclusive); },
             [](const sshx::SftpEvent& e) { return e.type == Type::Status && e.status == sshx::SftpStatus::Failure; }},
            {"write", [=] { return sftp->write(sshx::bytesOf(fileHandle), 0, "0123456789", 10); }, okStatus},
            {"fsync", [=] { return sftp->sync(sshx::bytesOf(fileHandle)); }, okStatus},
            {"fstat", [=] { return sftp->handleStat(sshx::bytesOf(fileHandle)); },
             [](const sshx::SftpEvent& e) { return e.type == Type::Attributes && e.attributes.hasSize && e.attributes.size == 10 && (e.attributes.permissions & 0777) == 0640; }},
            {"read", [=] { return sftp->read(sshx::bytesOf(fileHandle), 4, 100); },
             [](const sshx::SftpEvent& e) { return e.type == Type::Data && e.data.text() == "456789"; }},
            {"read at the end", [=] { return sftp->read(sshx::bytesOf(fileHandle), 10, 100); },
             [](const sshx::SftpEvent& e) { return e.type == Type::Status && e.status == sshx::SftpStatus::Eof; }},
            {"open a second file", [=] { return sftp->open(dir + "/b.txt", sshx::kSftpWrite | sshx::kSftpCreate | sshx::kSftpTruncate); }, handle(otherHandle)},
            {"copy-data", [=] { return sftp->copyData(sshx::bytesOf(fileHandle), 2, 5, sshx::bytesOf(otherHandle), 0); }, okStatus},
            {"close", [=] { return sftp->close(sshx::bytesOf(fileHandle)); }, okStatus},
            {"close the second file", [=] { return sftp->close(sshx::bytesOf(otherHandle)); }, okStatus},
            {"stat of the copy", [=] { return sftp->stat(dir + "/b.txt"); },
             [](const sshx::SftpEvent& e) { return e.type == Type::Attributes && e.attributes.size == 5; }},
            {"rename over a file", [=] { return sftp->rename(dir + "/b.txt", dir + "/a.txt"); }, okStatus},
            {"stat of no file", [=] { return sftp->linkStat(dir + "/b.txt"); },
             [](const sshx::SftpEvent& e) { return e.type == Type::Status && e.status == sshx::SftpStatus::NoSuchFile; }},
            {"chmod", [=] { return sftp->setPermissions(dir + "/a.txt", 0600); }, okStatus},
            {"set the times", [=] { return sftp->setTimes(dir + "/a.txt", 1000000000, 1000000001); }, okStatus},
            {"stat after chmod and the times", [=] { return sftp->stat(dir + "/a.txt"); },
             [](const sshx::SftpEvent& e) {
                 return e.type == Type::Attributes && e.attributes.size == 5 && (e.attributes.permissions & 0777) == 0600 &&
                        e.attributes.modifyTime == 1000000001 && !e.attributes.isDirectory();
             }},
            {"opendir", [=] { return sftp->openDirectory(dir); }, handle(directoryHandle)},
            {"readdir", [=] { return sftp->readDirectory(sshx::bytesOf(directoryHandle)); },
             [](const sshx::SftpEvent& e) {
                 if (e.type != Type::Names)
                     return false;
                 sshx::SftpNames list(e);
                 sshx::SftpName name;
                 bool plain = false, sub = false;
                 unsigned count = 0;
                 while (list.next(name)) {
                     ++count;
                     plain = plain || (name.name == "a.txt" && !name.attributes.isDirectory());
                     sub = sub || (name.name == "sub" && name.attributes.isDirectory());
                 }
                 return plain && sub && count == 4;  // with "." and ".."
             }},
            {"readdir at the end", [=] { return sftp->readDirectory(sshx::bytesOf(directoryHandle)); },
             [](const sshx::SftpEvent& e) { return e.type == Type::Status && e.status == sshx::SftpStatus::Eof; }},
            {"close the directory", [=] { return sftp->close(sshx::bytesOf(directoryHandle)); }, okStatus},
            {"statvfs", [=] { return sftp->statVfs(dir); },
             [](const sshx::SftpEvent& e) { return e.type == Type::StatVfs && e.vfs.blockSize > 0 && e.vfs.blocks > 0; }},
            {"limits", [=] { return sftp->limits(); },
             [](const sshx::SftpEvent& e) { return e.type == Type::Limits && e.limits.maxRead >= sshx::kSftpChunk && e.limits.maxWrite >= sshx::kSftpChunk; }},
            {"home-directory", [=] { return sftp->homeDirectory(user); }, [=](const sshx::SftpEvent& e) { return oneName(e) && names == "/home/" + user; }},
            {"remove", [=] { return sftp->remove(dir + "/a.txt"); }, okStatus},
            {"rmdir", [=] { return sftp->removeDirectory(dir + "/sub"); }, okStatus},
        };
    }

    void onChannel(const sshx::ChannelEvent& event)
    {
        using ChannelType = sshx::ChannelEvent::Type;
        switch (event.type) {
            case ChannelType::Opened:
                if (!channels->requestSubsystem(channel, "sftp"))
                    finish(255, "cannot send the subsystem request");
                break;
            case ChannelType::OpenFailed: finish(255, "the server refused the channel: ", event.text); break;
            case ChannelType::RequestFailed: finish(255, "the server has no SFTP subsystem"); break;
            case ChannelType::RequestOk:
                sftp = std::make_unique<sshx::Sftp>();
                sftp->init();
                break;
            case ChannelType::Data: {
                std::size_t at = 0;
                while (sftp && at < event.data.size && result < 0) {
                    at += sftp->receive(event.data.data + at, event.data.size - at);
                    for (;;) {
                        const sshx::SftpEvent sftpEvent = sftp->next();
                        if (sftpEvent.type == Type::None)
                            break;
                        onSftp(sftpEvent);
                    }
                }
                channels->consumed(channel, event.data.size);
                break;
            }
            case ChannelType::ExtendedData: channels->consumed(channel, event.data.size); break;
            case ChannelType::Closed: finish(255, "the server closed the channel"); break;
            case ChannelType::Failed: finish(255, "bad packet: ", event.text); break;
            default: break;
        }
        if (result < 0)
            advance();
    }

    void onAuth(const sshx::AuthEvent& event)
    {
        using AuthType = sshx::AuthEvent::Type;
        if (event.type == AuthType::Ready) {
            if (!auth->publicKey(key))
                finish(255, "cannot send the login");
        } else if (event.type == AuthType::Success) {
            channels = std::make_unique<sshx::Channels>(link->transport());
            const int id = channels->openSession();
            if (id < 0)
                finish(255, "cannot open a channel");
            channel = std::uint32_t(id);
        } else if (event.type == AuthType::Failure || event.type == AuthType::Failed) {
            finish(255, "the login failed: ", event.text);
        }
    }

    void onEvent(const sshx::Event& event)
    {
        sshx::Transport& transport = link->transport();
        switch (event.type) {
            case sshx::Event::Type::HostKey: transport.acceptHostKey(); break;
            case sshx::Event::Type::Ready:
                auth = std::make_unique<sshx::Auth>(transport, user);
                auth->start();
                break;
            case sshx::Event::Type::Packet:
                if (channels && sshx::Channels::handles(event.data))
                    onChannel(channels->handle(event.data));
                else if (sshx::Auth::handles(event.data))
                    onAuth(auth->handle(event.data));
                break;
            case sshx::Event::Type::Writable:
                if (channels) {
                    channels->flush();
                    if (result < 0)
                        advance();
                }
                break;
            case sshx::Event::Type::Disconnected: finish(255, "the server disconnected: ", event.text); break;
            case sshx::Event::Type::Failed: finish(255, "failed: ", event.text); break;
            default: break;
        }
    }
};

}  // namespace

int main(int argc, char** argv)
{
    Run run;
    const std::string mode = argc > 5 ? argv[5] : "";
    if (!((mode == "check" && argc == 7) || ((mode == "get" || mode == "put") && argc == 8))) {
        std::fprintf(stderr, "usage: %s HOST PORT USER KEYFILE get REMOTE LOCAL | put LOCAL REMOTE | check DIRECTORY\n", argv[0]);
        return 2;
    }
    run.user = argv[3];
    run.mode = mode;
    run.first = argv[6];
    run.second = argc > 7 ? argv[7] : "";
    run.makeSteps();
    std::ifstream keyFile(argv[4]);
    std::stringstream text;
    text << keyFile.rdbuf();
    const char* passphrase = std::getenv("SSHX_PASSPHRASE");
    if (sshx::readKeyFile(text.str(), passphrase ? passphrase : "", run.key) != sshx::KeyFileStatus::Ok) {
        std::fprintf(stderr, "cannot read the key file\n");
        return 255;
    }
    sockaddr_storage address;
    socklen_t length = 0;
    if (net::resolveAddress(argv[1], std::uint16_t(std::atoi(argv[2])), address, length) != 0) {
        std::fprintf(stderr, "cannot resolve %s\n", argv[1]);
        return 255;
    }
    net::TcpConnect connect(run.loop);
    connect.start(address, length, std::chrono::seconds(10), [&](int fd, int error) {
        if (fd < 0) {
            std::fprintf(stderr, "cannot connect: error %d\n", error);
            run.result = 255;
            return;
        }
        sshx::TransportConfig config;
        if (const char* cipher = std::getenv("SSHX_CIPHER"))
            config.ciphers = cipher;
        run.link = std::make_unique<sshx::NetTransport>(run.loop, net::socket_t(fd), [&](const sshx::Event& event) { run.onEvent(event); }, config);
    });
    run.loop.runWhile([&] { return run.result < 0; });
    std::fflush(stdout);
    // Give the SSH_MSG_DISCONNECT a moment to go out.
    bool waited = false;
    run.loop.addTimer(std::chrono::milliseconds(100), [&] { waited = true; });
    run.loop.runWhile([&] { return !waited; });
    return run.result;
}
