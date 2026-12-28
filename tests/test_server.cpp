// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// The side of a server against the side of a client: the key exchange with each algorithm, rekeying from the two
// sides, the authentication, the channels and the SFTP server.
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include "mini_test.hpp"
#include "sshx/auth.hpp"
#include "sshx/channel.hpp"
#include "sshx/server_auth.hpp"
#include "sshx/sftp.hpp"
#include "sshx/sftp_server.hpp"

using sshx::ChannelEvent;
using sshx::ChannelRequest;
using Type = sshx::ChannelEvent::Type;

namespace {

crypto::Ed25519Key hostKey()
{
    std::uint8_t seed[32];
    std::memset(seed, 0x51, sizeof seed);
    return crypto::Ed25519Key(seed);
}

/// What one side saw in its channel layer.
struct Seen
{
    ChannelEvent event;
    std::string text, data;
};

/// A client and a server of the library, and the bytes between them.
struct Pair
{
    explicit Pair(std::string_view kex = {}, std::string_view ciphers = {}, std::uint32_t window = 2 * 1024 * 1024)
        : key(hostKey()), client(clientConfig(kex, ciphers)), server(serverConfig(&key)), auth(client, "alice"), serverAuth(server),
          mine(client, {window, 16, false}), theirs(server, {window, 16, true})
    {
    }
    static sshx::TransportConfig clientConfig(std::string_view kex, std::string_view ciphers)
    {
        sshx::TransportConfig c;
        c.kexAlgorithms = kex;
        c.ciphers = ciphers;
        return c;
    }
    static sshx::TransportConfig serverConfig(const crypto::Ed25519Key* key)
    {
        sshx::TransportConfig c;
        c.hostKey = key;
        c.version = "SSH-2.0-Test";
        return c;
    }

    crypto::Ed25519Key key;
    sshx::Transport client, server;
    sshx::Auth auth;
    sshx::ServerAuth serverAuth;
    sshx::Channels mine, theirs;
    std::vector<Seen> atClient, atServer;
    std::string failed, banner, user;
    bool success = false, refused = false, answerAll = true;
    std::size_t chunk = std::size_t(-1);

    void clientEvent(const sshx::Event& e)
    {
        switch (e.type) {
            case sshx::Event::Type::HostKey: client.acceptHostKey(); break;
            case sshx::Event::Type::Ready: auth.start(); break;
            case sshx::Event::Type::Writable: mine.flush(); break;
            case sshx::Event::Type::Failed: failed = "client: " + std::string(e.text); break;
            case sshx::Event::Type::Disconnected: failed = "disconnected: " + std::string(e.text); break;
            case sshx::Event::Type::Packet:
                if (sshx::Auth::handles(e.data)) {
                    const sshx::AuthEvent a = auth.handle(e.data);
                    if (a.type == sshx::AuthEvent::Type::Ready)
                        auth.none();
                    else if (a.type == sshx::AuthEvent::Type::Banner)
                        banner += a.text;
                    success = success || a.type == sshx::AuthEvent::Type::Success;
                    refused = refused || a.type == sshx::AuthEvent::Type::Failure;
                } else {
                    keep(atClient, mine.handle(e.data));
                }
                break;
            default: break;
        }
    }
    void serverEvent(const sshx::Event& e)
    {
        switch (e.type) {
            case sshx::Event::Type::HostKey: failed = "a server that asks for a host key"; break;
            case sshx::Event::Type::Writable:
                serverAuth.flush();
                theirs.flush();
                break;
            case sshx::Event::Type::Failed: failed = "server: " + std::string(e.text); break;
            case sshx::Event::Type::Packet:
                if (sshx::ServerAuth::handles(e.data)) {
                    const sshx::ServerAuthEvent a = serverAuth.handle(e.data);
                    if (a.type == sshx::ServerAuthEvent::Type::Asked)
                        user = a.user;
                } else {
                    const ChannelEvent c = theirs.handle(e.data);
                    keep(atServer, c);
                    if (answerAll && c.type == Type::Incoming)
                        CHECK(theirs.accept(c.channel));
                    if (answerAll && c.type == Type::Asked && c.wantsAnswer)
                        c.global ? theirs.answerGlobal(true, c.request == ChannelRequest::Forward && c.code == 0 ? 4022 : 0)
                                 : theirs.answerRequest(c.channel, true);
                }
                break;
            default: break;
        }
    }
    static void keep(std::vector<Seen>& list, const ChannelEvent& e)
    {
        if (e.type != Type::None)
            list.push_back({e, std::string(e.text), std::string(e.data.text())});
    }
    void pump()
    {
        for (bool moved = true; moved;) {
            moved = move(client, server, [this](const sshx::Event& e) { serverEvent(e); });
            moved = move(server, client, [this](const sshx::Event& e) { clientEvent(e); }) || moved;
        }
    }
    template <class F> bool move(sshx::Transport& from, sshx::Transport& to, F each)
    {
        const std::string bytes(from.output().text());
        from.consumeOutput(bytes.size());
        for (std::size_t at = 0; at < bytes.size();) {
            const std::size_t count = bytes.size() - at < chunk ? bytes.size() - at : chunk;
            at += to.receive(reinterpret_cast<const std::uint8_t*>(bytes.data()) + at, count);
            drain(to, each);
        }
        drain(to, each);
        return !bytes.empty();
    }
    template <class F> static void drain(sshx::Transport& t, F each)
    {
        for (sshx::Event e = t.next(); e.type != sshx::Event::Type::None; e = t.next())
            each(e);
    }
    void login()
    {
        pump();
        serverAuth.accept();
        pump();
        CHECK(success);
        CHECK_EQ(failed, std::string());
    }
};

}  // namespace

TEST(keyExchangeAndLogin)
{
    for (const char* kex : {"", "mlkem768x25519-sha256", "curve25519-sha256", "curve25519-sha256@libssh.org"}) {
        for (const char* cipher : {"", "aes128-gcm@openssh.com", "aes256-gcm@openssh.com", "chacha20-poly1305@openssh.com"}) {
            if (cipher[0] == 'a' && !crypto::aesAvailable())
                continue;
            Pair p(kex, cipher);
            p.chunk = 7;
            p.pump();
            CHECK(p.client.ready() && p.server.ready() && p.server.isServer());
            CHECK(p.client.strictKex() && p.server.strictKex());
            CHECK_EQ(std::string(p.server.kexAlgorithm()), std::string(p.client.kexAlgorithm()));
            CHECK(!*kex || p.server.kexAlgorithm() == kex);
            CHECK(!*cipher || p.server.cipherAlgorithm() == cipher);
            CHECK(p.client.sessionId().equals(p.server.sessionId().text()));
            CHECK_EQ(std::string(p.client.serverVersion()), std::string("SSH-2.0-Test"));
            CHECK_EQ(p.user, std::string("alice"));
            CHECK(!p.success);
            p.serverAuth.banner("look here\n");
            p.login();
            CHECK_EQ(p.banner, std::string("look here\n"));
            // New keys from the one side, then from the other, with the same session id.
            const std::string id(p.server.sessionId().text());
            p.client.rekey();
            p.pump();
            p.server.rekey();
            p.pump();
            p.client.rekey();
            p.server.rekey();
            p.pump();
            CHECK_EQ(p.failed, std::string());
            CHECK_EQ(p.client.keyExchanges(), 4u);
            CHECK_EQ(p.server.keyExchanges(), 4u);
            CHECK_EQ(id, std::string(p.client.sessionId().text()));
            CHECK(p.mine.openSession() >= 0);
            p.pump();
            CHECK(!p.atClient.empty() && p.atClient.back().event.type == Type::Opened);
        }
    }
}

TEST(refusedLogin)
{
    Pair p;
    p.pump();
    p.serverAuth.refuse();
    p.pump();
    CHECK(p.refused && !p.success && !p.serverAuth.done());
    // A key makes no difference: the owner decides again.
    p.user.clear();
    CHECK(p.auth.password("secret"));
    p.pump();
    CHECK_EQ(p.user, std::string("alice"));
    p.login();
}

TEST(requestsOfASession)
{
    Pair p;
    p.login();
    const std::uint32_t id = std::uint32_t(p.mine.openSession());
    p.pump();
    CHECK(p.atServer.at(0).event.type == Type::Incoming && p.atServer[0].event.request == ChannelRequest::Session);
    p.atServer.clear();
    p.atClient.clear();
    CHECK(p.mine.requestPty(id, "xterm-256color", 80, 25, 640, 400));
    CHECK(p.mine.requestEnv(id, "LANG", "C.UTF-8"));
    CHECK(p.mine.requestAgent(id));
    CHECK(p.mine.requestExec(id, "ls -l"));
    CHECK(p.mine.requestSubsystem(id, "sftp"));
    CHECK(p.mine.requestShell(id));
    CHECK(p.mine.windowChange(id, 100, 30));
    CHECK(p.mine.signal(id, "INT"));
    CHECK(p.mine.keepalive());
    p.pump();
    CHECK_EQ(p.atServer.size(), 9u);
    const ChannelRequest wanted[] = {ChannelRequest::Pty,   ChannelRequest::Env,          ChannelRequest::Agent,  ChannelRequest::Exec, ChannelRequest::Subsystem,
                                     ChannelRequest::Shell, ChannelRequest::WindowChange, ChannelRequest::Signal, ChannelRequest::Keepalive};
    for (std::size_t i = 0; i < 9 && i < p.atServer.size(); ++i) {
        CHECK(p.atServer[i].event.type == Type::Asked);
        CHECK(p.atServer[i].event.request == wanted[i]);
        CHECK_EQ(p.atServer[i].event.wantsAnswer, i < 6 || i == 8);
        CHECK_EQ(p.atServer[i].event.global, i == 8);
    }
    CHECK_EQ(p.atServer[0].text, std::string("xterm-256color"));
    CHECK_EQ(p.atServer[0].event.pty.columns, 80u);
    CHECK_EQ(p.atServer[0].event.pty.heightPixels, 400u);
    CHECK_EQ(p.atServer[1].text + "=" + p.atServer[1].data, std::string("LANG=C.UTF-8"));
    CHECK_EQ(p.atServer[3].data, std::string("ls -l"));
    CHECK_EQ(p.atServer[4].text, std::string("sftp"));
    CHECK_EQ(p.atServer[6].event.pty.rows, 30u);
    CHECK_EQ(p.atServer[7].text, std::string("INT"));
    CHECK_EQ(p.atClient.size(), 7u);
    for (const Seen& s : p.atClient)
        CHECK(s.event.type == Type::RequestOk);

    // Data in the two directions, the error output, and the end.
    p.atServer.clear();
    p.atClient.clear();
    CHECK_EQ(p.mine.write(id, "input", 5), 5u);
    CHECK_EQ(p.theirs.write(0, "output", 6), 6u);
    CHECK_EQ(p.theirs.writeError(0, "error", 5), 5u);
    CHECK(p.mine.eof(id));
    p.pump();
    CHECK(p.atServer.size() == 2 && p.atServer[0].data == "input" && p.atServer[1].event.type == Type::Eof);
    CHECK(p.atClient.size() == 2 && p.atClient[0].event.type == Type::Data && p.atClient[0].data == "output");
    CHECK(p.atClient[1].event.type == Type::ExtendedData && p.atClient[1].event.code == 1 && p.atClient[1].data == "error");
    p.atClient.clear();
    CHECK(p.theirs.eof(0) && p.theirs.exitStatus(0, 7) && p.theirs.close(0));
    p.pump();
    CHECK(p.atClient.size() == 3 && p.atClient[1].event.type == Type::ExitStatus && p.atClient[1].event.code == 7);
    CHECK(p.atClient[2].event.type == Type::Closed && !p.theirs.isOpen(0));

    const std::uint32_t second = std::uint32_t(p.mine.openSession());
    p.pump();
    p.atClient.clear();
    CHECK(p.theirs.exitSignal(0, "KILL", false) && p.theirs.close(0));
    p.pump();
    CHECK(p.atClient.size() == 2 && p.atClient[0].event.type == Type::ExitSignal && p.atClient[0].text == "KILL");
    CHECK(!p.mine.isOpen(second));
    CHECK_EQ(p.failed, std::string());
}

TEST(answersWaitForTheKeyExchange)
{
    Pair p;
    p.login();
    const std::uint32_t id = std::uint32_t(p.mine.openSession());
    p.pump();
    p.atClient.clear();
    p.answerAll = false;
    for (int i = 0; i < 5; ++i)
        CHECK(p.mine.requestEnv(id, "A", "B"));
    CHECK(p.mine.requestForward("localhost", 0));
    p.pump();
    p.server.rekey();  // nothing goes out until it is done
    for (int i = 0; i < 5; ++i)
        p.theirs.answerRequest(0, i % 2 == 0);
    p.theirs.answerGlobal(true, 1234);
    p.pump();
    CHECK_EQ(p.atClient.size(), 6u);
    int seen = 0;
    for (const Seen& s : p.atClient)
        if (s.event.request == ChannelRequest::Env)
            CHECK_EQ(s.event.type == Type::RequestOk, seen++ % 2 == 0);
        else
            CHECK_EQ(s.event.code, 1234u);
    CHECK_EQ(seen, 5);
    CHECK_EQ(p.failed, std::string());
}

TEST(aRequestThatCrossesTheClose)
{
    Pair p;
    p.login();
    const std::uint32_t id = std::uint32_t(p.mine.openSession()), other = std::uint32_t(p.mine.openSession());
    p.pump();
    p.atServer.clear();
    CHECK(p.theirs.exitStatus(0, 0) && p.theirs.eof(0) && p.theirs.close(0));
    CHECK(p.mine.requestSubsystem(id, "sftp"));
    p.pump();
    CHECK_EQ(p.failed, std::string());  // an answer after the close ended the connection
    for (const Seen& s : p.atServer)
        CHECK(s.event.type != Type::Asked);
    CHECK_EQ(p.mine.write(other, "x", 1), 1u);
    p.pump();
    CHECK(p.atServer.back().event.type == Type::Data && p.atServer.back().text.empty() && p.atServer.back().data == "x");
    CHECK(p.mine.openSession() >= 0);  // the number is free again
    p.pump();
    CHECK_EQ(p.failed, std::string());
}

TEST(forwarding)
{
    Pair p;
    p.login();
    CHECK(p.mine.openDirect("db.example", 5432, "10.0.0.1", 999) >= 0);
    CHECK(p.mine.requestForward("127.0.0.1", 0));
    p.pump();
    CHECK(p.atServer.size() == 2 && p.atServer[0].event.request == ChannelRequest::Direct);
    CHECK_EQ(p.atServer[0].text + ":" + std::to_string(p.atServer[0].event.code), std::string("db.example:5432"));
    CHECK(p.atServer[1].event.request == ChannelRequest::Forward && p.atServer[1].text == "127.0.0.1");
    CHECK(p.atClient.size() == 2 && p.atClient[1].event.code == 4022);
    p.atClient.clear();
    const int id = p.theirs.openForwarded("127.0.0.1", 4022, "10.1.1.1", 77);
    CHECK(id >= 0);
    p.pump();
    CHECK(p.atClient.size() == 1 && p.atClient[0].event.type == Type::Incoming && p.atClient[0].event.code == 4022);
    CHECK(p.mine.accept(p.atClient[0].event.channel));
    p.pump();
    CHECK(p.theirs.isOpen(std::uint32_t(id)));
    // A port that the client did not ask for.
    CHECK(p.theirs.openForwarded("127.0.0.1", 4023, "10.1.1.1", 77) >= 0);
    p.pump();
    CHECK(p.atServer.back().event.type == Type::OpenFailed);
    CHECK(p.mine.cancelForward("127.0.0.1", 4022));
    p.pump();
    CHECK(p.atServer.back().event.request == ChannelRequest::CancelForward);
    CHECK_EQ(p.failed, std::string());
}

TEST(flowControl)
{
    Pair p({}, {}, 64 * 1024);
    p.login();
    const std::uint32_t id = std::uint32_t(p.mine.openSession());
    p.pump();
    const std::string big(200000, 'x');
    CHECK_EQ(p.theirs.write(0, big.data(), big.size()), 64u * 1024);
    p.pump();
    CHECK_EQ(p.theirs.writeError(0, big.data(), big.size()), 0u);  // the two outputs have one window
    p.mine.consumed(id, 64 * 1024);
    p.pump();
    CHECK_EQ(p.theirs.write(0, big.data(), big.size()), 64u * 1024);
    CHECK_EQ(p.failed, std::string());
}

TEST(wrongMessages)
{
    // A line that is no version line, and a client that speaks before the login.
    const crypto::Ed25519Key key = hostKey();
    sshx::Transport server(Pair::serverConfig(&key));
    server.receive(reinterpret_cast<const std::uint8_t*>("GET / HTTP/1.1\r\n"), 16);
    CHECK(server.next().type == sshx::Event::Type::Failed);
    Pair p;
    p.pump();
    CHECK(p.auth.password("x") || true);
    const std::uint8_t another[] = {50, 0, 0, 0, 1, 'x', 0, 0, 0, 14, 's', 's', 'h', '-', 'c', 'o', 'n', 'n', 'e', 'c', 't', 'i', 'o', 'n', 0, 0, 0, 0};
    CHECK(p.client.send({another, sizeof another}));  // the first one has no answer yet
    p.pump();
    CHECK(p.server.ended());
}

TEST(sftpServer)
{
    char directory[] = "/tmp/sshx-sftp-XXXXXX";
    CHECK(::mkdtemp(directory) != nullptr);
    const std::string base = directory;
    int pair[2];
    CHECK_EQ(::socketpair(AF_UNIX, SOCK_STREAM, 0, pair), 0);
    const pid_t child = ::fork();
    if (child == 0) {
        ::close(pair[0]);
        ::_exit(sshx::serveSftp(pair[1], pair[1]));
    }
    ::close(pair[1]);
    sshx::Sftp sftp;
    std::string kept;
    const auto call = [&] {
        for (;;) {
            sshx::SftpEvent event = sftp.next();
            if (event.type != sshx::SftpEvent::Type::None)
                return event;
            while (sftp.output().size) {
                const ssize_t put = ::write(pair[0], sftp.output().data, sftp.output().size);
                if (put <= 0)
                    return event;
                sftp.consumeOutput(std::size_t(put));
            }
            std::uint8_t buffer[65536];
            const ssize_t got = ::read(pair[0], buffer, sizeof buffer);
            if (got <= 0)
                return event;
            sftp.receive(buffer, std::size_t(got));
        }
    };
    using E = sshx::SftpEvent::Type;
    sftp.init();
    CHECK(call().type == E::Version);
    CHECK(sftp.has("posix-rename@openssh.com") && sftp.has("limits@openssh.com"));
    const std::string file = base + "/a file";
    sftp.open(file, sshx::kSftpWrite | sshx::kSftpCreate | sshx::kSftpRead);
    sshx::SftpEvent event = call();
    CHECK(event.type == E::Handle);
    const std::string handle(event.data.text());
    std::string content(100000, '\0');
    for (std::size_t i = 0; i < content.size(); ++i)
        content[i] = char(i * 7 + i / 251);
    for (std::size_t at = 0; at < content.size(); at += 30000) {
        const std::string part = content.substr(at, 30000);
        sftp.write(sshx::bytesOf(handle), at, part.data(), part.size());
        event = call();
        CHECK(event.type == E::Status && event.status == sshx::SftpStatus::Ok);
    }
    std::string back;
    for (;;) {
        sftp.read(sshx::bytesOf(handle), back.size(), 32768);
        event = call();
        if (event.type != E::Data)
            break;
        back += event.data.text();
    }
    CHECK(event.type == E::Status && event.status == sshx::SftpStatus::Eof);
    CHECK(back == content);
    sftp.close(sshx::bytesOf(handle));
    CHECK(call().status == sshx::SftpStatus::Ok);
    sftp.close(sshx::bytesOf(handle));
    CHECK(call().status != sshx::SftpStatus::Ok);
    sftp.stat(file);
    event = call();
    CHECK(event.type == E::Attributes && event.attributes.size == content.size() && !event.attributes.isDirectory());
    sftp.stat(base + "/none");
    CHECK(call().status == sshx::SftpStatus::NoSuchFile);
    sftp.makeDirectory(base + "/d");
    CHECK(call().status == sshx::SftpStatus::Ok);
    sftp.rename(file, base + "/d/b");
    CHECK(call().status == sshx::SftpStatus::Ok);
    sftp.openDirectory(base + "/d");
    event = call();
    CHECK(event.type == E::Handle);
    const std::string open(event.data.text());
    sftp.readDirectory(sshx::bytesOf(open));
    event = call();
    CHECK(event.type == E::Names);
    unsigned names = 0;
    bool found = false;
    sshx::SftpNames list(event);
    for (sshx::SftpName name; list.next(name); ++names)
        found = found || (name.name == "b" && name.longName.substr(0, 4) == "-rw-" && name.attributes.size == content.size());
    CHECK(names == 3 && found);
    sftp.readDirectory(sshx::bytesOf(open));
    CHECK(call().status == sshx::SftpStatus::Eof);
    sftp.realPath(base + "/d/../d/new");
    event = call();
    sshx::SftpName real;
    CHECK(event.type == E::Names && sshx::SftpNames(event).next(real) && real.name == base + "/d/new");
    sftp.remove(base + "/d/b");
    CHECK(call().status == sshx::SftpStatus::Ok);
    sftp.removeDirectory(base + "/d");
    CHECK(call().status == sshx::SftpStatus::Ok);
    ::close(pair[0]);
    int state = -1;
    ::waitpid(child, &state, 0);
    CHECK_EQ(state, 0);
    CHECK_EQ(::rmdir(directory), 0);
}

int main()
{
    return tst::runAll("sshx_server");
}
