// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// The channel layer against the fake server: the test reads each message of the client and writes each message of
// the server by hand.
#include <string>
#include <vector>

#include "fake_server.hpp"
#include "mini_test.hpp"
#include "payload.hpp"
#include "sshx/channel.hpp"

using sshx::ChannelEvent;
using sshx::ChannelRequest;
using sshx::Channels;
using sshx_test::ByteVector;
using sshx_test::Payload;
using Type = sshx::ChannelEvent::Type;

namespace {

constexpr std::uint32_t kRemote = 7;  // the number that the fake server gives its side of the channel

struct Seen
{
    Type type;
    std::uint32_t channel;
    ChannelRequest request;
    ByteVector data;
    std::string text;
    std::uint32_t code;
};

struct Session
{
    explicit Session(const sshx::ChannelConfig& config = {}) : channels(link.client, config) { link.pump(); }

    sshx_test::Link link;
    Channels channels;
    std::vector<Seen> seen;
    std::size_t eventsAt = 0, receivedAt = 0;

    /// Gives each new event of the transport to the channel layer.
    void dispatch()
    {
        for (; eventsAt < link.events.size(); ++eventsAt) {
            const auto& event = link.events[eventsAt];
            if (event.type == sshx::Event::Type::Writable)
                channels.flush();
            if (event.type != sshx::Event::Type::Packet || !Channels::handles({event.data.data(), event.data.size()}))
                continue;
            const ChannelEvent result = channels.handle({event.data.data(), event.data.size()});
            seen.push_back({result.type, result.channel, result.request, ByteVector(result.data.data, result.data.data + result.data.size),
                            std::string(result.text), result.code});
        }
    }
    void pump()
    {
        link.pump();
        dispatch();
        link.pump();
    }
    Seen serverSends(const Payload& payload)
    {
        link.server.send(payload.bytes);
        const std::size_t before = seen.size();
        pump();
        return seen.size() > before ? seen.back() : Seen{Type::None, 0, ChannelRequest::Pty, {}, "(no event)", 0};
    }
    ByteVector clientSent()
    {
        pump();
        if (receivedAt >= link.server.received.size())
            return {};
        return link.server.received[receivedAt++];
    }
    /// Opens a session channel. The server gives `window` and `maxPacket`.
    std::uint32_t open(std::uint32_t window = 1 << 20, std::uint32_t maxPacket = 32768)
    {
        const int id = channels.openSession();
        CHECK(id >= 0);
        clientSent();
        CHECK(serverSends(Payload().byte(91).u32(std::uint32_t(id)).u32(kRemote).u32(window).u32(maxPacket)).type == Type::Opened);
        return std::uint32_t(id);
    }
};

std::string text(const ByteVector& bytes) { return std::string(bytes.begin(), bytes.end()); }

}  // namespace

TEST(sessionWithTerminalAndShell)
{
    Session session;
    const int id = session.channels.openSession();
    CHECK_EQ(id, 0);
    CHECK(!session.channels.isOpen(0));
    CHECK(session.clientSent() == Payload().byte(90).string("session").u32(0).u32(2 * 1024 * 1024).u32(32768).bytes);
    CHECK(!session.channels.requestShell(0));  // not before the server confirmed
    const Seen opened = session.serverSends(Payload().byte(91).u32(0).u32(kRemote).u32(1000).u32(400));
    CHECK(opened.type == Type::Opened);
    CHECK_EQ(opened.channel, 0u);
    CHECK(session.channels.isOpen(0));

    CHECK(session.channels.requestPty(0, "xterm-256color", 120, 40, 960, 800));
    CHECK(session.clientSent() == Payload().byte(98).u32(kRemote).string("pty-req").byte(1).string("xterm-256color").u32(120).u32(40)
                                      .u32(960).u32(800).string(std::string("\x2a\0\0\0\1\0", 6)).bytes);
    CHECK(session.channels.requestEnv(0, "LANG", "en_US.UTF-8"));
    CHECK(session.clientSent() == Payload().byte(98).u32(kRemote).string("env").byte(1).string("LANG").string("en_US.UTF-8").bytes);
    CHECK(session.channels.requestShell(0));
    CHECK(session.clientSent() == Payload().byte(98).u32(kRemote).string("shell").byte(1).bytes);
    // The answers come in the sequence of the requests.
    const Seen pty = session.serverSends(Payload().byte(99).u32(0));
    CHECK(pty.type == Type::RequestOk && pty.request == ChannelRequest::Pty);
    const Seen env = session.serverSends(Payload().byte(100).u32(0));
    CHECK(env.type == Type::RequestFailed && env.request == ChannelRequest::Env);
    const Seen shell = session.serverSends(Payload().byte(99).u32(0));
    CHECK(shell.type == Type::RequestOk && shell.request == ChannelRequest::Shell);

    CHECK(session.channels.windowChange(0, 80, 24));
    CHECK(session.clientSent() == Payload().byte(98).u32(kRemote).string("window-change").byte(0).u32(80).u32(24).u32(0).u32(0).bytes);
    CHECK(session.channels.signal(0, "INT"));
    CHECK(session.clientSent() == Payload().byte(98).u32(kRemote).string("signal").byte(0).string("INT").bytes);
}

TEST(writeObeysTheWindowOfTheServer)
{
    Session session;
    const std::uint32_t id = session.open(1000, 400);
    std::string input(1500, 'x');
    for (std::size_t i = 0; i < input.size(); ++i)
        input[i] = char('a' + i % 26);
    CHECK_EQ(session.channels.writable(id), std::size_t(1000));
    CHECK_EQ(session.channels.write(id, input.data(), input.size()), std::size_t(1000));
    CHECK_EQ(session.channels.writable(id), std::size_t(0));
    // 1000 bytes in packets of 400 at most
    std::string got;
    for (const std::size_t size : {400u, 400u, 200u}) {
        const ByteVector packet = session.clientSent();
        CHECK_EQ(packet.size(), 9 + size);
        CHECK(ByteVector(packet.begin(), packet.begin() + 5) == Payload().byte(94).u32(kRemote).bytes);
        got.append(packet.begin() + 9, packet.end());
    }
    CHECK(session.clientSent().empty());
    CHECK_EQ(session.channels.write(id, input.data() + 1000, 500), std::size_t(0));
    const Seen writable = session.serverSends(Payload().byte(93).u32(id).u32(600));
    CHECK(writable.type == Type::Writable);
    CHECK_EQ(session.channels.write(id, input.data() + 1000, 500), std::size_t(500));
    for (int i = 0; i < 2; ++i) {
        const ByteVector packet = session.clientSent();
        got.append(packet.begin() + 9, packet.end());
    }
    CHECK_EQ(got, input);
    CHECK_EQ(session.channels.writable(id), std::size_t(100));

    CHECK(session.channels.eof(id));
    CHECK(session.clientSent() == Payload().byte(96).u32(kRemote).bytes);
    CHECK_EQ(session.channels.write(id, "x", 1), std::size_t(0));  // not after the end
    CHECK(!session.channels.eof(id));
}

TEST(theOwnerOpensTheWindow)
{
    sshx::ChannelConfig config;
    config.window = 65536;
    Session session(config);
    const std::uint32_t id = session.open();
    const std::string block(32768, 'd');
    const Seen first = session.serverSends(Payload().byte(94).u32(id).string(block));
    CHECK(first.type == Type::Data);
    CHECK_EQ(text(first.data), block);
    const Seen error = session.serverSends(Payload().byte(95).u32(id).u32(1).string("oops"));
    CHECK(error.type == Type::ExtendedData);
    CHECK_EQ(error.code, 1u);
    CHECK_EQ(text(error.data), std::string("oops"));
    CHECK(session.clientSent().empty());  // no window adjust before the owner used the data

    session.channels.consumed(id, 100);
    CHECK(session.clientSent().empty());  // less than half of the window
    session.channels.consumed(id, 32768 + 4 - 100);
    CHECK(session.clientSent() == Payload().byte(93).u32(kRemote).u32(32772).bytes);
    session.channels.consumed(id, 1 << 30);  // more than the server sent: no effect
    CHECK(session.clientSent().empty());

    // The window is full again: 65536 bytes pass, one more does not.
    CHECK(session.serverSends(Payload().byte(94).u32(id).string(block)).type == Type::Data);
    CHECK(session.serverSends(Payload().byte(94).u32(id).string(block)).type == Type::Data);
    CHECK(!session.link.client.ended());
    const Seen over = session.serverSends(Payload().byte(94).u32(id).string("x"));
    CHECK(over.type == Type::Failed);
    CHECK(session.link.client.ended());
}

TEST(exitAndClose)
{
    Session session;
    const std::uint32_t id = session.open();
    CHECK(session.channels.requestExec(id, "exit 3"));
    CHECK(session.clientSent() == Payload().byte(98).u32(kRemote).string("exec").byte(1).string("exit 3").bytes);
    const Seen ok = session.serverSends(Payload().byte(99).u32(id));
    CHECK(ok.type == Type::RequestOk && ok.request == ChannelRequest::Exec);
    const Seen status = session.serverSends(Payload().byte(98).u32(id).string("exit-status").byte(0).u32(3));
    CHECK(status.type == Type::ExitStatus);
    CHECK_EQ(status.code, 3u);
    CHECK(session.serverSends(Payload().byte(96).u32(id)).type == Type::Eof);
    CHECK(session.serverSends(Payload().byte(97).u32(id)).type == Type::Closed);
    CHECK(session.clientSent() == Payload().byte(97).u32(kRemote).bytes);
    CHECK(!session.channels.isOpen(id));
    CHECK_EQ(session.channels.openSession(), 0);  // the number is free again

    Session killed;
    const std::uint32_t other = killed.open();
    const Seen signal = killed.serverSends(Payload().byte(98).u32(other).string("exit-signal").byte(0).string("TERM").byte(0).string("").string(""));
    CHECK(signal.type == Type::ExitSignal);
    CHECK_EQ(signal.text, std::string("TERM"));

    // The owner closes first. Data that is on its way gives no event.
    Session closing;
    const std::uint32_t mine = closing.open();
    CHECK(closing.channels.close(mine));
    CHECK(closing.clientSent() == Payload().byte(97).u32(kRemote).bytes);
    CHECK(!closing.channels.close(mine));
    CHECK(closing.serverSends(Payload().byte(94).u32(mine).string("late")).type == Type::None);
    CHECK(closing.serverSends(Payload().byte(97).u32(mine)).type == Type::Closed);
    CHECK(closing.clientSent().empty());  // one CHANNEL_CLOSE only
    CHECK_EQ(closing.channels.openSession(), 0);
}

TEST(openFailedAndTheLimit)
{
    sshx::ChannelConfig config;
    config.maxChannels = 2;
    Session session(config);
    CHECK_EQ(session.channels.openSession(), 0);
    CHECK_EQ(session.channels.openSession(), 1);
    CHECK_EQ(session.channels.openSession(), -1);
    const Seen failed = session.serverSends(Payload().byte(92).u32(1).u32(4).string("no more sessions").string(""));
    CHECK(failed.type == Type::OpenFailed);
    CHECK_EQ(failed.channel, 1u);
    CHECK_EQ(failed.code, 4u);
    CHECK_EQ(failed.text, std::string("no more sessions"));
    CHECK_EQ(session.channels.openSession(), 1);
}

TEST(theClientRefusesRequestsOfTheServer)
{
    Session session;
    const std::uint32_t id = session.open();
    // A channel of the server: refused.
    CHECK(session.serverSends(Payload().byte(90).string("x11").u32(33).u32(1000).u32(1000).string("host").u32(1)).type == Type::None);
    CHECK(session.clientSent() == Payload().byte(92).u32(33).u32(1).string("").string("").bytes);
    // Global requests: an answer only when the server wants one.
    CHECK(session.serverSends(Payload().byte(80).string("hostkeys-00@openssh.com").byte(0).string("key")).type == Type::None);
    CHECK(session.clientSent().empty());
    CHECK(session.serverSends(Payload().byte(80).string("keepalive@openssh.com").byte(1)).type == Type::None);
    CHECK(session.clientSent() == Payload().byte(82).bytes);
    // Channel requests.
    CHECK(session.serverSends(Payload().byte(98).u32(id).string("keepalive@openssh.com").byte(1)).type == Type::None);
    CHECK(session.clientSent() == Payload().byte(100).u32(kRemote).bytes);
    CHECK(session.serverSends(Payload().byte(98).u32(id).string("eow@openssh.com").byte(0)).type == Type::None);
    CHECK(session.clientSent().empty());
    // A message number that the layer does not know.
    CHECK(session.serverSends(Payload().byte(110).u32(1)).type == Type::None);
    const ByteVector unimplemented = session.clientSent();
    CHECK(unimplemented.size() == 5 && unimplemented[0] == 3);

    CHECK(session.channels.keepalive());
    CHECK(session.clientSent() == Payload().byte(80).string("keepalive@openssh.com").byte(1).bytes);
    const Seen alive = session.serverSends(Payload().byte(82));
    CHECK(alive.type == Type::RequestFailed && alive.request == ChannelRequest::Keepalive);
    CHECK(!session.link.client.ended());
}

TEST(answersWaitForTheKeyExchange)
{
    Session session;
    const std::uint32_t id = session.open();
    // The client starts a key exchange. Before the server sees it, the server sends a request and closes a channel.
    session.link.client.rekey();
    session.link.server.send(Payload().byte(98).u32(id).string("keepalive@openssh.com").byte(1).bytes);
    session.link.server.send(Payload().byte(97).u32(id).bytes);
    const ByteVector toClient = std::move(session.link.server.out);
    session.link.server.out.clear();
    CHECK_EQ(session.link.client.receive(toClient.data(), toClient.size()), toClient.size());
    session.link.drain();
    session.dispatch();
    CHECK(session.seen.back().type == Type::Closed);
    CHECK(session.link.server.received.size() == session.receivedAt);
    CHECK_EQ(session.channels.openSession(), -1);  // the transport cannot send now
    // The key exchange completes; the Writable event of the transport sends the two answers.
    session.pump();
    CHECK_EQ(session.link.client.keyExchanges(), 2u);
    CHECK(session.clientSent() == Payload().byte(100).u32(kRemote).bytes);
    CHECK(session.clientSent() == Payload().byte(97).u32(kRemote).bytes);
    CHECK(!session.link.client.ended());
    CHECK_EQ(session.channels.openSession(), 0);
}

TEST(badMessagesEndTheConnection)
{
    const auto fails = [](const Payload& payload, bool open = true) {
        Session session;
        if (open)
            session.open();
        const Seen seen = session.serverSends(payload);
        return seen.type == Type::Failed && session.link.client.ended();
    };
    CHECK(fails(Payload().byte(94).u32(5).string("x")));                   // no channel 5
    CHECK(fails(Payload().byte(94).u32(0).string("x"), false));            // no channel at all
    CHECK(fails(Payload().byte(94).u32(1000000).string("x")));             // a number past the table
    CHECK(fails(Payload().byte(99).u32(0)));                               // an answer to no request
    CHECK(fails(Payload().byte(91).u32(0).u32(1).u32(1).u32(1)));          // a confirmation for an open channel
    CHECK(fails(Payload().byte(93).u32(0).u32(0xfffffff0u)));              // the window passes 2^32
    CHECK(fails(Payload().byte(94).u32(0).u32(100).byte(1)));              // a string longer than the packet
    CHECK(fails(Payload().byte(94).u32(0).string("x").byte(1)));           // bytes after the last field
    CHECK(fails(Payload().byte(94).u32(0).string(std::string(40000, 'x'))));  // more than the largest data packet
    CHECK(fails(Payload().byte(98).u32(0).string("exit-status").byte(0)));    // no exit code
    CHECK(fails(Payload().byte(81)));                                         // an answer to no global request
    CHECK(fails(Payload().byte(90).string("x")));                             // a short CHANNEL_OPEN
    {
        Session session;
        session.open();
        CHECK(session.serverSends(Payload().byte(96).u32(0)).type == Type::Eof);
        CHECK(session.serverSends(Payload().byte(94).u32(0).string("x")).type == Type::Failed);  // data after the end
    }
    {
        Session session;
        CHECK_EQ(session.channels.openSession(), 0);
        CHECK(session.serverSends(Payload().byte(94).u32(0).string("x")).type == Type::Failed);  // data before the confirmation
    }
    {
        Session session;
        session.open();
        // The server cannot open channels with no end: the 17th refusal that waits ends the connection.
        session.link.client.rekey();
        for (int i = 0; i < 17; ++i)
            session.link.server.send(Payload().byte(90).string("x11").u32(std::uint32_t(i)).u32(1).u32(1).bytes);
        const ByteVector toClient = std::move(session.link.server.out);
        session.link.server.out.clear();
        session.link.client.receive(toClient.data(), toClient.size());
        session.link.drain();
        session.dispatch();
        CHECK(session.seen.back().type == Type::Failed);
    }
}

int main() { return tst::runAll("sshx_channel"); }
