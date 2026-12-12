// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// The authentication layer against the fake server: the test reads each request of the client and writes each answer
// of the server by hand. Then the messages of the agent protocol.
#include <cstring>
#include <string>
#include <vector>

#include "crypt/ed25519.hpp"
#include "fake_server.hpp"
#include "mini_test.hpp"
#include "sshx/agent.hpp"
#include "sshx/auth.hpp"
#include "test_keys.hpp"

using sshx::Auth;
using sshx::AuthEvent;
using sshx::Bytes;
using sshx_test::ByteVector;
using Type = sshx::AuthEvent::Type;

namespace {

/// Makes a payload from fields: a number is a byte, a string is an SSH string.
struct Payload
{
    ByteVector bytes;
    Payload& byte(std::uint8_t value)
    {
        bytes.push_back(value);
        return *this;
    }
    Payload& u32(std::uint32_t value)
    {
        for (int shift = 24; shift >= 0; shift -= 8)
            bytes.push_back(std::uint8_t(value >> shift));
        return *this;
    }
    Payload& string(std::string_view text)
    {
        u32(std::uint32_t(text.size()));
        bytes.insert(bytes.end(), text.begin(), text.end());
        return *this;
    }
};

struct Seen
{
    Type type;
    std::string text, instruction;
    bool partial;
    std::vector<std::pair<std::string, bool>> prompts;
};

/// A connection after the key exchange, with the authentication layer on it.
struct Session
{
    explicit Session(const sshx_test::ServerOptions& options = {}) : link(options), auth(link.client, "alice")
    {
        link.pump();
    }

    sshx_test::Link link;
    Auth auth;
    std::vector<Seen> seen;
    std::size_t eventsAt = 0, receivedAt = 0;

    /// Moves the bytes, and gives each new packet to the authentication layer.
    void pump()
    {
        link.pump();
        for (; eventsAt < link.events.size(); ++eventsAt) {
            const auto& event = link.events[eventsAt];
            if (event.type != sshx::Event::Type::Packet || !Auth::handles({event.data.data(), event.data.size()}))
                continue;
            const AuthEvent result = auth.handle({event.data.data(), event.data.size()});
            Seen copy{result.type, std::string(result.text), std::string(result.instruction), result.partial, {}};
            for (std::size_t i = 0; i < result.promptCount; ++i)
                copy.prompts.emplace_back(std::string(result.prompts[i].text), result.prompts[i].echo);
            seen.push_back(copy);
        }
        link.pump();
    }
    /// The server sends `payload`; returns the event that the layer made from it.
    Seen serverSends(const Payload& payload)
    {
        link.server.send(payload.bytes);
        const std::size_t before = seen.size();
        pump();
        return seen.size() > before ? seen.back() : Seen{Type::None, "(no event)", "", false, {}};
    }
    /// The next payload that the server got from the client.
    ByteVector clientSent()
    {
        pump();
        if (receivedAt >= link.server.received.size())
            return {};
        return link.server.received[receivedAt++];
    }
    /// To the state where a method can start.
    void begin()
    {
        CHECK(auth.start());
        CHECK(clientSent() == Payload().byte(5).string("ssh-userauth").bytes);
        CHECK(serverSends(Payload().byte(6).string("ssh-userauth")).type == Type::Ready);
        CHECK(auth.ready());
    }
};

Payload requestHead(std::string_view method)
{
    return Payload().byte(50).string("alice").string("ssh-connection").string(method);
}

/// Checks a publickey request with a signature as a server does: the fields, then the signature over the session
/// identifier and the request.
bool goodSignedRequest(const Session& session, const ByteVector& request, const std::string& blob)
{
    Payload head = requestHead("publickey");
    head.byte(1).string("ssh-ed25519").string(blob);
    if (request.size() != head.bytes.size() + 4 + 4 + 11 + 4 + 64 || !std::equal(head.bytes.begin(), head.bytes.end(), request.begin()))
        return false;
    sshx::Reader reader(request.data() + head.bytes.size(), request.size() - head.bytes.size());
    sshx::Reader signature(reader.string());
    const Bytes name = signature.string(), value = signature.string();
    if (!reader.done() || !signature.done() || !name.equals("ssh-ed25519") || value.size != 64)
        return false;
    Payload data;
    data.string({reinterpret_cast<const char*>(session.link.server.sessionId.data()), session.link.server.sessionId.size()});
    data.bytes.insert(data.bytes.end(), head.bytes.begin(), head.bytes.end());
    return crypto::ed25519Verify(reinterpret_cast<const std::uint8_t*>(blob.data()) + 19, data.bytes.data(), data.bytes.size(), value.data);
}

}  // namespace

TEST(noneGivesTheMethods)
{
    Session session;
    CHECK(!session.auth.none());  // not before the service
    session.begin();
    CHECK(session.auth.none());
    CHECK(!session.auth.password("x"));  // one method at a time
    CHECK(session.clientSent() == requestHead("none").bytes);
    const Seen failure = session.serverSends(Payload().byte(51).string("publickey,password").byte(0));
    CHECK(failure.type == Type::Failure);
    CHECK_EQ(failure.text, std::string("publickey,password"));
    CHECK(!failure.partial);
    CHECK(session.auth.ready());
}

TEST(password)
{
    Session session;
    session.begin();
    const Seen banner = session.serverSends(Payload().byte(53).string("Hello\n").string(""));
    CHECK(banner.type == Type::Banner);
    CHECK_EQ(banner.text, std::string("Hello\n"));
    CHECK(session.auth.password("wrong"));
    CHECK(session.clientSent() == requestHead("password").byte(0).string("wrong").bytes);
    const Seen partial = session.serverSends(Payload().byte(51).string("password").byte(1));
    CHECK(partial.type == Type::Failure && partial.partial);
    CHECK(session.auth.password("right"));
    CHECK(session.clientSent() == requestHead("password").byte(0).string("right").bytes);
    CHECK(session.serverSends(Payload().byte(52)).type == Type::Success);
    CHECK(session.auth.done());
    CHECK(!session.auth.password("again"));
    CHECK(!session.link.client.ended());

    Session expired;
    expired.begin();
    CHECK(expired.auth.password("old"));
    const Seen change = expired.serverSends(Payload().byte(60).string("Your password has expired").string(""));
    CHECK(change.type == Type::PasswordExpired);
    CHECK_EQ(change.text, std::string("Your password has expired"));
    CHECK(expired.auth.ready());
}

TEST(publicKeyOfAKeyFile)
{
    sshx::KeyFile key;
    CHECK(sshx::readKeyFile(sshx_test::kPlainKey, "", key) == sshx::KeyFileStatus::Ok);
    Session session;
    session.begin();
    CHECK(session.auth.publicKey(key));
    CHECK(goodSignedRequest(session, session.clientSent(), key.publicBlob));
    CHECK(session.serverSends(Payload().byte(52)).type == Type::Success);

    sshx::KeyFile ecdsa;
    CHECK(sshx::readKeyFile(sshx_test::kEcdsaKey, "", ecdsa) == sshx::KeyFileStatus::UnsupportedKey);
    Session other;
    other.begin();
    CHECK(!other.auth.publicKey(ecdsa));  // the client does not sign with this key type
}

TEST(publicKeyOfTheAgent)
{
    sshx::KeyFile key;
    CHECK(sshx::readKeyFile(sshx_test::kPlainKey, "", key) == sshx::KeyFileStatus::Ok);
    const Bytes blob = sshx::bytesOf(key.publicBlob);
    Session session;
    session.begin();
    CHECK(session.auth.offerKey(blob));
    CHECK(session.clientSent() == requestHead("publickey").byte(0).string("ssh-ed25519").string(key.publicBlob).bytes);
    CHECK(session.serverSends(Payload().byte(60).string("ssh-ed25519").string(key.publicBlob)).type == Type::KeyAccepted);
    CHECK_EQ(session.auth.agentFlags(blob), 0u);

    // What the agent does: it signs the data with the key and gives a signature blob.
    const Bytes data = session.auth.signData(blob);
    std::uint8_t signature[64];
    crypto::Ed25519Key(key.seed).sign(signature, data.data, data.size);
    const ByteVector signatureBlob = Payload().string("ssh-ed25519").string({reinterpret_cast<const char*>(signature), 64}).bytes;
    CHECK(session.auth.sendSignature(blob, {signatureBlob.data(), signatureBlob.size()}));
    CHECK(goodSignedRequest(session, session.clientSent(), key.publicBlob));
    CHECK(session.serverSends(Payload().byte(52)).type == Type::Success);

    // An RSA key never signs with SHA-1.
    const ByteVector rsa = Payload().string("ssh-rsa").string("e").string("n").bytes;
    CHECK_EQ(std::string(session.auth.signatureAlgorithm({rsa.data(), rsa.size()})), std::string("rsa-sha2-512"));
    CHECK_EQ(session.auth.agentFlags({rsa.data(), rsa.size()}), sshx::kAgentRsaSha512);
    sshx_test::ServerOptions noExtInfo;
    noExtInfo.extInfo = false;
    Session plain(noExtInfo);
    CHECK_EQ(std::string(plain.auth.signatureAlgorithm({rsa.data(), rsa.size()})), std::string("rsa-sha2-512"));
    const ByteVector ecdsa = Payload().string("ecdsa-sha2-nistp256").string("nistp256").string("q").bytes;
    CHECK_EQ(std::string(plain.auth.signatureAlgorithm({ecdsa.data(), ecdsa.size()})), std::string("ecdsa-sha2-nistp256"));
}

TEST(keyboardInteractive)
{
    Session session;
    session.begin();
    CHECK(session.auth.keyboardInteractive());
    CHECK(session.clientSent() == requestHead("keyboard-interactive").string("").string("").bytes);
    const Seen prompts = session.serverSends(
        Payload().byte(60).string("Login").string("Give the code").string("").u32(2).string("Password: ").byte(0).string("Code: ").byte(1));
    CHECK(prompts.type == Type::Prompts);
    CHECK_EQ(prompts.text, std::string("Login"));
    CHECK_EQ(prompts.instruction, std::string("Give the code"));
    CHECK_EQ(prompts.prompts.size(), std::size_t(2));
    CHECK(prompts.prompts[0] == std::make_pair(std::string("Password: "), false));
    CHECK(prompts.prompts[1] == std::make_pair(std::string("Code: "), true));
    const std::string_view one[] = {"only one"};
    CHECK(!session.auth.answer(one, 1));  // the count must agree
    const std::string_view answers[] = {"pw", "123456"};
    CHECK(session.auth.answer(answers, 2));
    CHECK(session.clientSent() == Payload().byte(61).u32(2).string("pw").string("123456").bytes);
    // OpenSSH ends with a request that has no prompts.
    const Seen empty = session.serverSends(Payload().byte(60).string("").string("").string("").u32(0));
    CHECK(empty.type == Type::Prompts);
    CHECK(empty.prompts.empty());
    CHECK(session.auth.answer(nullptr, 0));
    CHECK(session.clientSent() == Payload().byte(61).u32(0).bytes);
    CHECK(session.serverSends(Payload().byte(52)).type == Type::Success);
}

TEST(badPacketsEndTheConnection)
{
    {
        Session session;
        session.begin();
        // Success that answers no request: a server cannot log the user in by itself.
        CHECK(session.serverSends(Payload().byte(52)).type == Type::Failed);
        CHECK(session.link.client.ended());
        CHECK(!session.auth.none());
    }
    {
        Session session;
        session.begin();
        CHECK(session.auth.none());
        CHECK(session.serverSends(Payload().byte(51).string("password")).type == Type::Failed);  // no partial flag
    }
    {
        Session session;
        session.begin();
        CHECK(session.serverSends(Payload().byte(60).string("x").string("y")).type == Type::Failed);  // no method waits
    }
    {
        Session session;
        session.begin();
        CHECK(session.auth.keyboardInteractive());
        CHECK(session.serverSends(Payload().byte(60).string("").string("").string("").u32(1000)).type == Type::Failed);
    }
    {
        Session session;
        session.begin();
        CHECK(session.auth.keyboardInteractive());
        // 2 prompts told, 1 there
        CHECK(session.serverSends(Payload().byte(60).string("").string("").string("").u32(2).string("p").byte(0)).type == Type::Failed);
    }
    {
        Session session;
        CHECK(session.auth.start());
        CHECK(session.serverSends(Payload().byte(6).string("ssh-connection")).type == Type::Failed);
    }
}

TEST(agentMessages)
{
    CHECK_EQ(sshx::agentIdentitiesRequest(), std::string("\0\0\0\1\13", 5));
    const std::string sign = sshx::agentSignRequest(sshx::bytesOf("KEY"), sshx::bytesOf("DATA!"), sshx::kAgentRsaSha256);
    const ByteVector expected = Payload().u32(1 + 7 + 9 + 4).byte(13).string("KEY").string("DATA!").u32(2).bytes;
    CHECK(ByteVector(sign.begin(), sign.end()) == expected);

    const auto framed = [](const Payload& inner) {
        Payload out;
        out.string({reinterpret_cast<const char*>(inner.bytes.data()), inner.bytes.size()});
        return out.bytes;
    };
    const auto view = [](const ByteVector& bytes) { return Bytes{bytes.data(), bytes.size()}; };

    const std::string blob1("\0\0\0\x0bssh-ed25519....", 19), blob2(std::string("\0\0\0\7ssh-rsa", 11) + "more");
    const ByteVector list = framed(Payload().byte(12).u32(2).string(blob1).string("first").string(blob2).string("second"));
    CHECK_EQ(sshx::agentMessageSize(view(list)), list.size());
    CHECK_EQ(sshx::agentMessageSize({list.data(), 3}), std::size_t(0));
    const ByteVector huge = Payload().u32(1 << 20).bytes;
    CHECK_EQ(sshx::agentMessageSize(view(huge)), std::size_t(-1));

    std::vector<sshx::AgentIdentity> identities;
    CHECK(sshx::agentReadIdentities(view(list), identities));
    CHECK_EQ(identities.size(), std::size_t(2));
    CHECK_EQ(std::string(identities[0].algorithm()), std::string("ssh-ed25519"));
    CHECK_EQ(identities[0].comment, std::string("first"));
    CHECK_EQ(std::string(identities[1].algorithm()), std::string("ssh-rsa"));
    CHECK_EQ(identities[1].blob, blob2);

    CHECK(sshx::agentReadIdentities(view(framed(Payload().byte(12).u32(0))), identities));
    CHECK(identities.empty());
    CHECK(!sshx::agentReadIdentities(view(framed(Payload().byte(5))), identities));                               // SSH_AGENT_FAILURE
    CHECK(!sshx::agentReadIdentities(view(framed(Payload().byte(12).u32(2).string("k").string("c"))), identities));  // 1 of 2
    CHECK(!sshx::agentReadIdentities(view(framed(Payload().byte(12).u32(100000))), identities));
    CHECK(!sshx::agentReadIdentities({list.data(), list.size() - 1}, identities));
    CHECK(identities.empty());

    std::string signature;
    CHECK(sshx::agentReadSignature(view(framed(Payload().byte(14).string("SIGNATURE"))), signature));
    CHECK_EQ(signature, std::string("SIGNATURE"));
    CHECK(!sshx::agentReadSignature(view(framed(Payload().byte(5))), signature));
    CHECK(!sshx::agentReadSignature(view(framed(Payload().byte(14).string("S").byte(0))), signature));
}

int main() { return tst::runAll("sshx_auth"); }
