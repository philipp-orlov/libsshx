// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// The ssh_config reader: the keywords of the subset, Host and Match blocks, Include, tokens, warnings, and the
// values of ProxyJump and of forwards.
#include <map>
#include <string>

#include "mini_test.hpp"
#include "sshx/config.hpp"

namespace {

sshx::HostConfig read(const std::string& host, const std::string& text, const std::string& user = "",
                      const std::map<std::string, std::string>& files = {}, const std::string& systemText = "")
{
    sshx::Config config(host, user, "me", "/home/me", [&](const std::string& pattern) {
        std::vector<sshx::ConfigFile> out;
        for (const auto& [name, content] : files)
            if (sshx::matchHostPatterns(pattern, name))
                out.push_back({name, content});
        return out;
    });
    config.read({"config", text}, "/home/me/.ssh");
    if (!systemText.empty())
        config.read({"/etc/ssh/ssh_config", systemText}, "/etc/ssh");
    return config.finish();
}

std::string joined(const std::vector<std::string>& list)
{
    std::string out;
    for (const std::string& item : list)
        out += item + "|";
    return out;
}

}  // namespace

TEST(defaults)
{
    const sshx::HostConfig config = read("example.com", "");
    CHECK_EQ(config.hostName, std::string("example.com"));
    CHECK_EQ(config.user, std::string("me"));
    CHECK_EQ(config.port, 22);
    CHECK(config.identityFiles.empty() && config.proxyJump.empty() && config.userKnownHostsFiles.empty());
    CHECK(config.strictHostKeys == sshx::StrictHostKeys::Ask);
    CHECK_EQ(config.serverAliveCountMax, 3u);
    CHECK(!config.forwardAgent && !config.identitiesOnly && config.warnings.empty());
}

TEST(keywords)
{
    const std::string text =
        "# a comment\n"
        "Host box other\n"
        "  HostName %h.example.com\n"
        "  User root\n"
        "  Port 2222\n"
        "  IdentityFile ~/.ssh/id_%r_%h\n"
        "  IdentityFile \"/keys/with space/%u-%p\"   # a comment\n"
        "  IdentityFile ~/.ssh/id_%r_%h\n"
        "  identitiesonly yes\n"
        "  IdentityAgent=~/agent.sock\n"
        "  ProxyJump jump@first:2200,second\n"
        "  UserKnownHostsFile ~/.ssh/known_a %d/known_b\n"
        "  StrictHostKeyChecking accept-new\n"
        "  ServerAliveInterval 1m30s\n"
        "  ServerAliveCountMax 5\n"
        "  ConnectTimeout = 7\n"
        "  ForwardAgent yes\n"
        "  LocalForward 8080 localhost:80\n"
        "  LocalForward 127.0.0.1:8081 [::1]:81\n"
        "  RemoteForward [::]:9090 inner:90\n"
        "  SetEnv A=1 B=two=2 \"C=with space\"\n"
        "  SetEnv D=4\n"
        "  Port 1\n"
        "  User second\n"
        "Host *\n"
        "  User last\n"
        "  ServerAliveCountMax 9\n"
        "  IdentityFile /keys/all-%%\n";
    const sshx::HostConfig config = read("box", text);
    CHECK_EQ(config.hostName, std::string("box.example.com"));
    CHECK_EQ(config.user, std::string("root"));
    CHECK_EQ(config.port, 2222);
    CHECK_EQ(joined(config.identityFiles),
             std::string("/home/me/.ssh/id_root_box.example.com|/keys/with space/me-2222|/keys/all-%|"));
    CHECK(config.identitiesOnly);
    CHECK_EQ(config.identityAgent, std::string("/home/me/agent.sock"));
    CHECK_EQ(config.proxyJump.size(), std::size_t(2));
    CHECK(config.proxyJump[0].user == "jump" && config.proxyJump[0].host == "first" && config.proxyJump[0].port == 2200);
    CHECK(config.proxyJump[1].user.empty() && config.proxyJump[1].host == "second" && config.proxyJump[1].port == 0);
    CHECK_EQ(joined(config.userKnownHostsFiles), std::string("/home/me/.ssh/known_a|/home/me/known_b|"));
    CHECK(config.strictHostKeys == sshx::StrictHostKeys::AcceptNew);
    CHECK_EQ(config.serverAliveInterval, 90u);
    CHECK_EQ(config.serverAliveCountMax, 5u);
    CHECK_EQ(config.connectTimeout, 7u);
    CHECK(config.forwardAgent);
    CHECK_EQ(config.localForwards.size(), std::size_t(2));
    CHECK(config.localForwards[0].bindAddress.empty() && config.localForwards[0].bindPort == 8080 &&
          config.localForwards[0].host == "localhost" && config.localForwards[0].port == 80);
    CHECK(config.localForwards[1].bindAddress == "127.0.0.1" && config.localForwards[1].bindPort == 8081 &&
          config.localForwards[1].host == "::1" && config.localForwards[1].port == 81);
    CHECK_EQ(config.remoteForwards.size(), std::size_t(1));
    CHECK(config.remoteForwards[0].bindAddress == "::" && config.remoteForwards[0].bindPort == 9090 &&
          config.remoteForwards[0].host == "inner" && config.remoteForwards[0].port == 90);
    CHECK_EQ(config.setEnv.size(), std::size_t(3));  // only the first SetEnv line, as OpenSSH
    CHECK(config.setEnv[1].first == "B" && config.setEnv[1].second == "two=2");
    CHECK(config.setEnv[2].second == "with space");
    CHECK_EQ(joined(config.warnings), std::string());

    // A host of no block gets only the "*" block. A user that the caller gave wins.
    const sshx::HostConfig other = read("elsewhere", text, "given");
    CHECK_EQ(other.hostName, std::string("elsewhere"));
    CHECK_EQ(other.user, std::string("given"));
    CHECK_EQ(other.port, 22);
    CHECK_EQ(other.serverAliveCountMax, 9u);
    CHECK_EQ(joined(other.identityFiles), std::string("/keys/all-%|"));
}

TEST(hostPatterns)
{
    CHECK(sshx::matchHostPatterns("*", "a"));
    CHECK(sshx::matchHostPatterns("*.example.com", "a.example.com"));
    CHECK(!sshx::matchHostPatterns("*.example.com", "example.com"));
    CHECK(sshx::matchHostPatterns("a?c", "abc"));
    CHECK(!sshx::matchHostPatterns("a?c", "ac"));
    CHECK(sshx::matchHostPatterns("x,y,z*", "zebra"));
    CHECK(!sshx::matchHostPatterns("*,!bad", "bad"));
    CHECK(sshx::matchHostPatterns("*,!bad", "good"));
    CHECK(!sshx::matchHostPatterns("!bad", "good"));  // a list with only refusals matches nothing
    CHECK(sshx::matchHostPatterns("*a*b*c*", "xxaxxbxxcxx"));
    CHECK(!sshx::matchHostPatterns("*a*b*c*d", "xxaxxbxxcxx"));
    CHECK(!sshx::matchHostPatterns("", "a"));

    const std::string text =
        "Host *.corp !secret.corp\n  Port 1000\n"
        "Host secret.corp\n  Port 2000\n";
    CHECK_EQ(read("a.corp", text).port, 1000);
    CHECK_EQ(read("secret.corp", text).port, 2000);
    CHECK_EQ(read("other", text).port, 22);
    // The values before the first Host line are for each host.
    CHECK_EQ(read("x", "Port 77\nHost y\n Port 88\n").port, 77);
}

TEST(matchBlocks)
{
    const std::string text =
        "Host short\n  HostName long.example.com\n"
        "Match host *.example.com\n  Port 2001\n"
        "Match user admin\n  IdentityFile /keys/admin\n"
        "Match host long.* user me\n  ServerAliveInterval 5\n"
        "Match host long.* user nobody\n  ConnectTimeout 5\n"
        "Match exec \"test -f x\"\n  ForwardAgent yes\n"
        "Match all\n  IdentitiesOnly yes\n";
    sshx::HostConfig config = read("short", text);
    CHECK_EQ(config.port, 2001);  // Match host sees the HostName value
    CHECK(config.identityFiles.empty());
    CHECK_EQ(config.serverAliveInterval, 5u);
    CHECK_EQ(config.connectTimeout, 0u);
    CHECK(!config.forwardAgent && !config.identitiesOnly);
    CHECK_EQ(joined(config.warnings),
             std::string("config line 11: Match exec is not supported; the block does not apply|"
                         "config line 13: Match all is not supported; the block does not apply|"));
    config = read("other", text, "admin");
    CHECK_EQ(config.port, 22);
    CHECK_EQ(joined(config.identityFiles), std::string("/keys/admin|"));
}

TEST(includes)
{
    const std::map<std::string, std::string> files = {
        {"/home/me/.ssh/conf.d/a.conf", "Host a\n  Port 1001\n"},
        {"/home/me/.ssh/conf.d/b.conf", "Host b\n  Port 1002\nInclude /abs/c\n"},
        {"/abs/c", "User from-c\n"},
        {"/home/me/loop", "Include ~/loop\nPort 5\n"},
        {"/etc/ssh/extra", "ConnectTimeout 3\n"},
    };
    const std::string text = "Include conf.d/*.conf\nHost guarded\n  Include /abs/c\nHost *\n  User outer\n";
    CHECK_EQ(read("a", text, "", files).port, 1001);
    sshx::HostConfig config = read("b", text, "", files);
    CHECK_EQ(config.port, 1002);
    CHECK_EQ(config.user, std::string("from-c"));  // the Include line in the block of b applies
    // A Host line in an included file ends with that file: "Host *" of the outer file applies again.
    CHECK_EQ(read("a", text, "", files).user, std::string("outer"));
    // An Include line in a block that does not apply reads nothing.
    CHECK_EQ(read("zzz", text, "", files).user, std::string("outer"));
    CHECK_EQ(read("guarded", text, "", files).user, std::string("from-c"));
    // A file that includes itself stops at 16 levels with one warning.
    config = read("x", "Include ~/loop\n", "", files);
    CHECK_EQ(config.port, 5);
    CHECK_EQ(config.warnings.size(), std::size_t(1));
    CHECK_EQ(config.warnings[0], std::string("/home/me/loop line 1: too many levels of Include; the line is ignored"));
    // The file of the system: values that the file of the user did not set; relative Include from /etc/ssh.
    config = read("x", "Port 10\n", "", files, "Port 20\nUser sys\nInclude extra\n");
    CHECK_EQ(config.port, 10);
    CHECK_EQ(config.user, std::string("sys"));
    CHECK_EQ(config.connectTimeout, 3u);
}

TEST(warnings)
{
    const std::string text =
        "Host other\n  Compression yes\n"
        "Host x\n"
        "  Compression yes\n"
        "  ControlMaster auto\n"
        "  Port 70000\n"
        "  Port\n"
        "  IdentitiesOnly maybe\n"
        "  StrictHostKeyChecking perhaps\n"
        "  ServerAliveInterval 5x\n"
        "  ProxyJump a@\n"
        "  LocalForward /tmp/socket host:1\n"
        "  RemoteForward 1080\n"
        "  ForwardAgent $SOCK\n"
        "  SetEnv NOVALUE\n"
        "  IdentityFile ~/.ssh/%X\n"
        "  User \"no end\n"
        "  HostName %p.example.com\n";
    const sshx::HostConfig config = read("x", text);
    const char* expected[] = {
        "config line 4: the keyword Compression is not supported; the line is ignored",
        "config line 5: the keyword ControlMaster is not supported; the line is ignored",
        "config line 6: bad value for Port; the line is ignored",
        "config line 7: Port has no value; the line is ignored",
        "config line 8: bad value for IdentitiesOnly; the line is ignored",
        "config line 9: bad value for StrictHostKeyChecking; the line is ignored",
        "config line 10: bad value for ServerAliveInterval; the line is ignored",
        "config line 11: bad value for ProxyJump; the line is ignored",
        "config line 12: LocalForward with this form is not supported; the line is ignored",
        "config line 13: RemoteForward with this form is not supported; the line is ignored",
        "config line 14: ForwardAgent with a socket is not supported; the line is ignored",
        "config line 15: bad value for SetEnv; the line is ignored",
        "config line 17: a quote has no end; the line is ignored",
        "config line 18: the token %p is not supported here",
        "config line 16: the token %X is not supported here",
    };
    CHECK_EQ(config.warnings.size(), sizeof expected / sizeof *expected);
    for (std::size_t i = 0; i < config.warnings.size() && i < sizeof expected / sizeof *expected; ++i)
        CHECK_EQ(config.warnings[i], std::string(expected[i]));
    CHECK_EQ(config.port, 22);
    CHECK(config.strictHostKeys == sshx::StrictHostKeys::Ask);
    CHECK(config.proxyJump.empty() && config.localForwards.empty() && config.remoteForwards.empty());
    // The first good value after a bad value is the value.
    CHECK_EQ(read("x", "Port 0\nPort 44\nPort 55\n").port, 44);
}

TEST(specialValues)
{
    sshx::HostConfig config = read("x", "ProxyJump none\nIdentityAgent none\nIdentityFile none\nConnectTimeout none\nHost *\n ProxyJump later\n");
    CHECK(config.proxyJump.empty());
    CHECK_EQ(config.identityAgent, std::string("none"));
    CHECK(config.identityFiles.empty());
    config = read("x", "IdentityAgent $MY_SOCK\nStrictHostKeyChecking off\n");
    CHECK_EQ(config.identityAgent, std::string("$MY_SOCK"));
    CHECK(config.strictHostKeys == sshx::StrictHostKeys::No);
    config = read("x", "IdentityAgent SSH_AUTH_SOCK\r\nPort 99\r\n");
    CHECK_EQ(config.identityAgent, std::string("SSH_AUTH_SOCK"));
    CHECK_EQ(config.port, 99);
}

TEST(proxyJumpValues)
{
    std::vector<sshx::ConfigJump> jumps;
    CHECK(sshx::parseProxyJump("host", jumps) && jumps.size() == 1 && jumps[0].host == "host" && jumps[0].port == 0);
    CHECK(sshx::parseProxyJump("u@h:22,[::1]:2222,2001:db8::1", jumps) && jumps.size() == 3);
    CHECK(jumps[0].user == "u" && jumps[0].host == "h" && jumps[0].port == 22);
    CHECK(jumps[1].host == "::1" && jumps[1].port == 2222);
    CHECK(jumps[2].host == "2001:db8::1" && jumps[2].port == 0);
    CHECK(sshx::parseProxyJump("ssh://u@h:2200/", jumps) && jumps[0].user == "u" && jumps[0].port == 2200);
    for (const char* bad : {"", ",", "a,", "@h", "h:", "h:0", "h:65536", "h:x", "[::1", "-oProxyCommand=x", "u@"})
        CHECK(!sshx::parseProxyJump(bad, jumps));
}

TEST(forwardValues)
{
    sshx::ConfigForward forward;
    CHECK(sshx::parseForward("8080:localhost:80", forward));
    CHECK(forward.bindAddress.empty() && forward.bindPort == 8080 && forward.host == "localhost" && forward.port == 80);
    CHECK(sshx::parseForward("*:1:h:2", forward) && forward.bindAddress == "*");
    CHECK(sshx::parseForward("[::1]:1:[fe80::1]:2", forward) && forward.bindAddress == "::1" && forward.host == "fe80::1");
    for (const char* bad : {"", "80", "80:h", "80:h:", "0:h:1", "1:h:0", "1::2", "a:1:h:2:3", ":1:h:2", "x:h:1", "[::1:1:h:2"})
        CHECK(!sshx::parseForward(bad, forward));
}

int main()
{
    return tst::runAll("sshx_config");
}
