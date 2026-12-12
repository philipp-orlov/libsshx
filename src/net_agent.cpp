// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

#include "sshx/net_agent.hpp"

#include <chrono>
#include <utility>
#include <vector>

#include "net/connect.hpp"

namespace sshx {

struct AgentConnection::State : std::enable_shared_from_this<AgentConnection::State>
{
    explicit State(net::IoLoop& ioLoop) : loop(ioLoop), connect(ioLoop) {}

    net::IoLoop& loop;
    net::TcpConnect connect;
    std::shared_ptr<net::TcpConnection> connection;
    std::string out;
    std::vector<std::uint8_t> in;
    Reply reply;
    bool closed = false;

    void close()
    {
        closed = true;
        connect.cancel();
        if (connection)
            connection->close();
    }

    void fail()
    {
        if (closed)
            return;
        close();
        if (Reply waiting = std::exchange(reply, nullptr))
            waiting(false, {});
    }

    void read()
    {
        connection->asyncRead(nullptr, 0, [self = shared_from_this()](net::IoResult result) {
            if (self->closed)
                return;
            if (!result.ok || result.bytes == 0 || !self->reply) {
                self->fail();  // an error, the end, or bytes that answer no request
                return;
            }
            self->in.insert(self->in.end(), result.data, result.data + result.bytes);
            const std::size_t size = agentMessageSize({self->in.data(), self->in.size()});
            if (size == std::size_t(-1) || (size && self->in.size() > size)) {
                self->fail();
                return;
            }
            if (size && self->in.size() == size) {
                const std::vector<std::uint8_t> message = std::move(self->in);
                self->in.clear();
                const Reply waiting = std::exchange(self->reply, nullptr);
                waiting(true, {message.data(), message.size()});
                if (self->closed)
                    return;
            }
            self->read();
        });
    }
};

AgentConnection::AgentConnection(net::IoLoop& loop) : state_(std::make_shared<State>(loop)) {}

AgentConnection::~AgentConnection()
{
    state_->reply = nullptr;
    state_->close();
}

void AgentConnection::connect(const std::string& path, std::function<void(bool)> done)
{
    sockaddr_storage address;
    socklen_t length = 0;
    if (!net::unixAddress(path, address, length)) {
        state_->loop.post([done = std::move(done)] { done(false); });
        return;
    }
    state_->connect.start(address, length, std::chrono::seconds(5), [state = state_, done = std::move(done)](int fd, int) {
        if (state->closed)
            return;
        if (fd < 0) {
            done(false);
            return;
        }
        state->connection = std::make_shared<net::TcpConnection>(state->loop, net::socket_t(fd));
        state->read();
        done(true);
    });
}

bool AgentConnection::request(std::string message, Reply reply)
{
    State& state = *state_;
    if (state.closed || !state.connection || state.reply)
        return false;
    state.out = std::move(message);
    state.reply = std::move(reply);
    state.connection->asyncWrite(reinterpret_cast<const unsigned char*>(state.out.data()), state.out.size(), [self = state_](net::IoResult result) {
        if (!result.ok)
            self->fail();
    });
    return true;
}

}  // namespace sshx
