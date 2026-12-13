// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

#include "sshx/net_pipe.hpp"

#include <vector>

namespace sshx {

// The callbacks of the loop hold the state, so it lives until the last of them ran. `closed` stops them.
struct ChannelPipe::State : std::enable_shared_from_this<ChannelPipe::State>
{
    State(net::IoLoop& loop, net::socket_t socket, Channels& c, std::uint32_t channel, std::function<void()> f, std::function<void()> d)
        : connection(std::make_shared<net::TcpConnection>(loop, socket)), channels(c), id(channel), flush(std::move(f)), done(std::move(d))
    {}

    std::shared_ptr<net::TcpConnection> connection;
    Channels& channels;
    std::uint32_t id;
    std::function<void()> flush, done;
    bool closed = false;  ///< the channel is closed, or the owner destroyed the pipe
    bool failed = false;  ///< the socket failed: the pipe closes the channel
    // socket -> channel
    std::vector<std::uint8_t> pending;  ///< bytes of the socket that the channel did not take yet
    std::size_t pendingAt = 0;
    bool reading = false, socketEnded = false, sentEof = false, sentClose = false;
    // channel -> socket
    std::vector<std::uint8_t> writingNow, next;
    bool writing = false, channelEnded = false, socketShut = false;

    void read()
    {
        if (reading || closed || failed || socketEnded)
            return;
        reading = true;
        connection->asyncRead(nullptr, 0, [self = shared_from_this()](net::IoResult result) {
            self->reading = false;
            if (self->closed || self->failed)
                return;
            if (!result.ok) {
                self->fail();
            } else if (result.bytes == 0) {
                self->socketEnded = true;
                self->finish();
            } else {
                const std::size_t taken = self->channels.write(self->id, result.data, result.bytes);
                if (taken < result.bytes) {
                    self->pending.assign(result.data + taken, result.data + result.bytes);
                    self->pendingAt = 0;
                } else {
                    self->read();
                }
            }
            self->flush();
        });
    }

    /// Sends what waits for the channel: bytes, the end of the data, the close.
    void finish()
    {
        while (pendingAt < pending.size()) {
            const std::size_t taken = channels.write(id, pending.data() + pendingAt, pending.size() - pendingAt);
            if (taken == 0)
                return;  // a Writable event calls this function again
            pendingAt += taken;
        }
        pending.clear();
        pendingAt = 0;
        if (failed) {
            if (!sentClose)
                sentClose = channels.close(id);
            return;
        }
        if (!socketEnded) {
            read();
            return;
        }
        if (!sentEof)
            sentEof = channels.eof(id);
        // The two directions ended and each byte is out: close the channel.
        if (sentEof && socketShut && !sentClose)
            sentClose = channels.close(id);
    }

    void fail()
    {
        if (failed || closed)
            return;
        failed = true;
        connection->close();
        pending.clear();
        pendingAt = 0;
        finish();
    }

    void write()
    {
        if (writing || closed || failed)
            return;
        if (next.empty()) {
            if (channelEnded && !socketShut) {
                ::shutdown(connection->nativeHandle(), 1);  // SHUT_WR, SD_SEND: the reader of the socket sees the end
                socketShut = true;
                finish();
            }
            return;
        }
        writingNow.swap(next);
        writing = true;
        connection->asyncWrite(writingNow.data(), writingNow.size(), [self = shared_from_this()](net::IoResult result) {
            self->writing = false;
            if (self->closed || self->failed)
                return;
            if (!result.ok) {
                self->fail();
            } else {
                self->channels.consumed(self->id, self->writingNow.size());  // the window opens again
                self->writingNow.clear();
                self->write();
            }
            self->flush();
        });
    }
};

ChannelPipe::ChannelPipe(net::IoLoop& loop, net::socket_t socket, Channels& channels, std::uint32_t channel,
                         std::function<void()> flush, std::function<void()> done)
    : state_(std::make_shared<State>(loop, socket, channels, channel, std::move(flush), std::move(done)))
{
    state_->read();
}

ChannelPipe::~ChannelPipe()
{
    State& state = *state_;
    if (!state.closed) {
        state.closed = true;
        state.connection->close();
        if (!state.sentClose)
            state.channels.close(state.id);
    }
}

std::uint32_t ChannelPipe::channel() const noexcept { return state_->id; }

void ChannelPipe::handle(const ChannelEvent& event)
{
    const std::shared_ptr<State> state = state_;  // `done` can destroy this object
    if (state->closed)
        return;
    using Type = ChannelEvent::Type;
    switch (event.type) {
        case Type::Data:
            if (state->failed || state->socketShut) {
                state->channels.consumed(state->id, event.data.size);  // nobody reads these bytes
            } else {
                state->next.insert(state->next.end(), event.data.data, event.data.data + event.data.size);
                state->write();
            }
            break;
        case Type::ExtendedData: state->channels.consumed(state->id, event.data.size); break;
        case Type::Eof:
            state->channelEnded = true;
            state->write();
            break;
        case Type::Writable: state->finish(); break;
        case Type::Closed:
            state->closed = true;
            state->connection->close();
            state->done();
            break;
        default: break;
    }
}

void ChannelPipe::writable()
{
    if (!state_->closed)
        state_->finish();
}

}  // namespace sshx
