// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

#pragma once

// The connector between one channel and one socket: the bytes of the socket go to the channel, and the bytes of the
// channel go to the socket. It serves the forwards of ssh: -L (a channel of Channels::openDirect and an accepted
// socket), -R (an Incoming channel and a socket to the target) and -A (an Incoming channel and the agent socket).
//
// Flow control: the pipe reads the socket only when the channel took the bytes before, and it opens the window of
// the channel only when the socket took the bytes. So a slow side holds the other side back, and the pipe keeps no
// more than one window of data.

#include <cstdint>
#include <functional>
#include <memory>

#include "net/io_loop.hpp"
#include "sshx/channel.hpp"

namespace sshx {

class ChannelPipe
{
public:
    /// `socket`: a connected, non-blocking socket; the pipe owns it from here. `channel`: an open channel.
    /// `flush`: writes the output of the transport of `channels` (NetTransport::flush); the pipe calls it after it
    /// sent on the channel outside handle(). `done`: runs one time, when the channel is closed. The owner can destroy
    /// the pipe in it.
    ChannelPipe(net::IoLoop& loop, net::socket_t socket, Channels& channels, std::uint32_t channel, std::function<void()> flush,
                std::function<void()> done);
    /// Closes the socket, and the channel if it is open. `done` does not run after this.
    ~ChannelPipe();
    ChannelPipe(const ChannelPipe&) = delete;
    ChannelPipe& operator=(const ChannelPipe&) = delete;

    std::uint32_t channel() const noexcept;
    /// Give it each event of its channel.
    void handle(const ChannelEvent& event);
    /// Call it for each Writable event of the transport.
    void writable();

    struct State;

private:
    std::shared_ptr<State> state_;
};

}  // namespace sshx
