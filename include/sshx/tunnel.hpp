// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

#pragma once

// A connection inside a channel of another connection: the ProxyJump of ssh. The outer connection opens a channel to
// the next host with Channels::openDirect. A Tunnel then carries the bytes of an inner Transport through that
// channel. Like the other layers, it does no I/O.
//
//   after ChannelEvent::Type::Opened of the direct channel:   tunnel = Tunnel(channels, id, handler)
//   for each Data event of the channel:                       tunnel.receive(event.data)
//   for each Writable event of the channel or the transport:  tunnel.flush()
//   after a send on the inner transport outside the handler:  tunnel.flush()
//   for Eof or Closed of the channel:                         tunnel.lost("...")
//
// After receive() and flush() outside the handler of the outer connection, write the output of the outer transport
// (NetTransport::flush). The owner starts the hourly key exchange of the inner transport, as for each Transport.

#include <functional>

#include "sshx/channel.hpp"

namespace sshx {

class Tunnel
{
public:
    /// Each event of the inner transport. The handler can call the inner transport. Do not destroy the Tunnel in it.
    using Handler = std::function<void(const Event&)>;

    /// `channels` must live longer than this object. Sends the version line and KEXINIT of the inner transport.
    Tunnel(Channels& channels, std::uint32_t channel, Handler handler, const TransportConfig& config = {});
    Tunnel(const Tunnel&) = delete;
    Tunnel& operator=(const Tunnel&) = delete;

    Transport& transport() noexcept { return transport_; }
    std::uint32_t channel() const noexcept { return channel_; }
    void receive(Bytes data);
    void flush();
    /// Gives the events that wait to the handler, then calls flush(). Call it after a decision that is not inside the
    /// handler: acceptHostKey after a question to the user, for example.
    void resume();
    /// The channel ended: gives the handler a Failed event, if the inner connection did not end before.
    void lost(std::string_view text);

private:
    void drain();

    Channels& channels_;
    std::uint32_t channel_;
    Handler handler_;
    Transport transport_;
    bool flushing_ = false, closed_ = false, lost_ = false;
};

}  // namespace sshx
