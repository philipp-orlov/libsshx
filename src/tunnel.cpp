// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

#include "sshx/tunnel.hpp"

namespace sshx {

Tunnel::Tunnel(Channels& channels, std::uint32_t channel, Handler handler, const TransportConfig& config)
    : channels_(channels), channel_(channel), handler_(std::move(handler)), transport_(config)
{
    flush();
}

void Tunnel::drain()
{
    while (!lost_) {
        const Event event = transport_.next();
        if (event.type == Event::Type::None)
            return;
        handler_(event);
    }
}

void Tunnel::receive(Bytes data)
{
    for (std::size_t at = 0; at < data.size && !lost_;) {
        const std::size_t taken = transport_.receive(data.data + at, data.size - at);
        at += taken;
        drain();
        if (taken == 0 && transport_.ended())
            break;  // the inner connection ended: nobody reads the other bytes
    }
    channels_.consumed(channel_, data.size);
    flush();
}

void Tunnel::flush()
{
    if (flushing_ || closed_)
        return;  // a handler that sends runs inside drain(): the loop below takes its output too
    flushing_ = true;
    for (;;) {
        const Bytes output = transport_.output();
        if (!output.size)
            break;
        const std::size_t taken = channels_.write(channel_, output.data, output.size);
        if (taken == 0)
            break;  // a Writable event of the channel or of the outer transport calls flush() again
        transport_.consumeOutput(taken);
        drain();  // Writable, when a send had no space before
    }
    flushing_ = false;
    if (transport_.ended() && !transport_.output().size)
        closed_ = channels_.close(channel_);  // the last bytes, an SSH_MSG_DISCONNECT as a rule, are out
}

void Tunnel::resume()
{
    drain();
    flush();
}

void Tunnel::lost(std::string_view text)
{
    if (lost_)
        return;
    lost_ = true;
    if (transport_.ended())
        return;
    Event event;
    event.type = Event::Type::Failed;
    event.text = text;
    event.code = std::uint32_t(Disconnect::ConnectionLost);
    handler_(event);
}

}  // namespace sshx
