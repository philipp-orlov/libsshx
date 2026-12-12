// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

#include "sshx/net_transport.hpp"

#include <chrono>
#include <utility>

namespace sshx {

// The callbacks of the loop hold the state, so it lives until the last of them ran. `closed` stops them.
struct NetTransport::State : std::enable_shared_from_this<NetTransport::State>
{
    State(net::IoLoop& ioLoop, net::socket_t socket, Handler h, const TransportConfig& config)
        : loop(ioLoop), connection(std::make_shared<net::TcpConnection>(ioLoop, socket)), transport(config), handler(std::move(h))
    {}

    net::IoLoop& loop;
    std::shared_ptr<net::TcpConnection> connection;
    Transport transport;
    Handler handler;
    std::uint64_t rekeyTimer = 0;
    bool writing = false, closed = false;

    void close()
    {
        if (closed)
            return;
        closed = true;
        loop.cancelTimer(rekeyTimer);
        connection->close();
    }

    void drain()
    {
        while (!closed) {
            const Event event = transport.next();
            if (event.type == Event::Type::None)
                return;
            handler(event);
        }
    }

    void lost(std::string_view text)
    {
        if (closed)
            return;
        const bool tell = !transport.ended();
        close();
        if (tell) {
            Event event;
            event.type = Event::Type::Failed;
            event.text = text;
            event.code = std::uint32_t(Disconnect::ConnectionLost);
            handler(event);
        }
    }

    void read()
    {
        connection->asyncRead(nullptr, 0, [self = shared_from_this()](net::IoResult result) {
            if (self->closed)
                return;
            if (!result.ok || result.bytes == 0) {
                self->lost(result.ok ? "the server closed the connection" : "the read from the socket failed");
                return;
            }
            for (std::size_t at = 0; at < result.bytes && !self->closed;) {
                at += self->transport.receive(result.data + at, result.bytes - at);
                self->drain();
            }
            self->flush();
            if (!self->closed)
                self->read();
        });
    }

    void flush()
    {
        if (writing || closed)
            return;
        const Bytes output = transport.output();
        if (!output.size) {
            if (transport.ended())
                close();  // the last bytes, an SSH_MSG_DISCONNECT as a rule, are out
            return;
        }
        writing = true;
        connection->asyncWrite(output.data, output.size, [self = shared_from_this(), size = output.size](net::IoResult result) {
            self->writing = false;
            if (self->closed)
                return;
            if (!result.ok) {
                self->lost("the write to the socket failed");
                return;
            }
            self->transport.consumeOutput(size);
            self->drain();  // Writable, when a send had no space before
            self->flush();
        });
    }

    void armRekey()
    {
        rekeyTimer = loop.addTimer(std::chrono::hours(1), [self = shared_from_this()] {
            if (self->closed)
                return;
            self->transport.rekey();
            self->flush();
            self->armRekey();
        });
    }
};

NetTransport::NetTransport(net::IoLoop& loop, net::socket_t socket, Handler handler, const TransportConfig& config)
    : state_(std::make_shared<State>(loop, socket, std::move(handler), config))
{
    state_->armRekey();
    state_->flush();  // the version line and KEXINIT
    state_->read();
}

NetTransport::~NetTransport() { state_->close(); }

Transport& NetTransport::transport() noexcept { return state_->transport; }

void NetTransport::flush() { state_->flush(); }

void NetTransport::resume()
{
    const std::shared_ptr<State> state = state_;  // the handler can destroy this object
    state->drain();
    state->flush();
}

}  // namespace sshx
