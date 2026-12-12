// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// The connector: a Transport on a connected socket of a libnet loop. It reads the socket into the transport, gives
// the events to the owner, and writes the output of the transport. One connection belongs to one loop; each call
// and each callback is on the thread of that loop.
#pragma once

#include <functional>
#include <memory>

#include "net/io_loop.hpp"
#include "sshx/transport.hpp"

namespace sshx {

class NetTransport
{
public:
    /// Each event of the transport. The handler can call the transport (acceptHostKey, send, disconnect); the
    /// connector writes the output after the handler returns. After Disconnected and Failed the socket closes.
    using Handler = std::function<void(const Event&)>;

    /// `socket`: a connected, non-blocking socket (net::TcpConnect gives one). The connector owns it from here.
    NetTransport(net::IoLoop& loop, net::socket_t socket, Handler handler, const TransportConfig& config = {});
    /// Closes the socket. No handler runs after this.
    ~NetTransport();
    NetTransport(const NetTransport&) = delete;
    NetTransport& operator=(const NetTransport&) = delete;

    Transport& transport() noexcept;
    /// Writes the output of the transport. Call it after a send or a disconnect that is not inside the handler.
    void flush();

    struct State;

private:
    std::shared_ptr<State> state_;
};

}  // namespace sshx
