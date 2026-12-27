// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// The channels of a connection (RFC 4254): session channels with a terminal, a shell, a command or a subsystem,
// channels to a TCP port that the server connects to (direct-tcpip), channels of a port that the server listens on
// (tcpip-forward), channels to the agent of the user, and the flow control of each channel. Like the transport, this layer does no I/O and keeps no data: it sends through
// the transport, and the owner gives it the packets of the transport.
//
//   sshx::Channels channels(transport);
//   after AuthEvent::Type::Success:   id = channels.openSession();
//   for each Event::Type::Packet with Channels::handles(event.data):   handle the ChannelEvent
//   for each Event::Type::Writable of the transport:   channels.flush(), then write again what did not go out
//
// The side of a server is here too, with ChannelConfig::server: the client opens the channels (Incoming), and each of
// its requests is an Asked event, which the owner answers with answerRequest() or answerGlobal().
//
// Flow control. The server sends no more than the window of a channel. The owner calls consumed() when it has
// used received bytes; only then the window opens again. An owner that is slow so holds the server back, and the
// client keeps no more than one window of data. In the other direction write() takes only what the window of the
// server permits and tells how much that was.
#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string_view>

#include "sshx/transport.hpp"

namespace sshx {

enum ChannelMessage : std::uint8_t
{
    kMsgGlobalRequest = 80,
    kMsgRequestSuccess = 81,
    kMsgRequestFailure = 82,
    kMsgChannelOpen = 90,
    kMsgChannelOpenConfirmation = 91,
    kMsgChannelOpenFailure = 92,
    kMsgChannelWindowAdjust = 93,
    kMsgChannelData = 94,
    kMsgChannelExtendedData = 95,
    kMsgChannelEof = 96,
    kMsgChannelClose = 97,
    kMsgChannelRequest = 98,
    kMsgChannelSuccess = 99,
    kMsgChannelFailure = 100,
};

/// What a RequestOk or RequestFailed event answers.
enum class ChannelRequest : std::uint8_t
{
    Pty,
    Env,
    Shell,
    Exec,
    Subsystem,
    Keepalive,  ///< the answer to keepalive(): RequestOk and RequestFailed both show that the server is there
    Agent,          ///< requestAgent(); also the kind of an Incoming channel to the agent
    Forward,        ///< requestForward(): `code` is the port. Also the kind of an Incoming channel of that port.
    CancelForward,  ///< cancelForward()
    // ---- a server only
    Session,       ///< an Incoming channel for a program
    Direct,        ///< an Incoming channel to `text` and `code`: a host and a port to connect to
    WindowChange,  ///< Asked, wants no answer: `pty` has the new size
    Signal,        ///< Asked, wants no answer: `text` is the signal, "TERM" for example
    Other,         ///< Asked: a request that the library does not know, with its name in `text`
};

struct ChannelEvent
{
    enum class Type
    {
        None,           ///< the packet needs no decision
        Opened,         ///< the server confirmed the channel
        OpenFailed,     ///< `code` and `text`: the reason. The channel number is free again.
        Data,           ///< `data`: output of the program. Call consumed() when it is used.
        ExtendedData,   ///< `data` with `code` 1: the error output of the program. Call consumed() too.
        Eof,            ///< the server sends no more data on the channel
        Closed,         ///< the channel is closed. Its number is free again.
        RequestOk,      ///< `request` tells which request the server accepted
        RequestFailed,  ///< `request` tells which request the server refused
        ExitStatus,     ///< `code`: the exit code of the program
        ExitSignal,     ///< `text`: the signal that ended the program, "TERM" for example
        Writable,       ///< the server opened its window: write() takes bytes again
        Incoming,       ///< the server opened a channel: `request` is Forward (`text` and `code`: the address and the
                        ///< port that the server listens on) or Agent. Call accept() or refuse().
        Asked,          ///< a server: the client asks for `request` on `channel`, or (Forward, CancelForward, Keepalive and
                        ///< Other with `global`) with no channel. Pty: `text` is TERM, and `pty`. Env: `text` is the
                        ///< name, `data` the value. Exec, Subsystem: `data` and `text`. Forward: `text` and `code`.
        Failed,         ///< a bad packet: `text`. The transport is disconnected.
    };
    Type type = Type::None;
    std::uint32_t channel = 0;
    ChannelRequest request = ChannelRequest::Pty;
    Bytes data;             ///< valid until the next call of the transport
    std::string_view text;  ///< valid until the next call of the transport
    std::uint32_t code = 0;
    bool global = false;      ///< Asked: not on a channel. Answer with answerGlobal().
    bool wantsAnswer = false;  ///< Asked: answer with answerRequest() or answerGlobal() before the next call of handle()
    struct PtySize
    {
        std::uint32_t columns = 0, rows = 0, widthPixels = 0, heightPixels = 0;
    };
    PtySize pty;  ///< Pty and WindowChange. `data` then has the terminal modes (RFC 4254, section 8).
};

struct ChannelConfig
{
    /// How many bytes the server can send on one channel before the owner calls consumed().
    std::uint32_t window = 2 * 1024 * 1024;
    /// How many channels can be open at one time: 1 to 64.
    std::uint32_t maxChannels = 16;
    /// The side of a server.
    bool server = false;
};

class Channels
{
public:
    /// The transport must live longer than this object.
    explicit Channels(Transport& transport, const ChannelConfig& config = {});
    ~Channels();
    Channels(const Channels&) = delete;
    Channels& operator=(const Channels&) = delete;

    /// Whether `payload` is a packet for this layer: a number from 80 to 127.
    static bool handles(Bytes payload) noexcept;
    ChannelEvent handle(Bytes payload) noexcept;
    /// Sends the answers that could not go out (during a key exchange, for example). Call it for each
    /// Event::Type::Writable of the transport.
    void flush() noexcept;

    // Each function below returns false (or -1, or 0 bytes) when it cannot send now: the transport cannot send (wait
    // for its Writable event), the channel is not open, or a limit is reached.

    /// Opens a session channel. Returns its number, or -1. The Opened or OpenFailed event follows.
    int openSession() noexcept;
    /// Opens a channel to `host`:`port`: the server connects there ("direct-tcpip", the -L of ssh, and ProxyJump).
    /// `originHost` and `originPort` tell the server where the connection came from. Returns the number, or -1.
    int openDirect(std::string_view host, std::uint16_t port, std::string_view originHost = "127.0.0.1",
                   std::uint16_t originPort = 0) noexcept;

    // ---- channels that the server opens
    /// Asks the server to listen on `bindAddress`:`port` ("tcpip-forward", the -R of ssh). A RequestOk event with
    /// the port, or a RequestFailed event, follows. For each connection to the port an Incoming event comes then.
    /// Port 0: the server selects the port. A maximum of 16 ports.
    bool requestForward(std::string_view bindAddress, std::uint16_t port) noexcept;
    /// Stops a listener that a RequestOk event confirmed. `port`: the port of that event.
    bool cancelForward(std::string_view bindAddress, std::uint16_t port) noexcept;
    /// Asks the server to give the programs of the session channel a way to the agent of the user
    /// ("auth-agent-req@openssh.com", the -A of ssh). After its RequestOk event, Incoming events with Agent can come.
    bool requestAgent(std::uint32_t channel) noexcept;
    /// Confirms an Incoming channel: it is open then. False when the transport cannot send now.
    bool accept(std::uint32_t channel) noexcept;
    /// Refuses an Incoming channel. Its number is free again.
    bool refuse(std::uint32_t channel) noexcept;

    // ---- the side of a server
    /// The answer to an Asked event of a channel. It goes out in its sequence, now or when the transport can send.
    void answerRequest(std::uint32_t channel, bool ok) noexcept;
    /// The answer to an Asked event with `global`. `port`: for a Forward with the port 0, the port that listens.
    void answerGlobal(bool ok, std::uint32_t port = 0) noexcept;
    /// Error output of the program. As write().
    std::size_t writeError(std::uint32_t channel, const void* data, std::size_t size) noexcept;
    /// How the program ended. Then call close(). False when the transport cannot send now.
    bool exitStatus(std::uint32_t channel, std::uint32_t code) noexcept;
    bool exitSignal(std::uint32_t channel, std::string_view name, bool coreDumped) noexcept;
    /// Opens a channel for a connection to a port of a Forward request. The number, or -1.
    int openForwarded(std::string_view address, std::uint16_t port, std::string_view originHost, std::uint16_t originPort) noexcept;
    /// Opens a channel to the agent of the client, after an Agent request.
    int openAgent() noexcept;

    // ---- requests on a session channel. For the first five a RequestOk or RequestFailed event follows.
    /// `term`: the value of TERM. The size is in characters, and in pixels (0: not known).
    bool requestPty(std::uint32_t channel, std::string_view term, std::uint32_t columns, std::uint32_t rows,
                    std::uint32_t widthPixels = 0, std::uint32_t heightPixels = 0) noexcept;
    bool requestEnv(std::uint32_t channel, std::string_view name, std::string_view value) noexcept;
    bool requestShell(std::uint32_t channel) noexcept;
    bool requestExec(std::uint32_t channel, std::string_view command) noexcept;
    bool requestSubsystem(std::uint32_t channel, std::string_view name) noexcept;
    bool windowChange(std::uint32_t channel, std::uint32_t columns, std::uint32_t rows, std::uint32_t widthPixels = 0,
                      std::uint32_t heightPixels = 0) noexcept;
    /// `name`: the signal with no "SIG": "INT", "TERM", "HUP".
    bool signal(std::uint32_t channel, std::string_view name) noexcept;

    // ---- data
    /// Sends bytes to the program. Returns how many it took: less than `size` when the window of the server or the
    /// output of the transport is full. Send the other bytes after a Writable event of the channel or the transport.
    std::size_t write(std::uint32_t channel, const void* data, std::size_t size) noexcept;
    /// Tells that the owner used `size` bytes of Data or ExtendedData events.
    void consumed(std::uint32_t channel, std::size_t size) noexcept;
    /// No more data from the client: the program reads the end of its input.
    bool eof(std::uint32_t channel) noexcept;
    /// Closes the channel. The Closed event follows when the server closed its side.
    bool close(std::uint32_t channel) noexcept;

    /// Asks the server for an answer, to see that the connection lives. The answer is a RequestOk or RequestFailed
    /// event with ChannelRequest::Keepalive.
    bool keepalive() noexcept;

    /// How many bytes write() can take now on the channel.
    std::size_t writable(std::uint32_t channel) const noexcept;
    bool isOpen(std::uint32_t channel) const noexcept;

private:
    struct Channel;
    struct State;

    Channel* find(std::uint32_t channel, bool open) const noexcept;
    int open(std::string_view type, Bytes fields) noexcept;
    bool request(std::uint32_t channel, std::string_view type, bool wantReply, ChannelRequest kind, Bytes fields) noexcept;
    bool sendSmall(std::uint8_t type, std::uint32_t first, std::uint32_t second, int fields) noexcept;
    ChannelEvent handleGlobal(Reader& reader) noexcept;
    ChannelEvent handleRequest(std::uint32_t id, std::string_view name, bool wantReply, Reader& reader) noexcept;
    std::size_t send(std::uint32_t channel, const void* data, std::size_t size, bool error) noexcept;
    ChannelEvent bad(std::string_view text) noexcept;
    void release(Channel& channel) noexcept;

    Transport& transport_;
    ChannelConfig config_;
    std::unique_ptr<State> state_;
};

}  // namespace sshx
