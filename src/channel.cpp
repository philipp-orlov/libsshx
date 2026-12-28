// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

#include "sshx/channel.hpp"

#include <cstring>

namespace sshx {

namespace {

/// The largest data packet that the server can send to the client, as OpenSSH has it.
constexpr std::uint32_t kMaxDataPacket = 32 * 1024;
constexpr std::uint32_t kMaxChannels = 64;
constexpr unsigned kMaxPendingRequests = 16;
constexpr unsigned kMaxPendingRefusals = 16;
constexpr unsigned kMaxForwards = 16;
constexpr std::size_t kScratch = 4096;

}  // namespace

struct Channels::Channel
{
    enum class Stage : std::uint8_t
    {
        Free,
        Opening,   ///< CHANNEL_OPEN is out
        Incoming,  ///< the server sent CHANNEL_OPEN; the owner decides
        Open,
    };
    Stage stage = Stage::Free;
    bool sentEof = false, sentClose = false, gotEof = false;
    bool owesClose = false;        ///< the server closed; our CHANNEL_CLOSE could not go out yet
    std::uint8_t owedAnswers = 0;   ///< how many CHANNEL_SUCCESS and CHANNEL_FAILURE could not go out yet
    std::uint32_t owedOk = 0;       ///< a bit for each of them, the oldest is bit 0: 1 for a success
    std::uint32_t remoteId = 0, remoteWindow = 0, remoteMaxPacket = 0;
    std::uint32_t localWindow = 0;  ///< how many bytes the server can still send
    std::uint32_t toAdjust = 0;     ///< consumed bytes that the server does not know of yet
    ChannelRequest pending[kMaxPendingRequests];  ///< requests that wait for their answer, oldest first
    std::uint8_t pendingCount = 0;
};

struct Channels::State
{
    Channel channels[kMaxChannels];
    std::uint8_t scratch[kScratch];
    // Answers to the server that could not go out yet.
    std::uint32_t refusedOpens[kMaxPendingRefusals];  ///< the channel numbers of the server for CHANNEL_OPEN_FAILURE
    std::uint8_t refusedReasons[kMaxPendingRefusals];
    unsigned refusedOpenCount = 0;
    struct GlobalAnswer
    {
        bool ok = false;
        std::uint32_t port = 0;  ///< goes with the answer when it is not 0
    };
    GlobalAnswer owedGlobal[kMaxPendingRefusals];  ///< answers to global requests, oldest first
    unsigned owedGlobalCount = 0;
    ChannelRequest globalPending[kMaxPendingRequests];  ///< our global requests that wait for their answer, oldest first
    unsigned globalCount = 0;
    // The ports that the server listens on for the client, in the sequence of the requests.
    struct Forward
    {
        std::uint32_t port = 0;
        bool active = false;  ///< the server confirmed the request
    };
    Forward forwards[kMaxForwards];
    unsigned forwardCount = 0;
    bool agentForward = false;  ///< the server accepted auth-agent-req@openssh.com
};

Channels::Channels(Transport& transport, const ChannelConfig& config) : transport_(transport), config_(config), state_(new State)
{
    if (config_.maxChannels < 1)
        config_.maxChannels = 1;
    if (config_.maxChannels > kMaxChannels)
        config_.maxChannels = kMaxChannels;
    if (config_.window < kMaxDataPacket)
        config_.window = kMaxDataPacket;
}

Channels::~Channels() = default;

bool Channels::handles(Bytes payload) noexcept { return payload.size && payload.data[0] >= 80 && payload.data[0] <= 127; }

Channels::Channel* Channels::find(std::uint32_t channel, bool open) const noexcept
{
    if (channel >= config_.maxChannels)
        return nullptr;
    Channel& found = state_->channels[channel];
    if (found.stage == Channel::Stage::Free || (open && found.stage != Channel::Stage::Open))
        return nullptr;
    return &found;
}

void Channels::release(Channel& channel) noexcept { channel = Channel(); }

ChannelEvent Channels::bad(std::string_view text) noexcept
{
    transport_.disconnect(Disconnect::ProtocolError, text);
    ChannelEvent event;
    event.type = ChannelEvent::Type::Failed;
    event.text = text;
    return event;
}

/// Sends a message of the type and one or two numbers.
bool Channels::sendSmall(std::uint8_t type, std::uint32_t first, std::uint32_t second, int fields) noexcept
{
    std::uint8_t buffer[16];
    Writer writer(buffer, sizeof buffer);
    writer.byte(type);
    if (fields > 0)
        writer.u32(first);
    if (fields > 1)
        writer.u32(second);
    return transport_.send(writer.bytes());
}

void Channels::flush() noexcept
{
    State& state = *state_;
    while (state.refusedOpenCount) {
        std::uint8_t buffer[32];
        Writer writer(buffer, sizeof buffer);
        writer.byte(kMsgChannelOpenFailure);
        writer.u32(state.refusedOpens[0]);
        writer.u32(state.refusedReasons[0]);
        writer.string("");
        writer.string("");
        if (!transport_.send(writer.bytes()))
            return;
        --state.refusedOpenCount;
        std::memmove(state.refusedOpens, state.refusedOpens + 1, state.refusedOpenCount * sizeof state.refusedOpens[0]);
        std::memmove(state.refusedReasons, state.refusedReasons + 1, state.refusedOpenCount);
    }
    while (state.owedGlobalCount) {
        const State::GlobalAnswer& answer = state.owedGlobal[0];
        if (!sendSmall(answer.ok ? kMsgRequestSuccess : kMsgRequestFailure, answer.port, 0, answer.port ? 1 : 0))
            return;
        --state.owedGlobalCount;
        std::memmove(state.owedGlobal, state.owedGlobal + 1, state.owedGlobalCount * sizeof state.owedGlobal[0]);
    }
    for (std::uint32_t id = 0; id < config_.maxChannels; ++id) {
        Channel& channel = state.channels[id];
        if (channel.stage != Channel::Stage::Open)
            continue;
        while (channel.owedAnswers && !channel.sentClose) {
            if (!sendSmall(channel.owedOk & 1 ? kMsgChannelSuccess : kMsgChannelFailure, channel.remoteId, 0, 1))
                return;
            --channel.owedAnswers;
            channel.owedOk >>= 1;
        }
        if (channel.owesClose) {
            if (!channel.sentClose && !sendSmall(kMsgChannelClose, channel.remoteId, 0, 1))
                return;
            release(channel);  // the two sides closed: the number is free
            continue;
        }
        // Open the window again when the owner used half of it: few packets, and the server never waits long.
        if (channel.toAdjust >= config_.window / 2 && !channel.sentClose) {
            if (!sendSmall(kMsgChannelWindowAdjust, channel.remoteId, channel.toAdjust, 2))
                return;
            channel.localWindow += channel.toAdjust;
            channel.toAdjust = 0;
        }
    }
}

ChannelEvent Channels::handle(Bytes payload) noexcept
{
    ChannelEvent event;
    if (!handles(payload))
        return event;
    State& state = *state_;
    Reader reader(payload.data + 1, payload.size - 1);
    const std::uint8_t type = payload.data[0];

    // ---- messages with no channel
    if (type == kMsgGlobalRequest) {
        return handleGlobal(reader);
    }
    if (type == kMsgRequestSuccess || type == kMsgRequestFailure) {
        if (state.globalCount == 0)
            return bad("an answer to no global request");
        event.request = state.globalPending[0];
        --state.globalCount;
        std::memmove(state.globalPending, state.globalPending + 1, state.globalCount * sizeof state.globalPending[0]);
        event.type = type == kMsgRequestSuccess ? ChannelEvent::Type::RequestOk : ChannelEvent::Type::RequestFailed;
        if (event.request == ChannelRequest::Forward) {
            // The answer is for the oldest port that has no answer.
            unsigned at = 0;
            while (at < state.forwardCount && state.forwards[at].active)
                ++at;
            if (at == state.forwardCount)
                return bad("an answer to no global request");
            State::Forward& forward = state.forwards[at];
            if (type == kMsgRequestSuccess) {
                if (forward.port == 0) {
                    forward.port = reader.u32();  // the port that the server selected
                    if (!reader.ok() || forward.port == 0 || forward.port > 65535)
                        return bad("bad answer to tcpip-forward");
                }
                forward.active = true;
                event.code = forward.port;
            } else {
                event.code = forward.port;
                --state.forwardCount;
                std::memmove(&forward, &forward + 1, (state.forwardCount - at) * sizeof forward);
            }
        }
        return event;
    }
    if (type == kMsgChannelOpen) {
        const Bytes kind = reader.string();
        const std::uint32_t sender = reader.u32();
        const std::uint32_t window = reader.u32();
        const std::uint32_t maxPacket = reader.u32();
        if (!reader.ok())
            return bad("bad CHANNEL_OPEN");
        // The server can open only a channel that the client asked for: a port of requestForward(), or the agent.
        bool permitted = false;
        if (kind.equals("forwarded-tcpip")) {
            event.text = reader.string().text();  // the address and the port that the server listens on
            event.code = reader.u32();
            reader.string();  // where the connection came from
            reader.u32();
            if (!reader.done())
                return bad("bad CHANNEL_OPEN");
            event.request = ChannelRequest::Forward;
            for (unsigned i = 0; i < state.forwardCount; ++i)
                permitted = permitted || (state.forwards[i].active && state.forwards[i].port == event.code);
        } else if (kind.equals("auth-agent@openssh.com")) {
            event.request = ChannelRequest::Agent;
            permitted = state.agentForward;
        } else if (config_.server && kind.equals("session")) {
            event.request = ChannelRequest::Session;
            permitted = true;
        } else if (config_.server && kind.equals("direct-tcpip")) {
            event.text = reader.string().text();
            event.code = reader.u32();
            reader.string();  // where the connection came from
            reader.u32();
            if (!reader.done())
                return bad("bad CHANNEL_OPEN");
            event.request = ChannelRequest::Direct;
            permitted = true;
        }
        std::uint8_t reason = 1;  // SSH_OPEN_ADMINISTRATIVELY_PROHIBITED
        if (permitted && maxPacket != 0) {
            for (std::uint32_t id = 0; id < config_.maxChannels; ++id) {
                Channel& channel = state.channels[id];
                if (channel.stage != Channel::Stage::Free)
                    continue;
                channel.stage = Channel::Stage::Incoming;
                channel.remoteId = sender;
                channel.remoteWindow = window;
                channel.remoteMaxPacket = maxPacket;
                event.type = ChannelEvent::Type::Incoming;
                event.channel = id;
                return event;
            }
            reason = 4;  // SSH_OPEN_RESOURCE_SHORTAGE
        }
        event = ChannelEvent();
        if (state.refusedOpenCount >= kMaxPendingRefusals)
            return bad("too many channels of the server");
        state.refusedReasons[state.refusedOpenCount] = reason;
        state.refusedOpens[state.refusedOpenCount++] = sender;
        flush();
        return event;
    }
    if (type < kMsgChannelOpenConfirmation || type > kMsgChannelFailure) {
        // RFC 4253, section 11.4: answer a message that the client does not know.
        sendSmall(kMsgUnimplemented, transport_.lastSequence(), 0, 1);
        return event;
    }

    // ---- messages of one channel
    const std::uint32_t id = reader.u32();
    Channel* found = reader.ok() ? find(id, false) : nullptr;
    if (!found)
        return bad("a message for a channel that is not there");
    Channel& channel = *found;
    event.channel = id;
    if (channel.stage == Channel::Stage::Incoming)
        return bad("a message for a channel that the client did not confirm");
    const bool opening = channel.stage == Channel::Stage::Opening;
    if (opening != (type == kMsgChannelOpenConfirmation || type == kMsgChannelOpenFailure))
        return bad("a channel message that does not fit the state of the channel");
    if (channel.owesClose)
        return bad("a message for a channel that the server closed");

    switch (type) {
        case kMsgChannelOpenConfirmation: {
            channel.remoteId = reader.u32();
            channel.remoteWindow = reader.u32();
            channel.remoteMaxPacket = reader.u32();
            if (!reader.ok() || channel.remoteMaxPacket == 0)
                return bad("bad CHANNEL_OPEN_CONFIRMATION");
            channel.stage = Channel::Stage::Open;
            event.type = ChannelEvent::Type::Opened;
            return event;
        }
        case kMsgChannelOpenFailure: {
            event.code = reader.u32();
            event.text = reader.string().text();
            reader.string();  // the language tag
            if (!reader.done())
                return bad("bad CHANNEL_OPEN_FAILURE");
            release(channel);
            event.type = ChannelEvent::Type::OpenFailed;
            return event;
        }
        case kMsgChannelWindowAdjust: {
            const std::uint32_t more = reader.u32();
            if (!reader.done() || more > 0xffffffffu - channel.remoteWindow)
                return bad("bad CHANNEL_WINDOW_ADJUST");
            channel.remoteWindow += more;
            event.type = ChannelEvent::Type::Writable;
            return event;
        }
        case kMsgChannelData:
        case kMsgChannelExtendedData: {
            if (type == kMsgChannelExtendedData)
                event.code = reader.u32();
            const Bytes data = reader.string();
            if (!reader.done() || channel.gotEof)
                return bad("bad CHANNEL_DATA");
            if (data.size > channel.localWindow || data.size > kMaxDataPacket)
                return bad("the server sent more data than the window of the channel permits");
            channel.localWindow -= std::uint32_t(data.size);
            if (channel.sentClose) {
                // The owner closed the channel: nobody reads this data.
                channel.toAdjust += std::uint32_t(data.size);
                return event;
            }
            event.type = type == kMsgChannelData ? ChannelEvent::Type::Data : ChannelEvent::Type::ExtendedData;
            event.data = data;
            return event;
        }
        case kMsgChannelEof:
            if (!reader.done() || channel.gotEof)
                return bad("bad CHANNEL_EOF");
            channel.gotEof = true;
            event.type = ChannelEvent::Type::Eof;
            return event;
        case kMsgChannelClose:
            if (!reader.done())
                return bad("bad CHANNEL_CLOSE");
            channel.owesClose = true;
            flush();  // answers with CHANNEL_CLOSE and frees the number, now or when the transport can send
            event.type = ChannelEvent::Type::Closed;
            return event;
        case kMsgChannelRequest: {
            const Bytes name = reader.string();
            const bool wantReply = reader.boolean();
            if (!reader.ok())
                return bad("bad CHANNEL_REQUEST");
            if (config_.server)
                return handleRequest(id, name.text(), wantReply, reader);
            if (name.equals("exit-status")) {
                event.code = reader.u32();
                if (!reader.done())
                    return bad("bad exit-status");
                event.type = ChannelEvent::Type::ExitStatus;
            } else if (name.equals("exit-signal")) {
                event.text = reader.string().text();
                reader.boolean();  // core dumped
                reader.string();   // the message
                reader.string();   // the language tag
                if (!reader.done())
                    return bad("bad exit-signal");
                event.type = ChannelEvent::Type::ExitSignal;
            }
            if (wantReply) {
                // The client accepts no request of the server that wants an answer.
                if (channel.owedAnswers >= kMaxPendingRefusals)
                    return bad("too many channel requests");
                answerRequest(id, false);
            }
            return event;
        }
        default: {  // kMsgChannelSuccess, kMsgChannelFailure
            if (!reader.done() || channel.pendingCount == 0)
                return bad("an answer to no channel request");
            event.request = channel.pending[0];
            --channel.pendingCount;
            std::memmove(channel.pending, channel.pending + 1, channel.pendingCount * sizeof channel.pending[0]);
            event.type = type == kMsgChannelSuccess ? ChannelEvent::Type::RequestOk : ChannelEvent::Type::RequestFailed;
            if (event.request == ChannelRequest::Agent && type == kMsgChannelSuccess)
                state.agentForward = true;
            return event;
        }
    }
}

/// A request with no channel. A client has none of a server that it accepts.
ChannelEvent Channels::handleGlobal(Reader& reader) noexcept
{
    ChannelEvent event;
    const Bytes name = reader.string();
    const bool wantReply = reader.boolean();
    if (!reader.ok())
        return bad("bad GLOBAL_REQUEST");
    if (wantReply && state_->owedGlobalCount >= kMaxPendingRefusals)
        return bad("too many global requests");
    if (config_.server) {
        const bool cancel = name.equals("cancel-tcpip-forward");
        event.type = ChannelEvent::Type::Asked;
        event.global = true;
        event.wantsAnswer = wantReply;
        event.request = ChannelRequest::Other;
        event.text = name.text();
        if (cancel || name.equals("tcpip-forward")) {
            event.request = cancel ? ChannelRequest::CancelForward : ChannelRequest::Forward;
            event.text = reader.string().text();
            event.code = reader.u32();
            if (!reader.done() || event.code > 65535)
                return bad("bad tcpip-forward");
        } else if (name.equals("keepalive@openssh.com")) {
            event.request = ChannelRequest::Keepalive;
        }
        return event;
    }
    if (wantReply)
        answerGlobal(false);
    return event;
}

/// A request of the client on its channel.
ChannelEvent Channels::handleRequest(std::uint32_t id, std::string_view name, bool wantReply, Reader& reader) noexcept
{
    ChannelEvent event;
    event.channel = id;
    if (state_->channels[id].sentClose)
        return event;  // it crossed our CHANNEL_CLOSE: nothing may follow that, not even an answer
    if (wantReply && state_->channels[id].owedAnswers >= kMaxPendingRefusals)
        return bad("too many channel requests");
    event.type = ChannelEvent::Type::Asked;
    event.wantsAnswer = wantReply;
    const auto size = [&] {
        event.pty.columns = reader.u32();
        event.pty.rows = reader.u32();
        event.pty.widthPixels = reader.u32();
        event.pty.heightPixels = reader.u32();
    };
    if (name == "pty-req") {
        event.request = ChannelRequest::Pty;
        event.text = reader.string().text();
        size();
        event.data = reader.string();
    } else if (name == "window-change") {
        event.request = ChannelRequest::WindowChange;
        size();
    } else if (name == "env") {
        event.request = ChannelRequest::Env;
        event.text = reader.string().text();
        event.data = reader.string();
    } else if (name == "shell") {
        event.request = ChannelRequest::Shell;
    } else if (name == "exec" || name == "subsystem") {
        event.request = name == "exec" ? ChannelRequest::Exec : ChannelRequest::Subsystem;
        event.data = reader.string();
        event.text = event.data.text();
    } else if (name == "signal") {
        event.request = ChannelRequest::Signal;
        event.text = reader.string().text();
    } else if (name == "auth-agent-req@openssh.com") {
        event.request = ChannelRequest::Agent;
    } else {
        event.request = ChannelRequest::Other;
        event.text = name;
        return event;
    }
    if (!reader.done())
        return bad("bad CHANNEL_REQUEST");
    return event;
}

void Channels::answerRequest(std::uint32_t id, bool ok) noexcept
{
    Channel* channel = find(id, true);
    if (!channel || channel->sentClose || channel->owedAnswers >= kMaxPendingRefusals)
        return;
    channel->owedOk |= std::uint32_t(ok) << channel->owedAnswers++;
    flush();
}

void Channels::answerGlobal(bool ok, std::uint32_t port) noexcept
{
    State& state = *state_;
    if (state.owedGlobalCount >= kMaxPendingRefusals)
        return;
    state.owedGlobal[state.owedGlobalCount++] = {ok, ok ? port : 0};
    flush();
}

bool Channels::exitStatus(std::uint32_t channel, std::uint32_t code) noexcept
{
    std::uint8_t fields[4];
    Writer writer(fields, sizeof fields);
    writer.u32(code);
    return request(channel, "exit-status", false, ChannelRequest::Other, writer.bytes());
}

bool Channels::exitSignal(std::uint32_t channel, std::string_view name, bool coreDumped) noexcept
{
    std::uint8_t fields[64];
    Writer writer(fields, sizeof fields);
    writer.string(name);
    writer.boolean(coreDumped);
    writer.string("");  // the message
    writer.string("");  // the language tag
    return writer.ok() && request(channel, "exit-signal", false, ChannelRequest::Other, writer.bytes());
}

int Channels::openForwarded(std::string_view address, std::uint16_t port, std::string_view originHost, std::uint16_t originPort) noexcept
{
    Writer writer(state_->scratch, kScratch);
    writer.string(address);
    writer.u32(port);
    writer.string(originHost);
    writer.u32(originPort);
    return writer.ok() ? open("forwarded-tcpip", writer.bytes()) : -1;
}

int Channels::openAgent() noexcept { return open("auth-agent@openssh.com", {}); }

int Channels::open(std::string_view type, Bytes fields) noexcept
{
    State& state = *state_;
    for (std::uint32_t id = 0; id < config_.maxChannels; ++id) {
        Channel& channel = state.channels[id];
        if (channel.stage != Channel::Stage::Free)
            continue;
        std::uint8_t buffer[40];
        Writer writer(buffer, sizeof buffer);
        writer.byte(kMsgChannelOpen);
        writer.string(type);
        writer.u32(id);
        writer.u32(config_.window);
        writer.u32(kMaxDataPacket);
        if (!writer.ok() || !transport_.send(writer.bytes(), fields))
            return -1;
        channel.stage = Channel::Stage::Opening;
        channel.localWindow = config_.window;
        return int(id);
    }
    return -1;
}

int Channels::openSession() noexcept { return open("session", {}); }

int Channels::openDirect(std::string_view host, std::uint16_t port, std::string_view originHost, std::uint16_t originPort) noexcept
{
    Writer writer(state_->scratch, kScratch);
    writer.string(host);
    writer.u32(port);
    writer.string(originHost);
    writer.u32(originPort);
    return writer.ok() ? open("direct-tcpip", writer.bytes()) : -1;
}

bool Channels::requestForward(std::string_view bindAddress, std::uint16_t port) noexcept
{
    State& state = *state_;
    if (state.forwardCount >= kMaxForwards || state.globalCount >= kMaxPendingRequests)
        return false;
    Writer writer(state.scratch, kScratch);
    writer.byte(kMsgGlobalRequest);
    writer.string("tcpip-forward");
    writer.boolean(true);
    writer.string(bindAddress);
    writer.u32(port);
    if (!writer.ok() || !transport_.send(writer.bytes()))
        return false;
    state.globalPending[state.globalCount++] = ChannelRequest::Forward;
    state.forwards[state.forwardCount].port = port;
    state.forwards[state.forwardCount++].active = false;
    return true;
}

bool Channels::cancelForward(std::string_view bindAddress, std::uint16_t port) noexcept
{
    State& state = *state_;
    unsigned at = 0;
    while (at < state.forwardCount && !(state.forwards[at].active && state.forwards[at].port == port))
        ++at;
    if (at == state.forwardCount || state.globalCount >= kMaxPendingRequests)
        return false;
    Writer writer(state.scratch, kScratch);
    writer.byte(kMsgGlobalRequest);
    writer.string("cancel-tcpip-forward");
    writer.boolean(true);
    writer.string(bindAddress);
    writer.u32(port);
    if (!writer.ok() || !transport_.send(writer.bytes()))
        return false;
    state.globalPending[state.globalCount++] = ChannelRequest::CancelForward;
    --state.forwardCount;
    std::memmove(state.forwards + at, state.forwards + at + 1, (state.forwardCount - at) * sizeof state.forwards[0]);
    return true;
}

bool Channels::requestAgent(std::uint32_t channel) noexcept
{
    return request(channel, "auth-agent-req@openssh.com", true, ChannelRequest::Agent, {});
}

bool Channels::accept(std::uint32_t id) noexcept
{
    if (id >= config_.maxChannels || state_->channels[id].stage != Channel::Stage::Incoming)
        return false;
    Channel& channel = state_->channels[id];
    std::uint8_t buffer[20];
    Writer writer(buffer, sizeof buffer);
    writer.byte(kMsgChannelOpenConfirmation);
    writer.u32(channel.remoteId);
    writer.u32(id);
    writer.u32(config_.window);
    writer.u32(kMaxDataPacket);
    if (!transport_.send(writer.bytes()))
        return false;
    channel.stage = Channel::Stage::Open;
    channel.localWindow = config_.window;
    return true;
}

bool Channels::refuse(std::uint32_t id) noexcept
{
    State& state = *state_;
    if (id >= config_.maxChannels || state.channels[id].stage != Channel::Stage::Incoming ||
        state.refusedOpenCount >= kMaxPendingRefusals)
        return false;
    state.refusedReasons[state.refusedOpenCount] = 2;  // SSH_OPEN_CONNECT_FAILED
    state.refusedOpens[state.refusedOpenCount++] = state.channels[id].remoteId;
    release(state.channels[id]);
    flush();
    return true;
}

bool Channels::request(std::uint32_t id, std::string_view type, bool wantReply, ChannelRequest kind, Bytes fields) noexcept
{
    Channel* channel = find(id, true);
    if (!channel || channel->sentClose || (wantReply && channel->pendingCount >= kMaxPendingRequests))
        return false;
    std::uint8_t head[64];
    Writer writer(head, sizeof head);
    writer.byte(kMsgChannelRequest);
    writer.u32(channel->remoteId);
    writer.string(type);
    writer.boolean(wantReply);
    if (!writer.ok() || !transport_.send(writer.bytes(), fields))
        return false;
    if (wantReply)
        channel->pending[channel->pendingCount++] = kind;
    return true;
}

bool Channels::requestPty(std::uint32_t channel, std::string_view term, std::uint32_t columns, std::uint32_t rows,
                          std::uint32_t widthPixels, std::uint32_t heightPixels) noexcept
{
    Writer writer(state_->scratch, kScratch);
    writer.string(term);
    writer.u32(columns);
    writer.u32(rows);
    writer.u32(widthPixels);
    writer.u32(heightPixels);
    // The terminal modes (RFC 4254, section 8): IUTF8 on, so the line editor of the server removes a whole character.
    const std::uint8_t modes[] = {42, 0, 0, 0, 1, 0};
    writer.string(modes, sizeof modes);
    return writer.ok() && request(channel, "pty-req", true, ChannelRequest::Pty, writer.bytes());
}

bool Channels::requestEnv(std::uint32_t channel, std::string_view name, std::string_view value) noexcept
{
    Writer writer(state_->scratch, kScratch);
    writer.string(name);
    writer.string(value);
    return writer.ok() && request(channel, "env", true, ChannelRequest::Env, writer.bytes());
}

bool Channels::requestShell(std::uint32_t channel) noexcept { return request(channel, "shell", true, ChannelRequest::Shell, {}); }

bool Channels::requestExec(std::uint32_t channel, std::string_view command) noexcept
{
    if (command.size() > kMaxSendPayload - 256)
        return false;
    std::uint8_t length[4];
    Writer writer(length, sizeof length);
    writer.u32(std::uint32_t(command.size()));
    // The head has the length; the command goes as the body. A long command so needs no copy.
    Channel* found = find(channel, true);
    if (!found || found->sentClose || found->pendingCount >= kMaxPendingRequests)
        return false;
    std::uint8_t head[64];
    Writer headWriter(head, sizeof head);
    headWriter.byte(kMsgChannelRequest);
    headWriter.u32(found->remoteId);
    headWriter.string("exec");
    headWriter.boolean(true);
    headWriter.raw(length, sizeof length);
    if (!transport_.send(headWriter.bytes(), bytesOf(command)))
        return false;
    found->pending[found->pendingCount++] = ChannelRequest::Exec;
    return true;
}

bool Channels::requestSubsystem(std::uint32_t channel, std::string_view name) noexcept
{
    Writer writer(state_->scratch, kScratch);
    writer.string(name);
    return writer.ok() && request(channel, "subsystem", true, ChannelRequest::Subsystem, writer.bytes());
}

bool Channels::windowChange(std::uint32_t channel, std::uint32_t columns, std::uint32_t rows, std::uint32_t widthPixels,
                            std::uint32_t heightPixels) noexcept
{
    std::uint8_t fields[16];
    Writer writer(fields, sizeof fields);
    writer.u32(columns);
    writer.u32(rows);
    writer.u32(widthPixels);
    writer.u32(heightPixels);
    return request(channel, "window-change", false, ChannelRequest::Pty, writer.bytes());
}

bool Channels::signal(std::uint32_t channel, std::string_view name) noexcept
{
    std::uint8_t fields[36];
    Writer writer(fields, sizeof fields);
    writer.string(name);
    return writer.ok() && request(channel, "signal", false, ChannelRequest::Pty, writer.bytes());
}

std::size_t Channels::writable(std::uint32_t id) const noexcept
{
    const Channel* channel = find(id, true);
    return channel && !channel->sentEof && !channel->sentClose ? channel->remoteWindow : 0;
}

std::size_t Channels::write(std::uint32_t id, const void* data, std::size_t size) noexcept { return send(id, data, size, false); }

std::size_t Channels::writeError(std::uint32_t id, const void* data, std::size_t size) noexcept { return send(id, data, size, true); }

std::size_t Channels::send(std::uint32_t id, const void* data, std::size_t size, bool error) noexcept
{
    Channel* channel = find(id, true);
    if (!channel || channel->sentEof || channel->sentClose)
        return 0;
    const auto* bytes = static_cast<const std::uint8_t*>(data);
    std::size_t done = 0;
    while (done < size && channel->remoteWindow) {
        std::size_t count = size - done;
        if (count > channel->remoteWindow)
            count = channel->remoteWindow;
        if (count > channel->remoteMaxPacket)
            count = channel->remoteMaxPacket;
        if (count > kMaxDataPacket)
            count = kMaxDataPacket;
        std::uint8_t head[13];
        Writer writer(head, sizeof head);
        writer.byte(error ? kMsgChannelExtendedData : kMsgChannelData);
        writer.u32(channel->remoteId);
        if (error)
            writer.u32(1);  // SSH_EXTENDED_DATA_STDERR
        writer.u32(std::uint32_t(count));
        if (!transport_.send(writer.bytes(), {bytes + done, count}))
            break;
        channel->remoteWindow -= std::uint32_t(count);
        done += count;
    }
    return done;
}

void Channels::consumed(std::uint32_t id, std::size_t size) noexcept
{
    Channel* channel = find(id, true);
    if (!channel || channel->owesClose)
        return;
    // Never more than the server sent: the window does not grow past its first size.
    const std::uint32_t outstanding = config_.window - channel->localWindow - channel->toAdjust;
    channel->toAdjust += size < outstanding ? std::uint32_t(size) : outstanding;
    flush();
}

bool Channels::eof(std::uint32_t id) noexcept
{
    Channel* channel = find(id, true);
    if (!channel || channel->sentEof || channel->sentClose || !sendSmall(kMsgChannelEof, channel->remoteId, 0, 1))
        return false;
    channel->sentEof = true;
    return true;
}

bool Channels::close(std::uint32_t id) noexcept
{
    Channel* channel = find(id, true);
    if (!channel || channel->sentClose || channel->owesClose || !sendSmall(kMsgChannelClose, channel->remoteId, 0, 1))
        return false;
    channel->sentClose = true;
    channel->owedAnswers = 0;
    channel->owedOk = 0;
    return true;
}

bool Channels::keepalive() noexcept
{
    std::uint8_t buffer[40];
    Writer writer(buffer, sizeof buffer);
    writer.byte(kMsgGlobalRequest);
    writer.string("keepalive@openssh.com");
    writer.boolean(true);
    if (state_->globalCount >= kMaxPendingRequests || !transport_.send(writer.bytes()))
        return false;
    state_->globalPending[state_->globalCount++] = ChannelRequest::Keepalive;
    return true;
}

bool Channels::isOpen(std::uint32_t channel) const noexcept
{
    const Channel* found = find(channel, true);
    return found && !found->owesClose;
}

}  // namespace sshx
