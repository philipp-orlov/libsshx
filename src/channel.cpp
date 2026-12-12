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
constexpr std::size_t kScratch = 4096;

}  // namespace

struct Channels::Channel
{
    enum class Stage : std::uint8_t
    {
        Free,
        Opening,  ///< CHANNEL_OPEN is out
        Open,
    };
    Stage stage = Stage::Free;
    bool sentEof = false, sentClose = false, gotEof = false;
    bool owesClose = false;        ///< the server closed; our CHANNEL_CLOSE could not go out yet
    std::uint8_t owedFailures = 0;  ///< CHANNEL_FAILURE answers that could not go out yet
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
    unsigned refusedOpenCount = 0;
    unsigned owedRequestFailures = 0;  ///< REQUEST_FAILURE answers to global requests
    unsigned pendingKeepalives = 0;    ///< our global requests that wait for their answer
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
        writer.u32(1);  // SSH_OPEN_ADMINISTRATIVELY_PROHIBITED
        writer.string("");
        writer.string("");
        if (!transport_.send(writer.bytes()))
            return;
        --state.refusedOpenCount;
        std::memmove(state.refusedOpens, state.refusedOpens + 1, state.refusedOpenCount * sizeof state.refusedOpens[0]);
    }
    while (state.owedRequestFailures) {
        if (!sendSmall(kMsgRequestFailure, 0, 0, 0))
            return;
        --state.owedRequestFailures;
    }
    for (std::uint32_t id = 0; id < config_.maxChannels; ++id) {
        Channel& channel = state.channels[id];
        if (channel.stage != Channel::Stage::Open)
            continue;
        while (channel.owedFailures) {
            if (!sendSmall(kMsgChannelFailure, channel.remoteId, 0, 1))
                return;
            --channel.owedFailures;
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
        reader.string();  // the name: the client has no global request of a server that it accepts
        const bool wantReply = reader.boolean();
        if (!reader.ok())
            return bad("bad GLOBAL_REQUEST");
        if (wantReply) {
            if (state.owedRequestFailures >= kMaxPendingRefusals)
                return bad("too many global requests");
            ++state.owedRequestFailures;
            flush();
        }
        return event;
    }
    if (type == kMsgRequestSuccess || type == kMsgRequestFailure) {
        if (state.pendingKeepalives == 0)
            return bad("an answer to no global request");
        --state.pendingKeepalives;
        event.type = type == kMsgRequestSuccess ? ChannelEvent::Type::RequestOk : ChannelEvent::Type::RequestFailed;
        event.request = ChannelRequest::Keepalive;
        return event;
    }
    if (type == kMsgChannelOpen) {
        reader.string();  // the type: the client lets the server open no channel
        const std::uint32_t sender = reader.u32();
        reader.u32();
        reader.u32();
        if (!reader.ok())
            return bad("bad CHANNEL_OPEN");
        if (state.refusedOpenCount >= kMaxPendingRefusals)
            return bad("too many channels of the server");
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
                if (channel.owedFailures >= kMaxPendingRefusals)
                    return bad("too many channel requests");
                ++channel.owedFailures;
                flush();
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
            return event;
        }
    }
}

int Channels::openSession() noexcept
{
    State& state = *state_;
    for (std::uint32_t id = 0; id < config_.maxChannels; ++id) {
        Channel& channel = state.channels[id];
        if (channel.stage != Channel::Stage::Free)
            continue;
        std::uint8_t buffer[32];
        Writer writer(buffer, sizeof buffer);
        writer.byte(kMsgChannelOpen);
        writer.string("session");
        writer.u32(id);
        writer.u32(config_.window);
        writer.u32(kMaxDataPacket);
        if (!transport_.send(writer.bytes()))
            return -1;
        channel.stage = Channel::Stage::Opening;
        channel.localWindow = config_.window;
        return int(id);
    }
    return -1;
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

std::size_t Channels::write(std::uint32_t id, const void* data, std::size_t size) noexcept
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
        std::uint8_t head[9];
        Writer writer(head, sizeof head);
        writer.byte(kMsgChannelData);
        writer.u32(channel->remoteId);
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
    return true;
}

bool Channels::keepalive() noexcept
{
    std::uint8_t buffer[40];
    Writer writer(buffer, sizeof buffer);
    writer.byte(kMsgGlobalRequest);
    writer.string("keepalive@openssh.com");
    writer.boolean(true);
    if (state_->pendingKeepalives >= kMaxPendingRequests || !transport_.send(writer.bytes()))
        return false;
    ++state_->pendingKeepalives;
    return true;
}

bool Channels::isOpen(std::uint32_t channel) const noexcept
{
    const Channel* found = find(channel, true);
    return found && !found->owesClose;
}

}  // namespace sshx
