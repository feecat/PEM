// SPDX-License-Identifier: MIT
// Copyright (c) 2026 PEM contributors (https://github.com/feecat/PEM)
#include "pem.hpp"

#include <algorithm>
#include <cstring>
#include <functional>

namespace pem {

// Shared helpers --------------------------------------------------------------

namespace {

std::uint16_t rd16(const std::uint8_t* p, bool le = false) noexcept {
    return le ? static_cast<std::uint16_t>(p[0] | (static_cast<unsigned>(p[1]) << 8))
              : static_cast<std::uint16_t>((static_cast<unsigned>(p[0]) << 8) | p[1]);
}
std::uint32_t rd32(const std::uint8_t* p, bool le = false) noexcept {
    return le ? (static_cast<std::uint32_t>(rd16(p, true)) |
                 (static_cast<std::uint32_t>(rd16(p + 2, true)) << 16))
              : ((static_cast<std::uint32_t>(rd16(p)) << 16) | rd16(p + 2));
}
void wr16(std::uint8_t* p, std::uint16_t v, bool le = false) noexcept {
    p[le ? 0 : 1] = static_cast<std::uint8_t>(v);
    p[le ? 1 : 0] = static_cast<std::uint8_t>(v >> 8);
}
void wr32(std::uint8_t* p, std::uint32_t v, bool le = false) noexcept {
    wr16(p, static_cast<std::uint16_t>(le ? v : (v >> 16)), le);
    wr16(p + 2, static_cast<std::uint16_t>(le ? (v >> 16) : v), le);
}
template <std::size_t N> std::string_view text(const std::array<char, N>& s) noexcept {
    const auto end = std::find(s.begin(), s.end(), '\0');
    return {s.data(), static_cast<std::size_t>(end - s.begin())};
}
bool intersects(MutableBytes a, MutableBytes b) noexcept {
    if (!a.data || !b.data || !a.size || !b.size) return false;
    std::less<const std::uint8_t*> before;
    return before(a.data, b.data + b.size) && before(b.data, a.data + a.size);
}
void clear(MutableBytes r) noexcept {
    if (r.size) std::memset(r.data, 0, r.size);
}
bool copy_exact(MutableBytes to, Bytes from) noexcept {
    if (to.size != from.size || (from.size && (!to.data || !from.data))) return false;
    if (to.size) std::memmove(to.data, from.data, to.size);
    return true;
}

} // namespace

// Shared TCP stream helper ----------------------------------------------------

#if PEM_ENABLE_MODBUSTCP || PEM_ENABLE_ETHERNETIP
namespace detail {

bool TcpStream::idle_expired(std::uint64_t now_us, std::uint64_t timeout_us) const noexcept {
    return connected && now_us >= activity_us && now_us - activity_us >= timeout_us;
}
template <std::size_t N, class FrameSize>
IoStatus TcpStream::receive_frame(TcpPort& port, std::array<std::uint8_t, N>& buf,
                                  std::uint64_t now_us, std::size_t prefix, FrameSize frame_size) noexcept {
    if (!connected) {
        if (port.accept() != IoStatus::ok) return IoStatus::would_block;
        connected = true;
        activity_us = now_us;
    }
    const auto read_to = [&](std::size_t end) {
        if (rx_len >= end) return IoStatus::ok;
        const auto room = end - rx_len;
        const auto r = port.receive({buf.data() + rx_len, room});
        if (r.status == IoStatus::would_block) return r.status;
        if (r.status != IoStatus::ok || !r.size || r.size > room) return IoStatus::error;
        activity_us = now_us;
        rx_len += r.size;
        return rx_len == end ? IoStatus::ok : IoStatus::would_block;
    };
    const auto status = read_to(prefix);
    if (status != IoStatus::ok) return status;
    const auto size = frame_size(buf.data());
    if (size < prefix || size > N) return IoStatus::error;
    return read_to(size);
}
bool TcpStream::send_pending(TcpPort& port, const std::uint8_t* buf, std::uint64_t now_us) noexcept {
    const auto rem = tx_len - tx_sent;
    const auto r = port.send({buf + tx_sent, rem});
    if (r.status == IoStatus::would_block) return true;
    if (r.status != IoStatus::ok || !r.size || r.size > rem) return false;
    activity_us = now_us;
    tx_sent += r.size;
    if (tx_sent == tx_len) tx_sent = tx_len = 0;
    return true;
}
void TcpStream::close(TcpPort& port) noexcept {
    if (connected) port.close_client();
    *this = {};
}

} // namespace detail
#endif

// Process image ---------------------------------------------------------------

ProcessImage::ProcessImage(MutableBytes inputs, MutableBytes outputs) noexcept {
    if ((inputs.size && !inputs.data) || (outputs.size && !outputs.data) ||
        intersects(inputs, outputs))
        return;
    inputs_ = inputs;
    outputs_ = outputs;
    clear(inputs_);
    clear(outputs_);
    valid_storage_ = true;
}
bool ProcessImage::overlaps(MutableBytes o) const noexcept {
    return intersects(inputs_, o) || intersects(outputs_, o);
}
bool ProcessImage::publish_inputs(Bytes data) noexcept {
    if (!valid_storage_ || !copy_exact(inputs_, data)) return false;
    inputs_valid_ = true;
    return true;
}
bool ProcessImage::copy_inputs_to_wire(MutableBytes dst) const noexcept {
    if (!inputs_valid_ || dst.size != inputs_.size || overlaps(dst) || !copy_exact(dst, inputs()))
        return false;
    return !byte_swap_ || swap16(dst.data, dst.size);
}
void ProcessImage::activate(Bus bus) noexcept {
    clear(outputs_);
    state_.owner = valid_storage_ ? bus : Bus::none;
    ++state_.session;
    state_.valid = false;
    state_.last_write_us = 0;
}
bool ProcessImage::write_outputs(Bus bus, Bytes data, std::uint64_t now_us) noexcept {
    if (bus == Bus::none || state_.owner != bus || !outputs_.size ||
        (state_.valid && now_us < state_.last_write_us) || !copy_exact(outputs_, data))
        return false;
    if (byte_swap_) swap16(outputs_.data, outputs_.size);
    state_.valid = true;
    state_.last_write_us = now_us;
    ++state_.generation;
    return true;
}
void ProcessImage::invalidate_outputs(Bus bus) noexcept {
    if (bus != Bus::none && bus == state_.owner && state_.valid) {
        clear(outputs_);
        state_.valid = false;
        ++state_.session;
    }
}

// DCP responder ---------------------------------------------------------------

namespace {

constexpr MacAddress dcp_group{0x01, 0x0e, 0xcf, 0, 0, 0};
constexpr std::uint16_t dcp_advertised[]{0x0101, 0x0102, 0x0201, 0x0202, 0x0203,
                                         0x0204, 0x0205, 0x0503, 0x0506, 0xffff};
constexpr std::uint16_t dcp_id_fields[]{0x0201, 0x0202, 0x0203, 0x0204, 0x0205, 0x0102};

bool digits(std::string_view s) noexcept {
    return std::all_of(s.begin(), s.end(), [](char c) { return c >= '0' && c <= '9'; });
}
bool port_alias(std::string_view s) noexcept {
    return (s.size() == 8 || s.size() == 14) && s.substr(0, 5) == "port-" &&
           digits(s.substr(5, 3)) && (s.size() == 8 || (s[8] == '-' && digits(s.substr(9))));
}
bool host_ip(const Ipv4Address& ip, std::uint32_t hmask) noexcept {
    const auto h = rd32(ip.data()) & hmask;
    return ip[0] != 0 && ip[0] != 127 && ip[0] < 224 && h && h != hmask;
}
std::uint8_t dcp_unsupported(std::uint16_t sel) noexcept {
    for (auto k : dcp_advertised)
        if ((k >> 8) == (sel >> 8)) return 2;
    return 1;
}
struct DcpBlock {
    std::uint16_t sel{};
    Bytes val{};
};
bool next_block(Bytes& data, DcpBlock& b) noexcept {
    if (data.size < 4) return false;
    const std::size_t len = rd16(data.data + 2), pad = len + (len & 1u);
    if (pad > data.size - 4) return false;
    b = {rd16(data.data), {data.data + 4, len}};
    data = {data.data + 4 + pad, data.size - 4 - pad};
    return true;
}

} // namespace

bool valid_station_name(std::string_view name) noexcept {
    if (name.empty() || name.size() > 240) return false;
    unsigned count = 0;
    bool ip_like = true;
    for (;;) {
        const auto dot = name.find('.');
        const auto lbl = name.substr(0, dot);
        if (lbl.empty() || lbl.size() > 63 || lbl.front() == '-' || lbl.back() == '-' ||
            (count == 0 && port_alias(lbl)))
            return false;
        for (char c : lbl)
            if (c != '-' && !(c >= 'a' && c <= 'z') && !(c >= '0' && c <= '9')) return false;
        ++count;
        ip_like = ip_like && lbl.size() <= 3 && digits(lbl);
        if (dot == std::string_view::npos) break;
        name.remove_prefix(dot + 1);
    }
    return count != 4 || !ip_like;
}

bool valid_ip_suite(const IpSuite& ip) noexcept {
    const auto mask = rd32(ip.mask.data()), gw = rd32(ip.gateway.data());
    if (!mask) return ip.address == Ipv4Address{} && !gw;
    const auto hm = ~mask;
    if (hm < 3 || (hm & (hm + 1u)) || !host_ip(ip.address, hm)) return false;
    return !gw || (host_ip(ip.gateway, hm) && ((gw ^ rd32(ip.address.data())) & mask) == 0);
}

class DcpResponder::Reply {
  public:
    Reply(DcpResponder& o, const Request& req, std::uint8_t svc) noexcept : o_(o) {
        bytes(req.source.data(), 6);
        bytes(o.identity_.mac.data(), 6);
        if (req.tagged) {
            word(0x8100);
            word(req.tci);
        }
        word(0x8892);
        word(svc == 5 ? 0xfeff : 0xfefd);
        octet(svc);
        octet(1);
        word(static_cast<std::uint16_t>(req.xid >> 16));
        word(static_cast<std::uint16_t>(req.xid));
        word(0);
        word(0);
        pay_ = sz_;
    }
    void status(std::uint16_t sel, std::uint8_t err) noexcept {
        word(0x0504);
        word(3);
        word(sel);
        octet(err);
        octet(0);
    }
    void identity() noexcept {
        for (auto k : dcp_id_fields)
            field(k);
    }
    void field(std::uint16_t sel) noexcept {
        const auto& id = o_.identity_;
        switch (sel) {
        case 0x0101:
            begin(sel, 6);
            bytes(id.mac.data(), 6);
            break;
        case 0x0102:
            begin(sel, 12, id.ip.address == Ipv4Address{} ? 0 : 1);
            bytes(id.ip.address.data(), 4);
            bytes(id.ip.mask.data(), 4);
            bytes(id.ip.gateway.data(), 4);
            break;
        case 0x0201:
        case 0x0202: {
            const auto s = sel == 0x0201 ? text(id.product) : text(id.station);
            begin(sel, s.size());
            bytes(s.data(), s.size());
            if (s.size() & 1u) octet(0);
            break;
        }
        case 0x0203:
            begin(sel, 4);
            word(id.vendor_id);
            word(id.device_id);
            break;
        case 0x0204:
            begin(sel, 2);
            octet(1);
            octet(0);
            break;
        case 0x0205:
            begin(sel, sizeof(dcp_advertised));
            for (auto k : dcp_advertised)
                word(k);
            break;
        default:
            status(sel, dcp_unsupported(sel));
        }
    }
    bool send() noexcept {
        if (ovf_) return false;
        wr16(o_.output_.data() + pay_ - 2, static_cast<std::uint16_t>(sz_ - pay_));
        while (sz_ < 60)
            octet(0);
        if (!o_.port_.send({o_.output_.data(), sz_})) ++o_.tx_failures_;
        return true;
    }

  private:
    void bytes(const void* p, std::size_t n) noexcept {
        if (ovf_ || n > o_.output_.size() - sz_) {
            ovf_ = true;
            return;
        }
        std::memcpy(o_.output_.data() + sz_, p, n);
        sz_ += n;
    }
    void octet(std::uint8_t b) noexcept { bytes(&b, 1); }
    void word(std::uint16_t v) noexcept {
        std::uint8_t b[2];
        wr16(b, v);
        bytes(b, 2);
    }
    void begin(std::uint16_t sel, std::size_t n, std::uint16_t info = 0) noexcept {
        word(sel);
        word(static_cast<std::uint16_t>(n + 2));
        word(info);
    }
    DcpResponder& o_;
    std::size_t sz_{}, pay_{};
    bool ovf_{};
};

DcpResponder::DcpResponder(Identity& id, EthernetPort& port, NetworkConfig& cfg) noexcept
    : identity_(id), port_(port), config_(cfg) {}

bool DcpResponder::receive(Bytes f, std::uint64_t now_us) noexcept {
    const auto eth = ethernet_header(f);
    if (eth.ether_type != 0x8892 || f.size < eth.payload_offset + 12 ||
        f.size > eth.payload_offset + 1500)
        return false;
    const auto* p = f.data + eth.payload_offset;
    const auto fid = rd16(p), fac = rd16(p + 8);
    const Bytes data{p + 12, rd16(p + 10)};
    if (p[3] || !data.size || data.size > f.size - eth.payload_offset - 12) return false;

    Request req{};
    std::memcpy(req.source.data(), f.data + 6, 6);
    if ((req.source[0] & 1u) || req.source == MacAddress{} || req.source == identity_.mac)
        return false;
    req.xid = rd32(p + 4);
    req.tagged = eth.payload_offset == 18;
    if (req.tagged) {
        req.tci = rd16(f.data + 14);
        if ((req.tci & 0x0fffu) == 0x0fffu) return false;
    }
    const bool local = std::memcmp(f.data, identity_.mac.data(), 6) == 0;
    if (fid == 0xfefe && p[2] == 5)
        return (local || !std::memcmp(f.data, dcp_group.data(), 6)) &&
               identify(req, data, fac, now_us);
    if (!local || fid != 0xfefd || fac) return false;
    return p[2] == 3 ? get(req, data) : p[2] == 4 ? set(req, data) : false;
}

bool DcpResponder::identify(const Request& req, Bytes data, std::uint16_t fac,
                            std::uint64_t now_us) noexcept {
    DcpBlock f;
    if (!next_block(data, f) || data.size || fac > 6400) return false;
    const bool by_name = f.sel == 0x0202;
    if (by_name) {
        const auto name = text(identity_.station);
        if (name.empty() || f.val.size != name.size() ||
            std::memcmp(f.val.data, name.data(), name.size()))
            return false;
    } else if (f.sel != 0xffff || f.val.size) {
        return false;
    }
    const std::uint32_t wait = fac ? (rd16(identity_.mac.data() + 4) % fac) * 10000u : 0;
    if (!wait) {
        reply_identify(req);
        return true;
    }
    Pending* slot = nullptr;
    for (auto& e : pending_) {
        if (!e.wait_us) {
            if (!slot) slot = &e;
            continue;
        }
        if (req.source == e.request.source && req.xid == e.request.xid &&
            req.tagged == e.request.tagged && req.tci == e.request.tci && by_name == e.by_name)
            return true;
    }
    if (!slot) return false;
    *slot = {now_us, wait, req, by_name};
    return true;
}

void DcpResponder::reply_identify(const Request& req) noexcept {
    Reply r(*this, req, 5);
    r.identity();
    r.send();
}

void DcpResponder::poll(std::uint64_t now_us) noexcept {
    for (auto& e : pending_)
        if (e.wait_us && now_us >= e.start_us && now_us - e.start_us >= e.wait_us) {
            e.wait_us = 0;
            reply_identify(e.request);
        }
}

void DcpResponder::cancel_pending_replies() noexcept { pending_ = {}; }

bool DcpResponder::get(const Request& req, Bytes data) noexcept {
    if ((data.size & 1u) || data.size > 32) return false;
    Reply r(*this, req, 3);
    for (std::size_t i = 0; i < data.size; i += 2) {
        const auto sel = rd16(data.data + i);
        if (sel == 0xffff) {
            if (data.size != 2) return false;
            r.identity();
        } else {
            r.field(sel);
        }
    }
    return r.send();
}

bool DcpResponder::set(const Request& req, Bytes data) noexcept {
    std::array<std::uint16_t, 16> sels{};
    std::size_t n = 0;
    DcpBlock b;
    while (data.size) {
        if (n == sels.size() || !next_block(data, b) || b.val.size < 2) return false;
        sels[n++] = b.sel;
    }
    Reply r(*this, req, 4);
    if (n == 1)
        r.status(b.sel, apply(b.sel, rd16(b.val.data), {b.val.data + 2, b.val.size - 2}));
    else
        for (std::size_t i = 0; i < n; ++i)
            r.status(sels[i], 5);
    return r.send();
}

std::uint8_t DcpResponder::apply(std::uint16_t sel, std::uint16_t qual, Bytes val) noexcept {
    NetworkChange ch{};
    ch.permanent = qual == 1;
    switch (sel) {
    case 0x0202: {
        const std::string_view name{reinterpret_cast<const char*>(val.data), val.size};
        if (qual > 1 || !valid_station_name(name)) return 3;
        ch.set_station = true;
        std::memcpy(ch.station.data(), name.data(), name.size());
        break;
    }
    case 0x0102:
        if (qual > 1 || val.size != 12) return 3;
        ch.set_ip = true;
        std::memcpy(ch.ip.address.data(), val.data, 4);
        std::memcpy(ch.ip.mask.data(), val.data + 4, 4);
        std::memcpy(ch.ip.gateway.data(), val.data + 8, 4);
        if (!valid_ip_suite(ch.ip)) return 3;
        break;
    case 0x0503:
        if (qual || val.size != 2 || rd16(val.data) != 0x0100) return 3;
        config_.on_dcp_signal();
        return 0;
    case 0x0506:
        if (qual != 0x0004 || val.size) return 3;
        ch.reset = ch.permanent = ch.set_station = ch.set_ip = true;
        break;
    case 0x0101:
    case 0x0201:
    case 0x0203:
    case 0x0204:
    case 0x0205:
        return 3;
    default:
        return dcp_unsupported(sel);
    }
    if (!config_.apply(ch)) return 5;
    if (ch.set_station && identity_.station != ch.station) {
        identity_.station = ch.station;
        for (auto& e : pending_)
            if (e.by_name) e.wait_us = 0;
    }
    if (ch.set_ip) identity_.ip = ch.ip;
    return 0;
}

// Cyclic drivers --------------------------------------------------------------

#if PEM_ENABLE_PROFINET || PEM_ENABLE_ETHERNETIP

bool CyclicDriver::start(ProcessImage& image, std::uint64_t now_us) noexcept {
    if (image_ || !image.valid_storage() || !matches(image)) return false;
    image_ = &image;
    if (on_start(now_us)) return true;
    stop();
    return false;
}
void CyclicDriver::poll(std::uint64_t now_us) noexcept {
    if (!image_) return;
    expire(now_us);
    on_poll(now_us);
}
void CyclicDriver::stop() noexcept {
    if (!image_) return;
    release();
    image_ = nullptr;
    on_stop();
}
bool CyclicDriver::establish(std::uint64_t now_us, std::uint64_t timeout_us) noexcept {
    if (!image_ || session_ || !timeout_us) return false;
    last_frame_us_ = now_us;
    timeout_us_ = timeout_us;
    session_ = true;
    return true;
}
bool CyclicDriver::touch(std::uint64_t now_us, std::uint64_t timeout_us) noexcept {
    if (!session_) return false;
    if (now_us >= last_frame_us_) last_frame_us_ = now_us;
    if (timeout_us) timeout_us_ = timeout_us;
    return true;
}
bool CyclicDriver::expire(std::uint64_t now_us) noexcept {
    if (!session_ || now_us < last_frame_us_ || now_us - last_frame_us_ < timeout_us_) return false;
    release();
    on_timeout();
    return true;
}
bool CyclicDriver::accept_outputs(Bytes pay, bool run, std::uint64_t now_us) noexcept {
    if (!session_ || now_us < last_frame_us_ || expire(now_us) ||
        pay.size != image_->output_size() || (pay.size && !pay.data))
        return false;
    if (run && pay.size) {
        if (!image_->write_outputs(kind(), pay, now_us)) return false;
    } else {
        image_->invalidate_outputs(kind());
    }
    last_frame_us_ = now_us;
    return true;
}
void CyclicDriver::release() noexcept {
    if (image_) image_->invalidate_outputs(kind());
    session_ = false;
}
const Identity* CyclicDriver::active_identity() const noexcept {
    const auto* id = owner_identity();
    return id ? id : fallback_identity_;
}
void CyclicDriver::seed_random(std::uint64_t now_us) noexcept {
    const auto* id = active_identity();
    std::uint64_t s = 0x9e3779b97f4a7c15ULL ^ (now_us * 0xbf58476d1ce4e5b9ULL);
    if (id)
        for (std::uint8_t b : id->mac)
            s = (s * 0x100000001b3ULL) ^ b;
    rng_ = s ? s : 0x9e3779b97f4a7c15ULL;
}
std::uint32_t CyclicDriver::next_random() noexcept {
    if (!rng_) rng_ = 0x9e3779b97f4a7c15ULL;
    rng_ ^= rng_ >> 12;
    rng_ ^= rng_ << 25;
    rng_ ^= rng_ >> 27;
    return static_cast<std::uint32_t>((rng_ * 0x2545f4914f6cdd1dULL) >> 32);
}

// PROFINET IO Device ----------------------------------------------------------

#if PEM_ENABLE_PROFINET

struct ProfinetImpl {
    static constexpr std::size_t rpc_hdr = 80, rpc_pfx = 100;
    static constexpr std::uint8_t dev_if[16]{0xde, 0xa0, 0,    1,    0x6c, 0x97, 0x11, 0xd1,
                                             0x82, 0x71, 0,    0xa0, 0x24, 0x42, 0xdf, 0x7d};

    static int sub_idx(std::uint16_t slot, std::uint16_t sub) noexcept {
        if (slot == ProfinetConfig::slot && sub == ProfinetConfig::subslot) return 3;
        return slot ? -1 : (sub == 1 ? 0 : sub == 0x8000 ? 1 : sub == 0x8001 ? 2 : -1);
    }
    static std::uint32_t sub_ident(int s) noexcept {
        return s == 3 ? ProfinetConfig::submodule_id : static_cast<std::uint32_t>(s + 1);
    }
    static void blk_hdr(std::uint8_t* p, std::uint16_t type, std::size_t total) noexcept {
        wr16(p, type);
        wr16(p + 2, static_cast<std::uint16_t>(total - 4));
        wr16(p + 4, 0x0100);
    }
    static bool same_uuid(const std::uint8_t* w, const std::uint8_t* c, bool le) noexcept {
        return rd32(w, le) == rd32(c) && rd16(w + 4, le) == rd16(c + 4) &&
               rd16(w + 6, le) == rd16(c + 6) && !std::memcmp(w + 8, c + 8, 8);
    }
    static void abort_ar(ProfinetServer& s) noexcept {
        s.ar_ = {};
        s.release();
    }
    static void send_ready(ProfinetServer& s, std::uint64_t now_us) noexcept {
        s.rpc_.send({s.ready_packet_.data(), s.ready_packet_.size()}, {s.ar_.peer_ip, s.ar_.rpc_port});
        s.ar_.ready_retry_at_us = now_us + 500'000;
        ++s.ar_.ready_tries;
    }
    static void start_ready(ProfinetServer& s, std::uint64_t now_us) noexcept {
        s.ready_packet_.fill(0);
        auto* p = s.ready_packet_.data();
        p[0] = 4;
        p[2] = 0x20;
        std::memcpy(p + 8, s.ar_.object.data(), 16);
        std::memcpy(p + 24, dev_if, 16);
        p[27] = 2;
        for (std::size_t i = 0; i < 16; i += 4)
            wr32(p + 40 + i, s.next_random());
        p[46] = static_cast<std::uint8_t>((p[46] & 0x0fu) | 0x40u);
        p[48] = static_cast<std::uint8_t>((p[48] & 0x3fu) | 0x80u);
        wr32(p + 60, 1);
        wr16(p + 68, 4);
        wr32(p + 70, 0xffffffffu);
        wr16(p + 74, 52);
        wr32(p + 80, static_cast<std::uint32_t>(ProfinetServer::max_rpc_size - rpc_pfx));
        wr32(p + 84, 32);
        wr32(p + 88, static_cast<std::uint32_t>(ProfinetServer::max_rpc_size - rpc_pfx));
        wr32(p + 96, 32);
        auto* blk = p + rpc_pfx;
        blk_hdr(blk, 0x0112, 32);
        std::memcpy(blk + 8, s.ar_.uuid.data(), 16);
        wr16(blk + 24, s.ar_.key);
        wr16(blk + 28, 2);
        s.ar_.phase = ProfinetServer::Phase::ready_sent;
        s.ar_.ready_tries = 0;
        send_ready(s, now_us);
    }
    static bool match_ctrl(const ProfinetServer& s, Bytes b, std::uint16_t type,
                           std::uint16_t cmd) noexcept {
        return b.size == 32 && rd16(b.data) == type && rd16(b.data + 2) == 28 &&
               rd16(b.data + 4) == 0x0100 && !std::memcmp(b.data + 8, s.ar_.uuid.data(), 16) &&
               rd16(b.data + 24) == s.ar_.key && rd16(b.data + 28) == cmd;
    }

    static bool parse_expected(const ProfinetServer& s, Bytes b, unsigned& seen) noexcept {
        const auto* img = s.process_image();
        if (!img || b.size < 8) return false;
        const auto* p = b.data;
        const auto mods = rd16(p + 6);
        std::size_t pos = 8;
        for (unsigned i = 0; i < mods; ++i) {
            if (b.size - pos < 14 || rd32(p + pos)) return false;
            const auto slot = rd16(p + pos + 4), subs = rd16(p + pos + 12);
            if (slot > ProfinetConfig::slot ||
                rd32(p + pos + 6) != (slot ? ProfinetConfig::module_id : ProfinetConfig::dap_id))
                return false;
            pos += 14;
            for (unsigned j = 0; j < subs; ++j) {
                if (b.size - pos < 8) return false;
                const int sub = sub_idx(slot, rd16(p + pos));
                if (sub < 0 || (seen & (1u << sub)) || rd32(p + pos + 2) != sub_ident(sub) ||
                    rd16(p + pos + 6) != (slot ? 3u : 0u))
                    return false;
                seen |= 1u << sub;
                pos += 8;
                unsigned dirs = 0;
                for (unsigned k = 0; k < (slot ? 2u : 1u); ++k, pos += 6) {
                    if (b.size - pos < 6) return false;
                    const auto dir = rd16(p + pos);
                    const auto want = !slot ? 0u : (dir == 1 ? img->inputs().size : img->output_size());
                    if ((dir != 1 && dir != 2) || (!slot && dir != 1) || (dirs & dir) ||
                        rd16(p + pos + 2) != want || rd16(p + pos + 4) != 0x0101)
                        return false;
                    dirs |= dir;
                }
            }
        }
        return pos == b.size;
    }

    static bool parse_cr(const ProfinetServer& s, ProfinetServer::Cr& cr, Bytes b,
                         bool input) noexcept {
        const auto* img = s.process_image();
        const auto* p = b.data;
        if (!img || cr.size || b.size < 52 || rd16(p + 10) != 0x8892 || rd32(p + 12) != 1 ||
            rd16(p + 44) != 1 || rd32(p + 46))
            return false;
        cr.ref = rd16(p + 8);
        cr.size = rd16(p + 16);
        cr.id = rd16(p + 18);
        const auto clk = rd16(p + 20), ratio = rd16(p + 22), ph = rd16(p + 24);
        cr.hold = rd16(p + 34);
        cr.tag = rd16(p + 36);
        if (!cr.size || cr.size > ProfinetServer::max_rt_sdu || clk != 32 || ratio < 8 ||
            ratio > 512 || (ratio & (ratio - 1)) || !ph || ph > ratio || !cr.hold ||
            cr.hold > 0x1e00 || ((cr.id < 0xc000 || cr.id > 0xf7ff) && (input || cr.id != 0xffff)))
            return false;
        cr.step = static_cast<std::uint16_t>(clk * ratio);
        cr.interval_us = 1000u * ratio;

        std::size_t pos = 50;
        std::array<std::uint8_t, ProfinetServer::max_rt_sdu> occ{};
        const auto plen = input ? img->inputs().size : img->output_size();
        for (unsigned g = 0; g < 2; ++g) {
            const bool iocs = g != 0, all = input != iocs;
            if (b.size - pos < 2) return false;
            const auto cnt = rd16(p + pos);
            unsigned seen = 0;
            if (cnt != (all ? ProfinetServer::subslot_count : 1u)) return false;
            pos += 2;
            for (unsigned j = 0; j < cnt; ++j, pos += 6) {
                if (b.size - pos < 6) return false;
                const int sub = sub_idx(rd16(p + pos), rd16(p + pos + 2));
                const auto off = rd16(p + pos + 4);
                const std::size_t len = (!iocs && sub == 3) ? (plen + 1) : 1u;
                if (sub < 0 || (!all && sub != 3) || (seen & (1u << sub)) || off + len > cr.size ||
                    std::memchr(occ.data() + off, 1, len))
                    return false;
                std::memset(occ.data() + off, 1, len);
                (iocs ? cr.iocs : cr.data)[static_cast<std::size_t>(sub)] = off;
                seen |= 1u << sub;
            }
        }
        return pos == b.size;
    }

    static std::size_t connect(ProfinetServer& s, Bytes body, MutableBytes out_buf,
                               Ipv4Address peer_ip, std::uint64_t now_us) noexcept {
        const auto* id = s.active_identity();
        if (!id || s.ar_.phase != ProfinetServer::Phase::idle || text(id->station).empty() ||
            !body.size)
            return 0;
        ProfinetServer::Ar next{};
        next.rpc_port = s.config_.rpc_local.port;
        bool has_ar = false, has_alarm = false, has_rpc_port = false;
        std::uint32_t setup_timeout_us = 0;
        unsigned seen = 0;
        std::size_t out = 0, out_fid_off = 0, len = body.size;
        const auto* p = body.data;

        while (len >= 6) {
            const auto type = rd16(p);
            const std::size_t bytes = rd16(p + 2) + 4u;
            std::size_t emitted = 0;
            if (bytes < 6 || bytes > len || rd16(p + 4) != 0x0100) return 0;
            auto* q = out_buf.data + out;
            if (type == 0x0101) {
                const std::uint16_t nlen = bytes >= 58 ? rd16(p + 56) : std::uint16_t{0};
                const std::uint16_t fac = bytes >= 54 ? rd16(p + 52) : std::uint16_t{0};
                if (has_ar || bytes < 58 || bytes != 58u + nlen || nlen > 240 || rd16(p + 6) != 1 ||
                    (rd32(p + 48) & 0x40000100u) || fac < 1 || fac > 1000 || out_buf.size - out < 34)
                    return 0;
                has_ar = true;
                std::memcpy(next.uuid.data(), p + 8, 16);
                next.key = rd16(p + 24);
                setup_timeout_us = static_cast<std::uint32_t>(fac) * 100'000u;
                std::memcpy(next.peer_mac.data(), p + 26, 6);
                std::memcpy(next.object.data(), p + 32, 16);
                emitted = 34;
                std::memcpy(q + 6, p + 6, 20);
                std::memcpy(q + 26, id->mac.data(), 6);
                wr16(q + 32, 0x8892);
            } else if (type == 0x0102) {
                const std::uint16_t dir = bytes >= 8 ? rd16(p + 6) : std::uint16_t{0};
                if (!has_ar || bytes < 8 || (dir != 1 && dir != 2) || out_buf.size - out < 12)
                    return 0;
                auto& cr = dir == 1 ? next.input : next.output;
                if (!parse_cr(s, cr, {p, bytes}, dir == 1)) return 0;
                emitted = 12;
                std::memcpy(q + 6, p + 6, 4);
                wr16(q + 10, cr.id);
                if (dir == 2) out_fid_off = out + 10;
            } else if (type == 0x0103) {
                const auto to = bytes == 26 ? rd16(p + 14) : std::uint16_t{0};
                if (has_alarm || bytes != 26 || rd16(p + 6) != 1 || rd16(p + 8) != 0x8892 ||
                    (rd32(p + 10) & 2u) || !to || to > 100 || rd16(p + 16) > 15 ||
                    rd16(p + 20) < 200 || out_buf.size - out < 12)
                    return 0;
                has_alarm = true;
                next.alarm_ref = rd16(p + 18);
                emitted = 12;
                wr16(q + 6, 1);
                wr16(q + 8, 1);
                wr16(q + 10, 200);
            } else if (type == 0x0104) {
                if (!parse_expected(s, {p, bytes}, seen)) return 0;
            } else if (type == 0x0107) {
                if (has_rpc_port || bytes != 8 || !rd16(p + 6) || out_buf.size - out < 8) return 0;
                has_rpc_port = true;
                next.rpc_port = rd16(p + 6);
                emitted = 8;
                wr16(q + 6, s.config_.rpc_local.port);
            } else {
                return 0;
            }
            if (emitted) blk_hdr(q, static_cast<std::uint16_t>(type | 0x8000u), emitted);
            out += emitted;
            p += bytes;
            len -= bytes;
        }
        if (len || !has_ar || !has_alarm || !next.input.size || !next.output.size ||
            next.input.ref == next.output.ref || seen != ((1u << ProfinetServer::subslot_count) - 1u))
            return 0;
        if (next.output.id == 0xffff) {
            next.output.id = next.input.id == 0xc000 ? 0xc001 : 0xc000;
            wr16(out_buf.data + out_fid_off, next.output.id);
        }
        if (next.input.id == next.output.id) return 0;
        next.phase = ProfinetServer::Phase::param;
        next.peer_ip = peer_ip;
        next.next_tx_us = now_us;
        if (!s.establish(now_us, setup_timeout_us)) return 0;
        s.ar_ = next;
        return out;
    }

    static std::size_t ident_record(std::uint8_t* p, std::uint16_t idx, std::uint16_t slot,
                                    std::uint16_t sub) noexcept {
        const bool one_slot = idx == 0xc001 || idx == 0x8001, one_sub = idx == 0x8001;
        if (one_slot && (slot > ProfinetConfig::slot || (one_sub && sub_idx(slot, sub) < 0)))
            return 0;
        wr16(p + 6, 1);
        wr32(p + 8, 0);
        wr16(p + 12, one_slot ? 1 : 2);
        std::size_t pos = 14;
        static constexpr std::uint16_t ids[]{1, 0x8000, 0x8001};
        for (std::uint16_t s = 0; s <= ProfinetConfig::slot; ++s) {
            if (one_slot && s != slot) continue;
            wr16(p + pos, s);
            wr32(p + pos + 2, s ? ProfinetConfig::module_id : ProfinetConfig::dap_id);
            wr16(p + pos + 6, (s || one_sub) ? 1 : 3);
            pos += 8;
            for (unsigned j = 0; j < (s ? 1u : 3u); ++j) {
                if (one_sub && ids[j] != sub) continue;
                wr16(p + pos, ids[j]);
                wr32(p + pos + 2, sub_ident(sub_idx(s, ids[j])));
                pos += 6;
            }
        }
        blk_hdr(p, 0x0013, pos);
        p[5] = 1;
        return pos;
    }

    static std::size_t record(const ProfinetServer& s, Bytes req, MutableBytes res, bool write,
                              bool implicit) noexcept {
        const auto* id = s.active_identity();
        if (!id || req.size < 64 || res.size < 64 || rd16(req.data) != (write ? 8u : 9u) ||
            rd16(req.data + 2) != 60 || rd16(req.data + 4) != 0x0100 || rd32(req.data + 24))
            return 0;
        const auto count = rd32(req.data + 36);
        static constexpr std::uint8_t zero[16]{};
        if (implicit ? std::memcmp(req.data + 8, zero, 16) != 0
                     : (s.ar_.phase == ProfinetServer::Phase::idle ||
                        std::memcmp(req.data + 8, s.ar_.uuid.data(), 16) != 0))
            return 0;
        if (write ? count != req.size - 64 : req.size != 64) return 0;

        std::memcpy(res.data, req.data, 36);
        std::memset(res.data + 36, 0, 28);
        wr16(res.data, write ? 0x8008 : 0x8009);
        const auto slot = rd16(req.data + 28), sub = rd16(req.data + 30), idx = rd16(req.data + 34);
        if (write) {
            if (idx == 0x8071 && slot == 0 && sub == 0x8000 && count == 12 &&
                rd16(req.data + 64) == 0x0250 && rd16(req.data + 66) == 8 &&
                rd16(req.data + 68) == 0x0100 && !rd32(req.data + 72))
                return 64;
            wr32(res.data + 44, 0xdf80b000u);
            return 64;
        }
        std::array<std::uint8_t, 128> data{};
        std::size_t n = 0;
        if (idx == 0xaff0 && sub_idx(slot, sub) >= 0) {
            auto* p = data.data();
            blk_hdr(p, 0x0020, 60);
            wr16(p + 6, id->vendor_id);
            std::memset(p + 8, ' ', 36);
            auto ord = text(s.config_.order_id);
            if (ord.empty()) ord = text(id->product);
            const auto olen = ord.size() < 20 ? ord.size() : 20u;
            if (olen) std::memcpy(p + 8, ord.data(), olen);
            static constexpr char hex[] = "0123456789ABCDEF";
            for (std::size_t i = 0; i < 6; ++i) {
                p[28 + 2 * i] = static_cast<std::uint8_t>(hex[id->mac[i] >> 4]);
                p[29 + 2 * i] = static_cast<std::uint8_t>(hex[id->mac[i] & 0x0fu]);
            }
            wr16(p + 44, s.config_.hw_revision);
            p[46] = 'V';
            p[47] = s.config_.sw_major;
            p[48] = s.config_.sw_minor;
            p[49] = s.config_.sw_patch;
            wr16(p + 56, 0x0101);
            n = 60;
        } else if (s.ar_.phase != ProfinetServer::Phase::idle &&
                   (idx == 0x8000 || idx == 0xc000 || idx == 0xe000)) {
            n = ident_record(data.data(), static_cast<std::uint16_t>(idx + 1), slot, sub);
            if (n) wr16(data.data(), 0x0012);
        } else if (idx == 0x8001 || idx == 0xc001 || idx == 0xe001 || idx == 0xf000) {
            n = ident_record(data.data(), idx, slot, sub);
        } else if (!(idx >= 0x800a && idx <= 0x800c && sub_idx(slot, sub) >= 0)) {
            return 0;
        }
        if (n > count || n > res.size - 64) return 0;
        wr32(res.data + 36, static_cast<std::uint32_t>(n));
        if (n) std::memcpy(res.data + 64, data.data(), n);
        return 64 + n;
    }

    static void dispatch_rpc(ProfinetServer& s, std::size_t len, Endpoint peer,
                             std::uint64_t now_us) noexcept {
        const auto* req = s.rpc_request_.data();
        if (len < rpc_pfx || req[0] != 4 || (req[4] != 0 && req[4] != 0x10) || req[78] ||
            (req[2] & 4u))
            return;
        const bool le = req[4] == 0x10;
        const Bytes body{req + rpc_pfx, len - rpc_pfx};
        if (rd16(req + 74, le) != len - rpc_hdr || rd32(req + 60, le) != 1 ||
            rd32(req + 84, le) != body.size || rd32(req + 92, le) ||
            rd32(req + 96, le) != body.size)
            return;
        const auto op = rd16(req + 68, le);

        if (req[1] == 2) {
            if (s.ar_.phase == ProfinetServer::Phase::ready_sent && peer.address == s.ar_.peer_ip &&
                op == 4 && same_uuid(req + 40, s.ready_packet_.data() + 40, le) &&
                !rd32(req + 64, le) && !rd32(req + 80, le) && match_ctrl(s, body, 0x8112, 8)) {
                s.ar_.phase = ProfinetServer::Phase::data;
                const auto& cr = s.ar_.output;
                s.touch(now_us, static_cast<std::uint64_t>(cr.interval_us) * cr.hold);
            }
            return;
        }
        if (req[1] != 0 || !same_uuid(req + 24, dev_if, le) || op > 5) return;

        // Replay the last setup response for the same RPC activity, sequence and AR.
        const bool owner = s.ar_.phase != ProfinetServer::Phase::idle && peer.address == s.ar_.peer_ip;
        const auto* saved = s.setup_reply_.data();
        auto cap = std::min<std::size_t>(rd32(req + 80, le), s.rpc_reply_.size() - rpc_pfx);
        const bool retry = owner && saved[4] == req[4] && !std::memcmp(req + 40, saved + 40, 16) &&
                           !std::memcmp(req + 64, saved + 64, 6) && cap >= rd32(saved + 84, le);
        if (retry && ((op == 0 && body.size >= 58 && rd16(body.data) == 0x0101 &&
                       !std::memcmp(body.data + 8, s.ar_.uuid.data(), 16) &&
                       rd16(body.data + 24) == s.ar_.key) ||
                      (op == 4 && match_ctrl(s, body, 0x0110, 1)))) {
            s.rpc_.send({saved, rpc_pfx + rd32(saved + 84, le)}, peer);
            return;
        }

        std::memcpy(s.rpc_reply_.data(), req, rpc_hdr);
        s.rpc_reply_[1] = 2;
        s.rpc_reply_[2] = 0x28;
        wr32(s.rpc_reply_.data() + 56, s.boot_time_, le);
        auto* out = s.rpc_reply_.data() + rpc_pfx;
        std::size_t used = 0;
        bool app_ready = false;

        if (op == 0) {
            cap = std::min(cap, s.setup_reply_.size() - rpc_pfx);
            used = connect(s, body, {out, cap}, peer.address, now_us);
        } else if (op == 5 || (owner && (op == 2 || op == 3))) {
            used = record(s, body, {out, cap}, op == 3, op == 5);
        } else if (owner && cap >= 32 &&
                   ((op == 1 && match_ctrl(s, body, 0x0114, 4)) ||
                    (op == 4 && s.ar_.phase == ProfinetServer::Phase::param &&
                     match_ctrl(s, body, 0x0110, 1)))) {
            used = 32;
            std::memcpy(out, body.data, 32);
            wr16(out, static_cast<std::uint16_t>(rd16(body.data) | 0x8000u));
            wr16(out + 28, 8);
            if (op == 1)
                abort_ar(s);
            else
                app_ready = true;
        }
        if (owner && used && s.ar_.phase == ProfinetServer::Phase::param &&
            (op == 2 || op == 3 || op == 4))
            s.touch(now_us);
        static constexpr std::uint32_t errs[]{0xcf81013eu, 0xd1810105u, 0xde80b000u,
                                              0xdf80b000u, 0xd5810105u, 0xde80b000u};
        wr16(s.rpc_reply_.data() + 74, static_cast<std::uint16_t>(20 + used), le);
        wr32(s.rpc_reply_.data() + 80, used ? 0u : errs[op], le);
        wr32(s.rpc_reply_.data() + 84, static_cast<std::uint32_t>(used), le);
        wr32(s.rpc_reply_.data() + 88, rd32(req + 88, le), le);
        wr32(s.rpc_reply_.data() + 92, 0, le);
        wr32(s.rpc_reply_.data() + 96, static_cast<std::uint32_t>(used), le);
        const auto sent = s.rpc_.send({s.rpc_reply_.data(), rpc_pfx + used}, peer);
        if (used && (op == 0 || app_ready)) {
            if (sent.status != IoStatus::ok || sent.size != rpc_pfx + used) {
                if (op == 0) abort_ar(s);
                return;
            }
            std::memcpy(s.setup_reply_.data(), s.rpc_reply_.data(), rpc_pfx + used);
            if (app_ready) start_ready(s, now_us);
        }
    }

    static void rt_rx(ProfinetServer& s, Bytes f, std::size_t off, std::uint64_t now_us) noexcept {
        const auto* id = s.active_identity();
        const auto* img = s.process_image();
        if (!id || !img || s.ar_.phase == ProfinetServer::Phase::idle ||
            std::memcmp(f.data, id->mac.data(), 6) || std::memcmp(f.data + 6, s.ar_.peer_mac.data(), 6))
            return;
        const auto fid = rd16(f.data + off);
        if ((fid == 0xfc01 || fid == 0xfe01) && f.size >= off + 14 && rd16(f.data + off + 2) == 1 &&
            rd16(f.data + off + 4) == s.ar_.alarm_ref && f.data[off + 6] == 0x14) {
            abort_ar(s);
            return;
        }
        const auto& cr = s.ar_.output;
        const std::size_t need = off + 2 + cr.size + 4;
        if (fid != cr.id || f.size < need || (need >= 60 && f.size != need)) return;
        const auto* data = f.data + off + 2;
        const auto* st = data + cr.size;
        const auto cycle = rd16(st), dist = static_cast<std::uint16_t>(cycle - s.ar_.last_rx);
        // At 512 ms, accept a half-turn so one missed frame does not stall the stream.
        const auto max_dist = cr.step == 0x4000u ? 0x8000u : 0x7fffu;
        if (st[3] || (s.ar_.have_rx && (!dist || dist > max_dist))) return;
        s.ar_.have_rx = true;
        s.ar_.last_rx = cycle;
        if (s.ar_.phase != ProfinetServer::Phase::data) return;

        const auto out_bytes = img->output_size();
        const auto* src = data + cr.data[3];
        const bool ok = ((st[2] & 0x15u) == 0x15u) && ((src[out_bytes] & 0x80u) != 0);
        s.ar_.outputs_good = ok;
        s.accept_outputs({src, out_bytes}, ok, now_us);
    }

    static void rt_tick(ProfinetServer& s, std::uint64_t now_us) noexcept {
        const auto* id = s.active_identity();
        const auto* img = s.process_image();
        if (!id || !img || s.ar_.phase == ProfinetServer::Phase::idle || now_us < s.ar_.next_tx_us)
            return;

        const auto& cr = s.ar_.input;
        const auto sched =
            s.ar_.next_tx_us + ((now_us - s.ar_.next_tx_us) / cr.interval_us) * cr.interval_us;
        s.ar_.next_tx_us = sched + cr.interval_us;
        const std::size_t flen = 20u + cr.size + 4u;
        std::memset(s.rt_frame_.data(), 0, flen);
        const auto in_bytes = img->inputs().size;

        auto* f = s.rt_frame_.data();
        std::memcpy(f, s.ar_.peer_mac.data(), 6);
        std::memcpy(f + 6, id->mac.data(), 6);
        wr16(f + 12, 0x8100);
        wr16(f + 14, cr.tag);
        wr16(f + 16, 0x8892);
        wr16(f + 18, cr.id);
        auto* data = f + 20;
        constexpr auto io = ProfinetServer::subslot_count - 1;
        const bool ready = s.copy_inputs_to_wire({data + cr.data[io], in_bytes}) &&
                           s.ar_.phase >= ProfinetServer::Phase::ready_sent;
        for (std::size_t sub = 0; sub < io; ++sub) data[cr.data[sub]] = 0x80;
        data[cr.data[io] + in_bytes] = ready ? 0x80 : 0;
        data[cr.iocs[io]] = s.ar_.outputs_good ? 0x80 : 0;
        auto* st = data + cr.size;
        wr16(st, static_cast<std::uint16_t>((sched / cr.interval_us) * cr.step));
        st[2] = s.ar_.phase >= ProfinetServer::Phase::ready_sent ? 0x35 : 0x31;
        s.ethernet_.send({f, flen});
    }
};

ProfinetServer::ProfinetServer(EthernetPort& eth, UdpPort& rpc, ProfinetConfig cfg,
                               const Identity* fb) noexcept
    : CyclicDriver(fb), ethernet_(eth), rpc_(rpc), config_(cfg) {}

bool ProfinetServer::matches(const ProcessImage& img) const noexcept {
    const auto in = img.inputs().size, out = img.output_size();
    return active_identity() && config_.rpc_local.port && in >= 1 &&
           in <= ProfinetConfig::max_bytes && out >= 1 && out <= ProfinetConfig::max_bytes;
}
bool ProfinetServer::on_start(std::uint64_t now_us) noexcept {
    if (!rpc_.bind(local_endpoint(config_.rpc_local))) return false;
    seed_random(now_us);
    if (!boot_time_) boot_time_ = next_random() | 1u;
    return true;
}
void ProfinetServer::on_stop() noexcept {
    ar_ = {};
    rpc_.stop();
}
void ProfinetServer::on_timeout() noexcept { ar_ = {}; }

bool ProfinetServer::receive(Bytes f, std::uint64_t now_us) noexcept {
    if (!process_image() || f.size > max_frame_size) return false;
    const auto h = ethernet_header(f);
    if (h.ether_type != 0x8892 || f.size < h.payload_offset + 2) return false;
    expire(now_us);
    ProfinetImpl::rt_rx(*this, f, h.payload_offset, now_us);
    return true;
}

void ProfinetServer::on_poll(std::uint64_t now_us) noexcept {
    if (ar_.phase == Phase::ready_sent && now_us >= ar_.ready_retry_at_us) {
        if (ar_.ready_tries < 4)
            ProfinetImpl::send_ready(*this, now_us);
        else
            ProfinetImpl::abort_ar(*this);
    }
    for (int i = 0; i < 8; ++i) {
        Endpoint peer{};
        const auto rx = rpc_.receive({rpc_request_.data(), rpc_request_.size()}, peer);
        if (rx.status != IoStatus::ok) break;
        if (rx.size > 0 && rx.size <= max_rpc_size)
            ProfinetImpl::dispatch_rpc(*this, rx.size, peer, now_us);
    }
    ProfinetImpl::rt_tick(*this, now_us);
}

#endif

// EtherNet/IP Adapter ---------------------------------------------------------

#if PEM_ENABLE_ETHERNETIP

struct EipImpl {
    static constexpr std::size_t hdr = 24;
    static constexpr std::uint8_t asm_path[]{0x20, 4, 0x2c, EtherNetIpConfig::output_assembly, 0x2c,
                                             EtherNetIpConfig::input_assembly};

    static void close_tcp(EtherNetIpServer& s) noexcept {
        s.stream_.close(s.tcp_);
        s.session_ = 0;
        if (!s.connected()) s.conn_ = {}; // Discard an unanswered Forward_Open.
    }
    static std::size_t attr(const EtherNetIpServer& s, unsigned a, std::uint8_t* out) noexcept {
        const auto* id = s.active_identity();
        if (a == 1) { wr16(out, s.config_.vendor_id, true); return 2; }
        if (a == 2) { wr16(out, EtherNetIpConfig::device_type, true); return 2; }
        if (a == 3) { wr16(out, s.config_.product_code, true); return 2; }
        if (a == 4) { out[0] = s.config_.major_revision; out[1] = s.config_.minor_revision; return 2; }
        if (a == 5) { wr16(out, s.connected() ? 1 : 0, true); return 2; }
        if (a == 6) { wr32(out, id ? rd32(id->mac.data() + 2, true) : 0u, true); return 4; }
        if (a == 7) {
            const auto name = id ? text(id->product) : std::string_view{};
            const auto len = name.size() < 63 ? name.size() : 63u;
            out[0] = static_cast<std::uint8_t>(len);
            if (len) std::memcpy(out + 1, name.data(), len);
            return 1 + len;
        }
        return 0;
    }
    static std::size_t identity(const EtherNetIpServer& s, std::uint8_t* out) noexcept {
        std::size_t n = 0;
        for (unsigned i = 1; i <= 7; ++i)
            n += attr(s, i, out + n);
        return n;
    }
    static void sock_addr(const EtherNetIpServer& s, std::uint8_t* p, Endpoint local) noexcept {
        if (local.address == Ipv4Address{}) local.address = s.active_identity()->ip.address;
        std::memset(p, 0, 16);
        wr16(p, 2);
        wr16(p + 2, local.port);
        std::memcpy(p + 4, local.address.data(), 4);
    }
    static bool path_ok(const EtherNetIpServer& s, Bytes path) noexcept {
        const auto* p = path.data;
        std::size_t n = path.size;
        if (n >= 10 && p[0] == 0x34 && p[1] == 4) {
            const auto kv = rd16(p + 2, true), kt = rd16(p + 4, true), kc = rd16(p + 6, true);
            const unsigned maj = p[8] & 0x7fu;
            const bool compat = (p[8] & 0x80u) != 0;
            if ((kv && kv != s.config_.vendor_id) ||
                (kt && kt != EtherNetIpConfig::device_type) ||
                (kc && kc != s.config_.product_code) || (maj && maj != s.config_.major_revision) ||
                (p[9] && (compat ? p[9] > s.config_.minor_revision : p[9] != s.config_.minor_revision)))
                return false;
            p += 10;
            n -= 10;
        }
        return n == sizeof(asm_path) && !std::memcmp(p, asm_path, n);
    }
    static std::size_t conn_err(const EtherNetIpServer& s, std::uint8_t* out, std::uint16_t ext,
                                const std::uint8_t* owner) noexcept {
        const auto* img = s.process_image();
        out[2] = out[3] = 1;
        wr16(out + 4, ext, true);
        std::size_t pos = 6;
        if (ext == 0x0127 || ext == 0x0128) {
            ++out[3];
            const auto sz = ext == 0x0127 ? (6 + (img ? img->output_size() : 0))
                                          : (2 + (img ? img->inputs().size : 0));
            wr16(out + pos, static_cast<std::uint16_t>(sz), true);
            pos += 2;
        }
        std::memcpy(out + pos, owner, 8);
        wr16(out + pos + 8, 0, true);
        return pos + 10;
    }

    static std::size_t forward_open(EtherNetIpServer& s, Bytes req, std::uint8_t* out,
                                    Endpoint peer) noexcept {
        const auto* img = s.process_image();
        if (!img || req.size < 36 || req.size != 36u + 2u * req.data[35]) {
            out[2] = 0x13;
            return 4;
        }
        const auto* p = req.data;
        const auto ot = rd16(p + 26, true), to = rd16(p + 32, true);
        const auto crpi = rd32(p + 22, true), prpi = rd32(p + 28, true);
        const auto ok_rpi = [&](std::uint32_t r) {
            return r >= s.config_.min_rpi_us && r <= 3'200'000u;
        };
        std::uint16_t err = 0;
        if (s.connected()) err = 0x0106;
        else if (!path_ok(s, {p + 36, req.size - 36})) err = 0x012f;
        else if (p[34] != 1) err = 0x0103;
        else if (p[18] > 7) err = 0x0133;
        else if ((ot & 0xe200u) != 0x4000u || (to & 0xe200u) != 0x4000u || !rd32(p + 6, true))
            err = 0x0108;
        else if ((ot & 0x01ffu) != 6 + img->output_size()) err = 0x0127;
        else if ((to & 0x01ffu) != 2 + img->inputs().size) err = 0x0128;
        else if (!ok_rpi(crpi) || !ok_rpi(prpi)) err = 0x0111;
        if (err) return conn_err(s, out, err, p + 10);

        s.conn_ = {};
        s.conn_.consume_id = s.next_random() | 1u;
        s.conn_.produce_id = rd32(p + 6, true);
        if (s.conn_.consume_id == s.conn_.produce_id) s.conn_.consume_id ^= 2u;
        s.conn_.peer = peer;
        std::memcpy(s.conn_.owner.data(), p + 10, 8);
        s.conn_.rpi_us = prpi;
        s.conn_.timeout_us = static_cast<std::uint64_t>(crpi) << (2u + p[18]);

        wr32(out + 4, s.conn_.consume_id, true);
        wr32(out + 8, s.conn_.produce_id, true);
        std::memcpy(out + 12, s.conn_.owner.data(), 8);
        wr32(out + 20, crpi, true);
        wr32(out + 24, prpi, true);
        wr16(out + 28, 0, true);
        return 30;
    }

    static std::size_t cip(EtherNetIpServer& s, Bytes req, std::uint8_t* out, Endpoint peer) noexcept {
        const auto* img = s.process_image();
        std::memset(out, 0, 4);
        out[0] = req.size ? static_cast<std::uint8_t>(req.data[0] | 0x80u) : 0x80u;
        if (req.size < 2 || req.size < 2u + 2u * req.data[1]) { out[2] = 0x13; return 4; }
        const std::size_t path = 2u * req.data[1];
        if ((path != 4 && path != 6) || req.data[2] != 0x20 || req.data[4] != 0x24 ||
            (path == 6 && req.data[6] != 0x30)) {
            out[2] = 4;
            return 4;
        }
        const unsigned svc = req.data[0], cls = req.data[3], inst = req.data[5];
        const unsigned a = path == 6 ? req.data[7] : 0u;
        const Bytes body{req.data + 2 + path, req.size - 2 - path};

        if (cls == 6 && inst == 1 && path == 4) {
            if (svc == 0x54) return forward_open(s, body, out, peer);
            if (svc == 0x4e) {
                if (body.size < 12 || body.size != 12u + 2u * body.data[10]) { out[2] = 0x13; return 4; }
                const bool peer_ok = s.conn_.peer.address == Ipv4Address{} ||
                                     peer.address == Ipv4Address{} ||
                                     s.conn_.peer.address == peer.address;
                if (!s.connected() || std::memcmp(body.data + 2, s.conn_.owner.data(), 8) ||
                    !peer_ok || !path_ok(s, {body.data + 12, body.size - 12}))
                    return conn_err(s, out, 0x0107, body.data + 2);
                std::memcpy(out + 4, s.conn_.owner.data(), 8);
                wr16(out + 12, 0, true);
                s.conn_ = {};
                s.release();
                return 14;
            }
        } else if (cls == 1 && inst == 1) {
            if (svc == 0x01 && !a) return 4 + identity(s, out + 4);
            if (svc == 0x0e) {
                const auto n = attr(s, a, out + 4);
                if (!n) out[2] = 0x14;
                return 4 + n;
            }
        } else if (img && cls == 4 &&
                   (inst == EtherNetIpConfig::input_assembly ||
                    inst == EtherNetIpConfig::output_assembly) &&
                   svc == 0x0e) {
            const auto len =
                inst == EtherNetIpConfig::input_assembly ? img->inputs().size : img->output_size();
            if (a == 4) { wr16(out + 4, static_cast<std::uint16_t>(len), true); return 6; }
            if (a != 3) { out[2] = 0x14; return 4; }
            if (inst == EtherNetIpConfig::input_assembly) {
                std::memset(out + 4, 0, len);
                s.copy_inputs_to_wire({out + 4, len});
            } else {
                std::memcpy(out + 4, s.conn_.last_output.data(), len);
            }
            return 4 + len;
        } else {
            out[2] = 5;
            return 4;
        }
        out[2] = 8;
        return 4;
    }

    static std::size_t rr_data(EtherNetIpServer& s, Bytes req, std::uint8_t* out) noexcept {
        if (req.size < 16 || rd32(req.data, true) || rd16(req.data + 8, true) ||
            rd16(req.data + 10, true) || rd16(req.data + 12, true) != 0x00b2)
            return 0;
        const std::size_t cnt = rd16(req.data + 6, true), sz = rd16(req.data + 14, true);
        std::size_t pos = 16 + sz;
        if (cnt < 2 || cnt > 4 || pos > req.size) return 0;

        Endpoint peer = s.tcp_.peer_endpoint();
        peer.port = s.config_.io_local.port;
        for (std::size_t i = 2; i < cnt; ++i, pos += 20) {
            if (pos + 20 > req.size || rd16(req.data + pos + 2, true) != 16) return 0;
            const auto t = rd16(req.data + pos, true);
            if (t == 0x8001) {
                if (const auto port = rd16(req.data + pos + 6)) peer.port = port;
                if (peer.address == Ipv4Address{})
                    std::memcpy(peer.address.data(), req.data + pos + 8, 4);
            } else if (t != 0x8000) {
                return 0;
            }
        }
        if (pos != req.size) return 0;

        std::memset(out, 0, 16);
        wr16(out + 6, 2, true);
        wr16(out + 12, 0x00b2, true);
        const auto n = cip(s, {req.data + 16, sz}, out + 16, peer);
        wr16(out + 14, static_cast<std::uint16_t>(n), true);
        std::size_t total = 16 + n;
        if (out[16] == 0xd4 && !out[18]) {
            wr16(out + 6, 3, true);
            wr16(out + total, 0x8000, true);
            wr16(out + total + 2, 16, true);
            sock_addr(s, out + total + 4, s.config_.io_local);
            total += 20;
        }
        return total;
    }

    static std::size_t explicit_frame(EtherNetIpServer& s, Bytes req, std::uint8_t* out) noexcept {
        std::memcpy(out, req.data, hdr);
        std::uint32_t status = 0;
        std::size_t size = 0;
        const auto cmd = rd16(req.data, true);
        if (rd32(req.data + 8, true) || rd32(req.data + 20, true)) {
            status = 3;
        } else if (cmd == 0x0063) {
            if (req.size == hdr) {
                auto* b = out + hdr;
                wr16(b, 1, true);
                wr16(b + 2, 0x000c, true);
                wr16(b + 6, 1, true);
                sock_addr(s, b + 8, s.config_.tcp_local);
                size = 24 + identity(s, b + 24);
                b[size++] = 3;
                wr16(b + 4, static_cast<std::uint16_t>(size - 6), true);
            } else {
                status = 0x65;
            }
        } else if (cmd == 0x0004) {
            static constexpr std::uint8_t fields[]{1, 0, 0, 1, 20, 0, 1, 0, 0x20, 1};
            static constexpr char name[16] = "Communications";
            std::memcpy(out + hdr, fields, sizeof(fields));
            std::memcpy(out + hdr + sizeof(fields), name, sizeof(name));
            size = sizeof(fields) + sizeof(name);
        } else if (cmd == 0x0064) {
            wr16(out + hdr, 0, true);
            size = 2;
        } else if (cmd == 0x0065) {
            if (req.size != 28 || rd32(req.data + 24, true) != 1 || rd32(req.data + 4, true) ||
                s.session_) {
                status = 0x69;
            } else {
                s.session_ = s.next_random() | 1u;
                wr32(out + 4, s.session_, true);
                wr32(out + 24, 1, true);
                size = 4;
            }
        } else if (cmd == 0x0066 || cmd == 0x006f) {
            if (!s.session_ || s.session_ != rd32(req.data + 4, true)) status = 0x64;
            else if (cmd == 0x0066) return 0;
            else if (!(size = rr_data(s, {req.data + hdr, req.size - hdr}, out + hdr)))
                status = 0x65;
        } else {
            status = 1;
        }
        wr16(out + 2, static_cast<std::uint16_t>(size), true);
        wr32(out + 8, status, true);
        return hdr + size;
    }

    static void poll_tcp(EtherNetIpServer& s, std::uint64_t now_us) noexcept {
        auto& stream = s.stream_;
        if (stream.idle_expired(now_us, s.config_.tcp_idle_timeout_us)) return close_tcp(s);
        if (!stream.tx_len) {
            const auto status = stream.receive_frame(s.tcp_, s.tcp_rx_, now_us, hdr,
                [](const auto* p) { return hdr + rd16(p + 2, true); });
            if (status == IoStatus::would_block) return;
            if (status != IoStatus::ok) return close_tcp(s);
            stream.tx_len = explicit_frame(s, {s.tcp_rx_.data(), stream.rx_len}, s.tcp_tx_.data());
            stream.rx_len = 0;
            if (!stream.tx_len) return close_tcp(s);
        }
        if (!stream.send_pending(s.tcp_, s.tcp_tx_.data(), now_us)) close_tcp(s);
    }

    static void poll_io(EtherNetIpServer& s, std::uint64_t now_us) noexcept {
        if (s.discovery_) {
            std::array<std::uint8_t, 128> req{};
            std::array<std::uint8_t, 160> res{};
            Endpoint from{};
            const auto rx = s.discovery_->receive({req.data(), req.size()}, from);
            if (rx.status == IoStatus::ok && rx.size == hdr && rd16(req.data(), true) == 0x0063 &&
                !rd16(req.data() + 2, true) && !rd32(req.data() + 8, true) &&
                !rd32(req.data() + 20, true))
                if (const auto n = explicit_frame(s, {req.data(), rx.size}, res.data()))
                    s.discovery_->send({res.data(), n}, from);
        }
        const auto* img = s.process_image();
        if (!img) return;
        const auto in_b = img->inputs().size, out_b = img->output_size();
        const std::size_t ot_b = 6 + out_b, to_b = 2 + in_b;

        for (int i = 0; i < 8; ++i) {
            Endpoint from{};
            const auto rx = s.io_.receive({s.io_buf_.data(), s.io_buf_.size()}, from);
            if (rx.status != IoStatus::ok) break;
            if (!s.connected()) continue;
            const auto* p = s.io_buf_.data();
            const bool peer_ok =
                s.conn_.peer.address == Ipv4Address{} || from.address == s.conn_.peer.address;
            if (rx.size == 18 + ot_b && peer_ok && rd16(p, true) == 2 &&
                rd16(p + 2, true) == 0x8002 && rd16(p + 4, true) == 8 &&
                rd32(p + 6, true) == s.conn_.consume_id && rd16(p + 14, true) == 0x00b1 &&
                rd16(p + 16, true) == ot_b) {
                if (s.conn_.peer.address == Ipv4Address{}) s.conn_.peer.address = from.address;
                const auto seq = rd32(p + 10, true);
                if (!s.conn_.received || static_cast<std::int32_t>(seq - s.conn_.rx_seq) > 0) {
                    const auto data = rd16(p + 18, true);
                    const bool run = (rd32(p + 20, true) & 1u) != 0;
                    if (!s.conn_.received) s.touch(now_us, s.conn_.timeout_us);
                    if (!s.conn_.received || static_cast<std::int16_t>(data - s.conn_.data_seq) > 0 ||
                        run != s.conn_.running) {
                        std::memcpy(s.conn_.last_output.data(), p + 24, out_b);
                        s.conn_.data_seq = data;
                        s.conn_.running = run;
                    }
                    s.conn_.rx_seq = seq;
                    s.conn_.received = true;
                    s.accept_outputs({s.conn_.last_output.data(), out_b}, s.conn_.running, now_us);
                }
            }
        }
        if (!s.connected() || s.conn_.peer.address == Ipv4Address{} || now_us < s.conn_.next_tx_us)
            return;
        s.conn_.next_tx_us += ((now_us - s.conn_.next_tx_us) / s.conn_.rpi_us + 1) * s.conn_.rpi_us;
        auto* p = s.io_buf_.data();
        wr16(p, 2, true);
        wr16(p + 2, 0x8002, true);
        wr16(p + 4, 8, true);
        wr32(p + 6, s.conn_.produce_id, true);
        wr32(p + 10, ++s.conn_.tx_seq, true);
        wr16(p + 14, 0x00b1, true);
        wr16(p + 16, static_cast<std::uint16_t>(to_b), true);
        wr16(p + 18, static_cast<std::uint16_t>(s.conn_.tx_seq), true);
        std::memset(p + 20, 0, in_b);
        s.copy_inputs_to_wire({p + 20, in_b});
        s.io_.send({p, 18 + to_b}, s.conn_.peer);
    }
};

EtherNetIpServer::EtherNetIpServer(TcpPort& tcp, UdpPort& io, EtherNetIpConfig cfg,
                                   UdpPort* disc, const Identity* fb) noexcept
    : CyclicDriver(fb), tcp_(tcp), io_(io), discovery_(disc), config_(cfg) {}

bool EtherNetIpServer::matches(const ProcessImage& img) const noexcept {
    const auto in = img.inputs().size, out = img.output_size();
    return active_identity() && config_.tcp_local.port && config_.io_local.port &&
           config_.vendor_id && config_.product_code && config_.major_revision >= 1 &&
           config_.major_revision <= 127 && config_.min_rpi_us >= 1000 &&
           config_.min_rpi_us <= 3'200'000 && config_.tcp_idle_timeout_us && in >= 1 &&
           in <= EtherNetIpConfig::max_bytes && out >= 1 && out <= EtherNetIpConfig::max_bytes;
}
bool EtherNetIpServer::on_start(std::uint64_t now_us) noexcept {
    const auto tcp = local_endpoint(config_.tcp_local);
    if (!tcp_.listen(tcp)) return false;
    io_started_ = true;
    if (!io_.bind(local_endpoint(config_.io_local))) return false;
    discovery_started_ = discovery_ != nullptr;
    if (discovery_ && !discovery_->bind_discovery(tcp)) return false;
    seed_random(now_us);
    return true;
}
void EtherNetIpServer::on_stop() noexcept {
    EipImpl::close_tcp(*this);
    tcp_.stop();
    if (io_started_) io_.stop();
    if (discovery_started_) discovery_->stop();
    io_started_ = discovery_started_ = false;
}
void EtherNetIpServer::on_timeout() noexcept { conn_ = {}; }
void EtherNetIpServer::on_poll(std::uint64_t now_us) noexcept {
    EipImpl::poll_tcp(*this, now_us);
    // Reserve Class 1 I/O only after the entire Forward_Open reply has been sent.
    if (conn_.consume_id && !connected() && !stream_.tx_len) {
        conn_.next_tx_us = now_us;
        if (!establish(now_us, std::max<std::uint64_t>(conn_.timeout_us, 10'000'000))) conn_ = {};
    }
    EipImpl::poll_io(*this, now_us);
}

#endif
#endif

// Modbus TCP server -----------------------------------------------------------

#if PEM_ENABLE_MODBUSTCP

namespace {
constexpr std::size_t mb_prefix = 6, mb_regs = 65'536;
bool valid_map(Bytes m) noexcept {
    return (!m.size || m.data) && !(m.size & 1u) && m.size <= mb_regs * 2;
}
} // namespace

ModbusTcpServer::ModbusTcpServer(TcpPort& port, ModbusTcpConfig cfg, MutableBytes staging) noexcept
    : port_(port), config_(cfg), staging_(staging) {
    if (!staging.data && !staging.size) staging_ = {local_storage_.data(), local_storage_.size()};
}
bool ModbusTcpServer::start(ProcessImage& img, std::uint64_t) noexcept {
    const auto in = img.inputs(), out = img.outputs();
    if (image_ || !img.valid_storage() || !config_.local.port || !config_.writer_timeout_us ||
        !config_.idle_timeout_us || !valid_map(in) || !valid_map(out) || (!in.size && !out.size) ||
        (config_.staged_commit && out.size == mb_regs * 2) || !staging_.data ||
        staging_.size < out.size || img.overlaps(staging_))
        return false;
    if (!port_.listen(local_endpoint(config_.local))) {
        port_.stop();
        return false;
    }
    image_ = &img;
    return true;
}
void ModbusTcpServer::stop() noexcept {
    if (!image_) return;
    disconnect();
    port_.stop();
    image_ = nullptr;
}
void ModbusTcpServer::disconnect() noexcept {
    if (writer_active_) image_->invalidate_outputs(kind());
    stream_.close(port_);
    writer_active_ = false;
    staged_bytes_ = 0;
}
void ModbusTcpServer::poll(std::uint64_t now_us) noexcept {
    if (!image_) return;
    if (stream_.idle_expired(now_us, config_.idle_timeout_us)) return disconnect();
    if (writer_active_ && now_us >= written_us_ && now_us - written_us_ >= config_.writer_timeout_us) {
        image_->invalidate_outputs(kind());
        writer_active_ = false;
    }
    if (staged_bytes_ && now_us >= stage_started_us_ &&
        now_us - stage_started_us_ >= config_.writer_timeout_us)
        staged_bytes_ = 0;

    if (!stream_.tx_len) {
        const auto status = stream_.receive_frame(port_, adu_, now_us, mb_prefix, [](const auto* p) {
            const auto len = rd16(p + 4);
            return rd16(p + 2) || len < 2 ? 0u : mb_prefix + len;
        });
        if (status == IoStatus::would_block) return;
        if (status != IoStatus::ok) return disconnect();
        if (adu_[6] == config_.unit_id) handle_request(now_us);
        stream_.rx_len = 0;
    }
    if (stream_.tx_len && !stream_.send_pending(port_, adu_.data(), now_us)) disconnect();
}
void ModbusTcpServer::reply(std::size_t size) noexcept {
    wr16(&adu_[4], static_cast<std::uint16_t>(size - mb_prefix));
    stream_.tx_len = size;
}
void ModbusTcpServer::exception(std::uint8_t code) noexcept {
    adu_[7] |= 0x80;
    adu_[8] = code;
    reply(9);
}
void ModbusTcpServer::handle_request(std::uint64_t now_us) noexcept {
    if (adu_[7] == 0x03 || adu_[7] == 0x04) read_registers();
    else if (adu_[7] == 0x06 || adu_[7] == 0x10) write_registers(now_us);
    else exception(0x01);
}
void ModbusTcpServer::read_registers() noexcept {
    if (stream_.rx_len != 12) return exception(0x03);
    const std::size_t off = rd16(&adu_[8]) * 2u, cnt = rd16(&adu_[10]);
    if (!cnt || cnt > 125) return exception(0x03);
    const bool in = adu_[7] == 0x04;
    const auto src = in ? image_->inputs() : image_->outputs();
    if (off + 2 * cnt > src.size) return exception(0x02);
    if (!(in ? image_->inputs_valid() : image_->outputs_valid())) return exception(0x04);
    adu_[8] = static_cast<std::uint8_t>(cnt * 2);
    std::memcpy(&adu_[9], src.data + off, cnt * 2);
    if (image_->byte_swap()) swap16(&adu_[9], cnt * 2);
    reply(9 + cnt * 2);
}
bool ModbusTcpServer::publish(std::uint64_t now_us) noexcept {
    if (!image_->write_outputs(kind(), {staging_.data, image_->output_size()}, now_us)) {
        exception(0x04);
        return false;
    }
    written_us_ = now_us;
    writer_active_ = true;
    staged_bytes_ = 0;
    return true;
}
void ModbusTcpServer::write_registers(std::uint64_t now_us) noexcept {
    const bool single = adu_[7] == 0x06;
    if (single ? stream_.rx_len != 12 : stream_.rx_len < 13) return exception(0x03);
    const std::size_t off = rd16(&adu_[8]) * 2u, cnt = single ? 1u : rd16(&adu_[10]), bytes = cnt * 2;
    if (!single && (!cnt || cnt > 123 || adu_[12] != bytes || stream_.rx_len != 13 + bytes))
        return exception(0x03);
    const auto out = image_->outputs();
    if (config_.staged_commit && single && out.size && off == out.size) {
        const auto cmd = rd16(&adu_[10]);
        if (cmd == 0) staged_bytes_ = 0;
        else if (cmd != 1 || staged_bytes_ != out.size) return exception(0x03);
        else if (!publish(now_us)) return;
    } else {
        if (off + bytes > out.size) return exception(0x02);
        const auto* val = &adu_[single ? 10 : 13];
        if (config_.staged_commit) {
            if (off == 0) stage_started_us_ = now_us;
            else if (off != staged_bytes_) return exception(0x02);
            std::memcpy(staging_.data + off, val, bytes);
            staged_bytes_ = off + bytes;
        } else {
            if (image_->outputs_valid()) {
                std::memcpy(staging_.data, out.data, out.size);
                if (image_->byte_swap()) swap16(staging_.data, out.size);
            } else {
                std::memset(staging_.data, 0, out.size);
            }
            std::memcpy(staging_.data + off, val, bytes);
            if (!publish(now_us)) return;
        }
    }
    reply(12);
}

#endif

// Device and link lifecycle ---------------------------------------------------

namespace {
constexpr std::uint64_t driver_retry_interval_us = 500'000;
bool equal_ip(const IpSuite& a, const IpSuite& b) noexcept {
    return a.address == b.address && a.mask == b.mask && a.gateway == b.gateway;
}
bool valid_identity(const Identity& id) noexcept {
    const auto& s = id.station;
    const auto end = std::find(s.begin(), s.end(), '\0');
    return id.mac != MacAddress{} && !(id.mac[0] & 1u) &&
           std::find(id.product.begin(), id.product.end(), '\0') != id.product.end() &&
           end != s.end() &&
           (end == s.begin() || valid_station_name({s.data(), static_cast<std::size_t>(end - s.begin())})) &&
           valid_ip_suite(id.ip);
}
} // namespace

Device::Device(const Identity& id, EthernetPort& eth, NetworkConfig& net, MutableBytes in,
               MutableBytes out) noexcept
    : identity_(id), network_(net), image_(in, out), dcp_(identity_, eth, *this),
      valid_(image_.valid_storage() && valid_identity(identity_)) {}

BusDriver::~BusDriver() {
    if (owner_) owner_->detach();
}
const Identity* BusDriver::owner_identity() const noexcept {
    return owner_ ? &owner_->identity() : nullptr;
}
Endpoint BusDriver::local_endpoint(Endpoint configured) const noexcept {
    if (owner_ && configured.address == Ipv4Address{}) configured.address = owner_->identity().ip.address;
    return configured;
}
Device::~Device() {
    stop_driver();
    detach();
}
void Device::detach() noexcept {
    if (!driver_) return;
    if (running_) image_.activate(Bus::none);
    running_ = false;
    driver_->owner_ = nullptr;
    driver_ = nullptr;
}
DeviceStatus Device::status() const noexcept {
    return {driver_ ? driver_->kind() : Bus::none,
            link_up_,
            running_,
            running_ && driver_->connected(),
            running_ && driver_->controls_outputs(),
            image_.output_state(),
            rejected_,
            dcp_.tx_failures(),
            start_failures_};
}
bool Device::start_driver(std::uint64_t now_us) noexcept {
    if (!driver_ || !link_up_ || running_) return true;
    if (identity_.ip.address == Ipv4Address{} && driver_->needs_device_ip()) return true;
    image_.activate(driver_->kind());
    running_ = driver_->start(image_, now_us);
    if (!running_) {
        ++start_failures_;
        failed_at_us_ = now_us;
        image_.activate(Bus::none);
    }
    return running_;
}
void Device::stop_driver() noexcept {
    if (!running_) return;
    running_ = false;
    image_.activate(Bus::none);
    driver_->stop();
}
bool Device::select(BusDriver* d, std::uint64_t now_us) noexcept {
    if (!valid_ || (d && d->kind() == Bus::none)) return false;
    if (d && ((!PEM_ENABLE_MODBUSTCP && d->kind() == Bus::modbus_tcp) ||
              (!PEM_ENABLE_ETHERNETIP && d->kind() == Bus::ethernet_ip) ||
              (!PEM_ENABLE_PROFINET && d->kind() == Bus::profinet)))
        return false;
    if (d && d->owner_ && d->owner_ != this) return false;
    if (d != driver_) {
        stop_driver();
        detach();
        driver_ = d;
        if (driver_) driver_->owner_ = this;
    }
    if (start_driver(now_us)) return true;
    detach();
    return false;
}
bool Device::set_byte_swap(bool enabled) noexcept {
    if (!valid_) return false;
    if (enabled == image_.byte_swap_) return true;
    if (running_ || (enabled && ((image_.inputs().size | image_.output_size()) & 1u))) return false;
    image_.byte_swap_ = enabled;
    return true;
}
bool Device::set_link(bool up, std::uint64_t now_us) noexcept {
    if (!valid_) return false;
    link_up_ = up;
    if (!up) {
        stop_driver();
        dcp_.cancel_pending_replies();
        return true;
    }
    return start_driver(now_us);
}
bool Device::sync_local_ip(const IpSuite& ip, std::uint64_t now_us) noexcept {
    if (!valid_ || !valid_ip_suite(ip)) return false;
    if (!equal_ip(identity_.ip, ip)) {
        stop_driver();
        identity_.ip = ip;
    }
    return start_driver(now_us);
}
bool Device::receive(Bytes f, std::uint64_t now_us) noexcept {
    if (!link_up_ || f.size > max_frame_size) return false;
    const auto h = ethernet_header(f);
    if (!h.payload_offset || f.size > h.payload_offset + 1500) return false;
    if (h.ether_type == 0x8892) {
        if (f.size < h.payload_offset + 2) return false;
        const auto* id = f.data + h.payload_offset;
        if (id[0] == 0xfe && (id[1] == 0xfd || id[1] == 0xfe)) {
            dcp_.receive(f, now_us);
            if (rebind_) {
                rebind_ = false;
                stop_driver();
                start_driver(now_us);
            }
            return true;
        }
    } else if (h.ether_type != 0x88cc) {
        return false;
    }
    return running_ && driver_->kind() == Bus::profinet && driver_->receive(f, now_us);
}
void Device::poll(std::uint64_t now_us) noexcept {
    if (!link_up_) return;
    if (driver_ && !running_ && now_us >= failed_at_us_ &&
        now_us - failed_at_us_ >= driver_retry_interval_us)
        start_driver(now_us);
    if (running_) driver_->poll(now_us);
    dcp_.poll(now_us);
}
bool Device::apply(const NetworkChange& ch) noexcept {
    if (!dcp_write_enabled_ || (running_ && driver_->controls_outputs()) || image_.outputs_valid() ||
        !network_.apply(ch)) {
        ++rejected_;
        return false;
    }
    rebind_ = ch.reset || (ch.set_ip && !equal_ip(identity_.ip, ch.ip));
    return true;
}
void Device::on_dcp_signal() noexcept { network_.on_dcp_signal(); }

} // namespace pem
