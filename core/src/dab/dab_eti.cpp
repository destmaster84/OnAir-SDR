// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Kristijonas Adomaitis and OnAir contributors

// ETI(NI) and EDI decoding and the file / network input (see dab_eti.h). Written from ETS 300 799, TS 102 693 and TS 102 821.
#include "dect2/dab/dab_eti.h"
#include "../net/netcompat.h"
#include "dect2/common/crc.h"
#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <deque>
#include <map>
#include <mutex>
#include <thread>

namespace dect2::dabin {
namespace {

uint32_t be16(const uint8_t* p) { return (uint32_t)p[0] << 8 | p[1]; }
uint32_t be24(const uint8_t* p) { return (uint32_t)p[0] << 16 | (uint32_t)p[1] << 8 | p[2]; }
uint32_t be32(const uint8_t* p) { return be16(p) << 16 | be16(p + 2); }
bool crcOk(const uint8_t* d, size_t n, const uint8_t* field) { return crc::crc16Genibus(d, n) == be16(field); }

bool isSync(const uint8_t* p) {   // FSYNC, alternating from frame to frame
    const uint32_t s = be24(p);
    return s == 0x073AB6 || s == 0xF8C549;
}
// the length of the ETI(NI) frame that starts at d (ERR byte) without its padding; 0: the header is not one (needs n >= 8 and, then, the whole header)
size_t etiLength(const uint8_t* d, size_t n, bool& more) {
    more = false;
    if (n < 8) { more = true; return 0; }
    if (!isSync(d + 1)) return 0;
    const size_t nst = d[5] & 0x7F, fl = be16(d + 6) & 0x7FF, head = 8 + 4 * nst + 4;
    if (nst > 64 || 8 + 4 * fl + 8 > 6144 || 4 * fl < 4 * nst + 4) return 0;
    if (n < head) { more = true; return 0; }
    if (!crcOk(d + 4, 4 + 4 * nst + 2, d + head - 2)) return 0;
    return 8 + 4 * fl + 8;
}

// ---- GF(256) for the PFT's RS(255,207), field polynomial 0x11D, generator roots alpha^1 .. alpha^48
struct Gf {
    uint8_t exp[512]; int log[256];
    Gf() {
        int x = 1;
        for (int i = 0; i < 255; i++) { exp[i] = exp[i + 255] = (uint8_t)x; log[x] = i; x <<= 1; if (x & 0x100) x ^= 0x11D; }
        exp[510] = exp[511] = 1; log[0] = 0;
    }
    uint8_t mul(uint8_t a, uint8_t b) const { return a && b ? exp[log[a] + log[b]] : 0; }
    uint8_t inv(uint8_t a) const { return exp[255 - log[a]]; }
};
const Gf& gf() { static const Gf g; return g; }

// Fill in the erased bytes of one code word of 255 (positions 0 = first byte). Erasures only: a UDP datagram arrives whole or not at all.
bool rsFill(uint8_t* cw, const std::vector<int>& erased) {
    const int e = (int)erased.size();
    if (e == 0) return true;
    if (e > 48) return false;
    const Gf& G = gf();
    for (int p : erased) cw[p] = 0;
    // syndromes of the word with zeros in the holes; the missing values v solve sum_k v_k X_k^j = S_j (j = 1 .. e), X_k = alpha^(254 - position)
    std::vector<uint8_t> m((size_t)e * (size_t)(e + 1));
    for (int j = 0; j < e; j++) {
        uint8_t s = 0;
        const uint8_t a = G.exp[j + 1];
        for (int i = 0; i < 255; i++) s = (uint8_t)(G.mul(s, a) ^ cw[i]);
        for (int k = 0; k < e; k++) m[(size_t)j * (e + 1) + k] = G.exp[((254 - erased[(size_t)k]) * (j + 1)) % 255];
        m[(size_t)j * (e + 1) + e] = s;
    }
    for (int c = 0; c < e; c++) {
        int piv = c;
        while (piv < e && !m[(size_t)piv * (e + 1) + c]) piv++;
        if (piv == e) return false;
        for (int k = 0; k <= e; k++) std::swap(m[(size_t)piv * (e + 1) + k], m[(size_t)c * (e + 1) + k]);
        const uint8_t iv = G.inv(m[(size_t)c * (e + 1) + c]);
        for (int k = 0; k <= e; k++) m[(size_t)c * (e + 1) + k] = G.mul(m[(size_t)c * (e + 1) + k], iv);
        for (int r = 0; r < e; r++) {
            const uint8_t f = m[(size_t)r * (e + 1) + c];
            if (r == c || !f) continue;
            for (int k = 0; k <= e; k++) m[(size_t)r * (e + 1) + k] ^= G.mul(f, m[(size_t)c * (e + 1) + k]);
        }
    }
    for (int k = 0; k < e; k++) cw[erased[(size_t)k]] = m[(size_t)k * (e + 1) + e];
    return true;
}

struct Partial {
    uint32_t fcount = 0;
    bool fec = false;
    int rsk = 0, rsz = 0;
    std::map<uint32_t, std::vector<uint8_t>> frags;
    size_t bytes = 0;
    std::vector<uint8_t> af;           // rebuilt, waiting for its turn
};

}  // namespace

bool parseEtiNi(const uint8_t* d, size_t n, EtiFrame& out, std::string* why) {
    auto fail = [&](const char* w) { if (why) *why = w; return false; };
    bool more = false;
    const size_t len = etiLength(d, n, more);
    if (!len) return fail("no ETI(NI) frame header (sync word or header CRC)");
    if (n < len - 4) return fail("the ETI frame is cut short");
    const int nst = d[5] & 0x7F;
    const bool ficf = d[5] & 0x80;
    EtiFrame f;
    f.fct = d[4]; f.fctMod = 250;
    f.fp = d[6] >> 5; f.mid = (d[6] >> 3) & 3;
    if (8 + 4 * (size_t)nst + 2 <= n) f.mnsc = (uint16_t)(d[8 + 4 * nst] | d[9 + 4 * nst] << 8);
    size_t pos = 8 + 4 * (size_t)nst + 4;
    const size_t mstStart = pos;
    if (ficf) {
        const size_t ficBytes = f.mid == 3 ? 128 : 96;
        if (pos + ficBytes > n) return fail("the ETI frame is cut short");
        f.fic.assign(d + pos, d + pos + ficBytes);
        pos += ficBytes;
    }
    for (int i = 0; i < nst; i++) {
        const uint8_t* s = d + 8 + 4 * i;
        EtiStream st;
        st.scid = s[0] >> 2; st.sad = (int)((s[0] & 3) << 8 | s[1]); st.tpl = s[2] >> 2;
        const size_t bytes = 8 * (size_t)((s[2] & 3) << 8 | s[3]);
        if (pos + bytes > n) return fail("a sub-channel is longer than the ETI frame");
        st.data.assign(d + pos, d + pos + bytes);
        pos += bytes;
        f.streams.push_back(std::move(st));
    }
    if (pos + 4 > n) return fail("the ETI frame is cut short");
    if (!crcOk(d + mstStart, pos - mstStart, d + pos)) return fail("wrong CRC over the ETI payload");
    pos += 4;                                             // EOF: CRC and RFU
    if (pos + 4 <= n) f.tist = be24(d + pos + 1);         // TIST (the first byte is rfa)
    out = std::move(f);
    return true;
}

struct Decoder::Impl {
    Sink sink;
    DecodeStats st;
    std::vector<uint8_t> acc;                 // stream bytes not yet used
    std::map<uint16_t, Partial> pft;
    bool started = false;
    uint16_t next = 0, newest = 0;            // the packet to hand on next, and the newest one seen
    // how far behind the newest packet one is still waited for: a sender spreads a packet's fragments over later frames (ODR-DabMux: about 15)
    static constexpr int kWait = 48;

    FrameClock clock;
    void deliver(EtiFrame f) { st.frames++; clock.stamp(f); if (sink) sink(f); }

    // ---- EDI: one AF packet of exactly n bytes
    void af(const uint8_t* d, size_t n) {
        if (n < 12 || d[0] != 'A' || d[1] != 'F') return;
        const size_t len = be32(d + 2);
        if (len > n - 12) { st.crcBad++; return; }
        if ((d[8] & 0x80) && !crcOk(d, 10 + len, d + 10 + len)) { st.crcBad++; return; }
        if (d[9] != 'T') return;
        st.edi = true;
        EtiFrame f;
        f.fctMod = 5000;
        bool haveDeti = false;
        std::map<int, EtiStream> est;
        const uint8_t* p = d + 10;
        size_t left = len;
        while (left >= 8) {
            const uint64_t bits = be32(p + 4);
            const size_t bytes = (size_t)((bits + 7) / 8);
            if (bytes > left - 8) break;
            const uint8_t* v = p + 8;
            if (!memcmp(p, "deti", 4) && bytes >= 6) {
                const bool atstf = v[0] & 0x80, ficf = v[0] & 0x40, rfudf = v[0] & 0x20;
                f.fct = (v[0] & 0x1F) * 250 + v[1];
                f.mid = v[3] >> 6; f.fp = (v[3] >> 3) & 7;
                size_t q = 6;
                if (atstf) {
                    if (bytes < q + 8) return;
                    f.utco = v[q]; f.utcSeconds = be32(v + q + 1); f.tist = be24(v + q + 5); f.hasUtc = true;
                    q += 8;
                }
                const size_t tail = rfudf ? 3 : 0;
                if (ficf) {
                    if (bytes < q + tail) return;
                    f.fic.assign(v + q, v + bytes - tail);
                }
                haveDeti = true;
            } else if (!memcmp(p, "est", 3) && bytes >= 3) {
                EtiStream s;
                s.scid = v[0] >> 2; s.sad = (int)((v[0] & 3) << 8 | v[1]); s.tpl = v[2] >> 2;
                s.data.assign(v + 3, v + bytes);
                if (s.data.size() % 8 == 0) est[p[3]] = std::move(s);
            }
            p += 8 + bytes;
            left -= 8 + bytes;
        }
        if (!haveDeti) return;
        for (auto& e : est) f.streams.push_back(std::move(e.second));
        deliver(f);
    }

    // ---- PFT
    static int age(uint16_t a, uint16_t b) { return (int16_t)(uint16_t)(a - b); }   // > 0: a is newer than b

    // rebuild one packet from its fragments into pa.af; false: not enough of them
    bool rebuild(Partial& pa) {
        const size_t f = pa.fcount;
        std::vector<uint8_t> out;
        if (!pa.fec) {
            if (pa.frags.size() != f) return false;
            for (auto& x : pa.frags) out.insert(out.end(), x.second.begin(), x.second.end());
        } else {
            size_t sz = 0;
            for (auto& x : pa.frags) sz = std::max(sz, x.second.size());
            const size_t word = (size_t)pa.rsk + 48, chunks = sz * f / word;
            if (!chunks || pa.rsk > 207 || chunks * (size_t)pa.rsk < (size_t)pa.rsz) return false;
            std::vector<const std::vector<uint8_t>*> frag(f, nullptr);
            for (auto& x : pa.frags) frag[x.first] = &x.second;
            for (size_t c = 0; c < chunks; c++) {
                uint8_t cw[255] = {};
                std::vector<int> erased;
                for (size_t i = 0; i < word; i++) {
                    const size_t at = c * word + i, fi = at % f, off = at / f;
                    const int pos = i < (size_t)pa.rsk ? (int)i : (int)(207 + i - (size_t)pa.rsk);   // the shortened data is padded with zeros before the parity
                    if (frag[fi] && off < frag[fi]->size()) cw[pos] = (*frag[fi])[off];
                    else erased.push_back(pos);
                }
                if (!rsFill(cw, erased)) return false;
                out.insert(out.end(), cw, cw + pa.rsk);
            }
            out.resize(out.size() - (size_t)pa.rsz);
            if (pa.frags.size() != f) st.pftRecovered++;
        }
        pa.af = std::move(out);
        return !pa.af.empty();
    }

    // hand the packets on in order; one that stays incomplete is waited for until kWait newer ones have started (all: the end of the input)
    void release(bool all) {
        while (started && age(newest, next) >= 0) {
            auto it = pft.find(next);
            const bool overdue = all || age(newest, next) >= kWait;
            if (it != pft.end() && !it->second.af.empty()) af(it->second.af.data(), it->second.af.size());
            else if (!overdue) return;
            else if (it != pft.end() && rebuild(it->second)) af(it->second.af.data(), it->second.af.size());
            else st.pftLost++;
            if (it != pft.end()) pft.erase(it);
            next++;
        }
    }

    // the length of the PF packet at d, 0: not one. more: need more bytes to say
    static size_t pfLength(const uint8_t* d, size_t n, bool& more, size_t* headLen = nullptr) {
        more = false;
        if (n < 12) { more = true; return 0; }
        if (d[0] != 'P' || d[1] != 'F') return 0;
        const uint32_t w = be16(d + 10);
        const size_t head = 12 + ((w & 0x8000) ? 2 : 0) + ((w & 0x4000) ? 4 : 0) + 2;
        if (n < head) { more = true; return 0; }
        if (!crcOk(d, head - 2, d + head - 2)) return 0;
        if (headLen) *headLen = head;
        return head + (w & 0x3FFF);
    }

    void pf(const uint8_t* d, size_t n) {
        bool more = false;
        size_t head = 0;
        const size_t len = pfLength(d, n, more, &head);
        if (!len || len > n) { st.crcBad++; return; }
        st.edi = true;
        const uint16_t seq = (uint16_t)be16(d + 2);
        const uint32_t idx = be24(d + 4), count = be24(d + 7), w = be16(d + 10);
        if (!count || idx >= count || count > 1024) return;
        if (!started || age(seq, next) < -512 || age(seq, next) > 512) {   // the first one, or the sender has started again
            pft.clear(); started = true; next = newest = seq;
        }
        if (age(seq, next) < 0) return;                    // a late or repeated fragment of a packet already dealt with
        if (age(seq, newest) > 0) newest = seq;
        Partial& pa = pft[seq];
        pa.fcount = count; pa.fec = w & 0x8000;
        if (pa.fec) { pa.rsk = d[12]; pa.rsz = d[13]; }
        if (pa.af.empty() && !pa.frags.count(idx) && pa.bytes <= 200000) {
            pa.frags[idx].assign(d + head, d + len);
            pa.bytes += len - head;
            if (pa.frags.size() == count) rebuild(pa);
        }
        release(false);
    }

    // ---- a byte stream: AF, PF or ETI, resynchronising on anything else
    void drain() {
        size_t pos = 0;
        while (acc.size() - pos >= 12) {
            const uint8_t* d = acc.data() + pos;
            const size_t n = acc.size() - pos;
            bool more = false;
            if (d[0] == 'A' && d[1] == 'F') {
                const size_t len = 12 + (size_t)be32(d + 2);
                if (len <= 65536) {
                    if (n < len) break;
                    const uint64_t bad = st.crcBad;
                    af(d, len);
                    pos += st.crcBad == bad ? len : 2;
                    continue;
                }
            } else if (d[0] == 'P' && d[1] == 'F') {
                const size_t len = pfLength(d, n, more);
                if (more || (len && n < len)) break;
                if (len) { pf(d, len); pos += len; continue; }
            } else if (isSync(d + 1)) {
                const size_t len = etiLength(d, n, more);
                if (more || (len && n < len)) break;
                if (len) {
                    EtiFrame f;
                    if (parseEtiNi(d, len, f)) { st.edi = false; deliver(f); pos += len; continue; }
                    st.crcBad++;
                }
            }
            if (d[0] != 0x55) st.junkBytes++;       // 0x55: the padding of a 6144-byte ETI(NI) frame
            pos++;
        }
        acc.erase(acc.begin(), acc.begin() + (long)pos);
    }
};

namespace {
// days since 1970-01-01 of a date of the Gregorian calendar
int64_t daysFromCivil(int y, int m, int d) {
    y -= m <= 2;
    const int era = y / 400, yoe = y - era * 400;
    const int doy = (153 * (m > 2 ? m - 3 : m + 9) + 2) / 5 + d - 1;
    return (int64_t)era * 146097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719468;
}
int bcd(int v) { return (v >> 4) * 10 + (v & 15); }
}  // namespace

void FrameClock::stamp(EtiFrame& f) {
    f.timeNs = -1;
    if (f.tist == 0xFFFFFF) return;
    const int64_t frac = (int64_t)f.tist * 1000000000 / 16384000;
    if (f.hasUtc) {                                        // EDI: seconds since 2000 that include the leap second offset
        if (f.utcSeconds) f.timeNs = (946684800 + (int64_t)f.utcSeconds - f.utco) * 1000000000 + frac;
        return;
    }
    if (lastTist_ != 0xFFFFFF && f.tist < lastTist_) {     // into the next second: the MNSC of the next two rounds is not yet about it
        if (sec_ >= 0) sec_++;
        hold_ = 2;
    }
    lastTist_ = f.tist;
    const int q = f.fp & 3;
    if (q == 0) have_ = 0;
    if (q == have_) { word_[q] = f.mnsc; have_++; }
    if (q == 3 && have_ == 4) {
        // words: type and identifier (both 0: the time), seconds and minutes (top bit: synchronised to the frames), hour and day, month and year
        const bool isTime = (word_[0] & 0xFF) == 0, synced = word_[1] & 0x8000;
        if (isTime && synced) {
            if (hold_ > 0) hold_--;
            else {
                const int s = word_[1] & 0x7F, mi = (word_[1] >> 8) & 0x7F, h = word_[2] & 0xFF, d = word_[2] >> 8, mo = word_[3] & 0xFF, y = word_[3] >> 8;
                sec_ = daysFromCivil(2000 + bcd(y), bcd(mo), bcd(d)) * 86400 + bcd(h) * 3600 + bcd(mi) * 60 + bcd(s);
            }
        }
    }
    if (sec_ >= 0) f.timeNs = sec_ * 1000000000 + frac;
}

Decoder::Decoder(Sink sink) : p_(std::make_unique<Impl>()) { p_->sink = std::move(sink); }
Decoder::~Decoder() = default;
void Decoder::feedStream(const uint8_t* d, size_t n) {
    p_->acc.insert(p_->acc.end(), d, d + n);
    p_->drain();
}
void Decoder::flush() { p_->release(true); }
void Decoder::feedDatagram(const uint8_t* d, size_t n) {
    if (n >= 12 && d[0] == 'P' && d[1] == 'F') p_->pf(d, n);
    else if (n >= 12 && d[0] == 'A' && d[1] == 'F') p_->af(d, n);
    else feedStream(d, n);
}
DecodeStats Decoder::stats() const { return p_->st; }

// ---------------------------------------------------------------- the input
struct Input::Impl {
    mutable std::mutex mu;
    std::deque<EtiFrame> q;
    InputStats st;
    std::unique_ptr<Decoder> dec;
    int prefill = 1;
    bool filling = true;
    bool timed = false;
    FILE* file = nullptr;
    sock_t sock = kBadSock;
    std::atomic<bool> stop{false};
    std::thread th;
    std::chrono::steady_clock::time_point lastData{};
    sockaddr_in peer{};

    ~Impl() {
        stop = true;
        if (th.joinable()) th.join();
        if (sock != kBadSock) sockClose(sock);
        if (file) fclose(file);
    }
    size_t cap() const { return timed ? 1500 : (size_t)prefill * 2 + 40; }   // timed: 36 s, the stream runs ahead of its transmission time
    void push(const EtiFrame& f) {   // called under mu
        if (!file && q.size() >= cap()) { q.pop_front(); st.dropped++; }
        q.push_back(f);
    }
    void received(const uint8_t* d, size_t n, bool datagram) {
        std::lock_guard<std::mutex> lk(mu);
        lastData = std::chrono::steady_clock::now();
        if (datagram) dec->feedDatagram(d, n); else dec->feedStream(d, n);
    }
    void udpLoop() {
        std::vector<uint8_t> b(65536);
        while (!stop) {
            if (sockWait(sock, false, 100) <= 0) continue;
            const auto n = sockRecv(sock, b.data(), b.size());
            if (n > 0) received(b.data(), (size_t)n, true);
        }
    }
    // connect, read, and connect again when the server goes away
    void tcpLoop() {
        std::vector<uint8_t> b(16384);
        while (!stop) {
            if (sock == kBadSock) {
                sock = ::socket(AF_INET, SOCK_STREAM, 0);
                if (sock == kBadSock || netgate::connect(sock, (const sockaddr*)&peer, sizeof peer) != 0) {
                    if (sock != kBadSock) sockClose(sock);
                    sock = kBadSock;
                    for (int i = 0; i < 10 && !stop; i++) std::this_thread::sleep_for(std::chrono::milliseconds(100));
                    continue;
                }
            }
            if (sockWait(sock, false, 100) <= 0) continue;
            const auto n = sockRecv(sock, b.data(), b.size());
            if (n > 0) received(b.data(), (size_t)n, false);
            else { sockClose(sock); sock = kBadSock; }
        }
    }
    // read the file until a frame is there; it starts again at its end
    void readFile() {
        uint8_t b[4096];
        for (int rewinds = 0; q.empty() && rewinds < 2;) {
            const size_t n = fread(b, 1, sizeof b, file);
            if (n) dec->feedStream(b, n);
            else { dec->flush(); fseek(file, 0, SEEK_SET); rewinds++; }
        }
    }
};

namespace {
std::mutex gMu;
std::weak_ptr<Input> gLast;

bool splitHostPort(const std::string& r, std::string& host, int& port) {
    const size_t c = r.rfind(':');
    if (c == std::string::npos) return false;
    host = r.substr(0, c);
    const std::string ps = r.substr(c + 1);
    if (ps.empty() || ps.size() > 5 || ps.find_first_not_of("0123456789") != std::string::npos) return false;
    port = atoi(ps.c_str());
    return port >= 1 && port <= 65535;
}
}  // namespace

Input::Input() : p_(std::make_unique<Impl>()) {}
Input::~Input() = default;

std::shared_ptr<Input> Input::open(const std::string& spec, int prefillMs, std::string& err, bool timed) {
    std::shared_ptr<Input> in(new Input);
    Impl* p = in->p_.get();
    p->prefill = std::max(4, prefillMs / 24);
    p->timed = timed;
    p->dec = std::make_unique<Decoder>([p](const EtiFrame& f) { p->push(f); });
    p->st.open = true;
    p->st.address = spec;
    const bool udp = spec.rfind("udp://", 0) == 0, tcp = spec.rfind("tcp://", 0) == 0;
    if (!udp && !tcp) {
        p->file = fopen(spec.c_str(), "rb");
        if (!p->file) { err = "cannot open the ETI / EDI file " + spec; return nullptr; }
        p->readFile();
        if (p->q.empty()) { err = "no ETI or EDI frame found in " + spec; return nullptr; }
    } else {
        std::string r = spec.substr(6), host;
        int port = 0;
        if (!r.empty() && r[0] == '@') r.erase(0, 1);
        if (!splitHostPort(r, host, port)) { err = "the address is not valid: use udp://@:12000, udp://239.1.2.3:12000 or tcp://192.168.1.10:9000"; return nullptr; }
        netInit();
        sockaddr_in a{};
        a.sin_family = AF_INET;
        a.sin_port = htons((uint16_t)port);
        if (tcp) {
            addrinfo hints{}, *res = nullptr;
            hints.ai_family = AF_INET; hints.ai_socktype = SOCK_STREAM;
            if (host.empty() || netgate::resolve(host.c_str(), nullptr, &hints, &res) != 0 || !res) { err = "cannot resolve the host " + host; return nullptr; }
            a.sin_addr = ((sockaddr_in*)res->ai_addr)->sin_addr;
            freeaddrinfo(res);
            p->peer = a;
            if (!kBrowserNoNet) p->th = std::thread([p] { p->tcpLoop(); });
        } else {
            in_addr ia{};
            if (inet_pton(AF_INET, host.empty() ? "0.0.0.0" : host.c_str(), &ia) != 1) { err = "the UDP address is not valid: " + host; return nullptr; }
            p->sock = ::socket(AF_INET, SOCK_DGRAM, 0);
            if (p->sock == kBadSock) { err = "cannot open a UDP socket"; return nullptr; }
            int one = 1, rb = 4 << 20;
            setsockopt(p->sock, SOL_SOCKET, SO_REUSEADDR, (const char*)&one, sizeof one);
            setsockopt(p->sock, SOL_SOCKET, SO_RCVBUF, (const char*)&rb, sizeof rb);
            const bool multicast = (ntohl(ia.s_addr) >> 28) == 0xE;
            a.sin_addr.s_addr = multicast ? htonl(INADDR_ANY) : ia.s_addr;
            if (netgate::bind(p->sock, (const sockaddr*)&a, sizeof a) != 0) { err = "cannot listen on UDP port " + std::to_string(port) + " (is another program using it?)"; return nullptr; }
            if (multicast) {
                ip_mreq m{};
                m.imr_multiaddr = ia;
                m.imr_interface.s_addr = htonl(INADDR_ANY);
                if (setsockopt(p->sock, IPPROTO_IP, IP_ADD_MEMBERSHIP, (const char*)&m, sizeof m) != 0) { err = "cannot join the multicast group " + host; return nullptr; }
            }
            if (!kBrowserNoNet) p->th = std::thread([p] { p->udpLoop(); });
        }
    }
    { std::lock_guard<std::mutex> lk(gMu); gLast = in; }
    return in;
}

bool Input::pop(EtiFrame& f) {
    std::lock_guard<std::mutex> lk(p_->mu);
    if (p_->file) p_->readFile();
    else if (p_->filling && !p_->timed) {
        if ((int)p_->q.size() < p_->prefill) return false;
        p_->filling = false;
    }
    if (p_->q.empty()) {
        if (!p_->filling && !p_->timed) { p_->filling = true; p_->st.underruns++; }
        return false;
    }
    f = std::move(p_->q.front());
    p_->q.pop_front();
    p_->st.tist = f.tist;
    p_->st.services = (int)f.streams.size();
    size_t bytes = 0;
    for (const auto& s : f.streams) bytes += s.data.size();
    p_->st.kbps = (int)(bytes / 3);
    return true;
}

void Input::noteTiming(int marginMs, uint64_t late, uint64_t untimed) {
    std::lock_guard<std::mutex> lk(p_->mu);
    p_->st.timed = true;
    p_->st.marginMs = marginMs; p_->st.late = late; p_->st.untimed = untimed;
}

void Input::noteDiscontinuity() {
    std::lock_guard<std::mutex> lk(p_->mu);
    p_->st.discontinuities++;
}

InputStats Input::stats() const {
    std::lock_guard<std::mutex> lk(p_->mu);
    InputStats s = p_->st;
    s.dec = p_->dec->stats();
    s.queued = (int)p_->q.size();
    s.connected = p_->file || std::chrono::steady_clock::now() - p_->lastData < std::chrono::seconds(1);
    return s;
}

InputStats lastInputStats() {
    std::shared_ptr<Input> in;
    { std::lock_guard<std::mutex> lk(gMu); in = gLast.lock(); }
    return in ? in->stats() : InputStats{};
}

}  // namespace dect2::dabin
