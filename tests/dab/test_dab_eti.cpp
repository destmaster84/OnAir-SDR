// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Kristijonas Adomaitis and OnAir contributors

// The ETI / EDI input of the DAB transmitter (dab_eti.h). The test writes its own ETI(NI), AF and PFT streams from the frames of the built-in DAB
// transmitter, and the coded ensemble that comes out must be the very same carriers as that transmitter's own. Damaged and incomplete input, and a
// live UDP input on this computer. Nothing is transmitted.
#include "dect2/dab/dab_eti.h"
#include "dect2/dab/dab_eti_tx.h"
#include "dect2/common/crc.h"
#include "dect2/dab/dab.h"
#include "../../core/src/net/netcompat.h"
#include <chrono>
#include <cstdio>
#include <cstring>
#include <deque>
#include <thread>
#include <vector>
using namespace dect2;
using namespace dect2::dabin;
using Bytes = std::vector<uint8_t>;

static int fails = 0;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fails++; } } while (0)

static void be(Bytes& v, uint32_t x, int bytes) { for (int i = bytes - 1; i >= 0; i--) v.push_back((uint8_t)(x >> (8 * i))); }
static void addCrc(Bytes& v, size_t from) { be(v, crc::crc16Genibus(v.data() + from, v.size() - from), 2); }

// one CIF of the reference ensemble
struct Cif { int n; Bytes fic; struct Sub { int scid, sad, tpl; Bytes data; }; std::vector<Sub> subs; };

static Cif makeCif(const dabgen::Transmitter& tx, int n) {
    Cif c; c.n = n;
    uint8_t fibs[12][32];
    tx.fibs((uint64_t)(n / 4), fibs);
    for (int i = 0; i < 3; i++) c.fic.insert(c.fic.end(), fibs[3 * (n % 4) + i], fibs[3 * (n % 4) + i] + 32);
    for (size_t i = 0; i < tx.layout().size(); i++) {
        const auto& l = tx.layout()[i];
        int size, br, level = 0, info;
        if (l.uep >= 0) dab::uepGeometry(l.uep, size, br, level, info);      // the layout's level is the EEP one
        Cif::Sub s{l.subId, l.start, l.uep < 0 ? 0x20 | (l.option << 2) | l.level : 0x10 | (level - 1), {}};
        tx.logicalFrame((int)i, n, s.data);
        c.subs.push_back(std::move(s));
    }
    return c;
}

static Bytes etiNi(const Cif& c) {
    Bytes v{0xFF};
    be(v, c.n % 2 ? 0xF8C549 : 0x073AB6, 3);
    size_t mst = 0;
    for (const auto& s : c.subs) mst += s.data.size();
    const size_t fl = c.subs.size() + 1 + (c.fic.size() + mst) / 4;
    v.push_back((uint8_t)(c.n % 250));
    v.push_back((uint8_t)(0x80 | c.subs.size()));
    v.push_back((uint8_t)(((c.n % 8) << 5) | (1 << 3) | (fl >> 8)));
    v.push_back((uint8_t)fl);
    for (const auto& s : c.subs) {
        const size_t stl = s.data.size() / 8;
        v.push_back((uint8_t)((s.scid << 2) | (s.sad >> 8)));
        v.push_back((uint8_t)s.sad);
        v.push_back((uint8_t)((s.tpl << 2) | (stl >> 8)));
        v.push_back((uint8_t)stl);
    }
    be(v, 0, 2);                                     // MNSC
    addCrc(v, 4);
    const size_t start = v.size();
    v.insert(v.end(), c.fic.begin(), c.fic.end());
    for (const auto& s : c.subs) v.insert(v.end(), s.data.begin(), s.data.end());
    addCrc(v, start);
    be(v, 0xFFFF, 2);                                // RFU
    be(v, 0xFF123456, 4);                            // TIST
    v.resize(6144, 0x55);
    return v;
}

static void tag(Bytes& v, const char* name, int index, const Bytes& value) {
    for (int i = 0; i < 4; i++) v.push_back(i == 3 && index ? (uint8_t)index : (uint8_t)name[i]);
    be(v, (uint32_t)(value.size() * 8), 4);
    v.insert(v.end(), value.begin(), value.end());
}

static Bytes afPacket(const Cif& c, uint16_t seq) {
    Bytes items;
    const int dlfc = c.n % 5000;
    Bytes deti{(uint8_t)(0xC0 | (dlfc / 250)), (uint8_t)(dlfc % 250), 0xFF, (uint8_t)((1 << 6) | ((c.n % 8) << 3)), 0, 0};
    deti.push_back(37); be(deti, 800000000, 4); be(deti, 0x123456, 3);      // ATST
    deti.insert(deti.end(), c.fic.begin(), c.fic.end());
    tag(items, "deti", 0, deti);
    int i = 1;
    for (const auto& s : c.subs) {
        Bytes e{(uint8_t)((s.scid << 2) | (s.sad >> 8)), (uint8_t)s.sad, (uint8_t)(s.tpl << 2)};
        e.insert(e.end(), s.data.begin(), s.data.end());
        tag(items, "est", i++, e);
    }
    Bytes v{'A', 'F'};
    be(v, (uint32_t)items.size(), 4);
    be(v, seq, 2);
    v.push_back(0x90);
    v.push_back('T');
    v.insert(v.end(), items.begin(), items.end());
    addCrc(v, 0);
    return v;
}

// PFT with Reed-Solomon: chunks of k bytes, each followed by 48 parity bytes, interleaved over `count` fragments
static std::vector<Bytes> pftFragments(const Bytes& af, uint16_t seq, int count) {
    uint8_t ex[512]; int lg[256] = {0};
    for (int i = 0, x = 1; i < 255; i++) { ex[i] = ex[i + 255] = (uint8_t)x; lg[x] = i; x <<= 1; if (x & 0x100) x ^= 0x11D; }
    auto mul = [&](uint8_t a, uint8_t b) -> uint8_t { return a && b ? ex[lg[a] + lg[b]] : 0; };
    Bytes g(49, 0); g[0] = 1;                                                // g(x) = prod (x + alpha^i), i = 1 .. 48
    for (int r = 1; r <= 48; r++) for (int i = r; i >= 0; i--) g[(size_t)i] = (uint8_t)((i ? g[(size_t)i - 1] : 0) ^ mul(g[(size_t)i], ex[r]));
    const size_t chunks = (af.size() + 206) / 207, k = (af.size() + chunks - 1) / chunks, z = chunks * k - af.size();
    Bytes block;
    for (size_t c = 0; c < chunks; c++) {
        uint8_t data[207] = {0}, rem[48] = {0};
        for (size_t i = 0; i < k && c * k + i < af.size(); i++) data[i] = af[c * k + i];
        for (int i = 0; i < 207; i++) {
            const uint8_t fb = (uint8_t)(data[i] ^ rem[0]);
            for (int j = 0; j < 47; j++) rem[j] = (uint8_t)(rem[j + 1] ^ mul(fb, g[(size_t)(47 - j)]));
            rem[47] = mul(fb, g[0]);
        }
        block.insert(block.end(), data, data + k);
        block.insert(block.end(), rem, rem + 48);
    }
    const size_t s = (block.size() + (size_t)count - 1) / (size_t)count;
    std::vector<Bytes> out;
    for (int i = 0; i < count; i++) {
        Bytes v{'P', 'F'};
        be(v, seq, 2); be(v, (uint32_t)i, 3); be(v, (uint32_t)count, 3);
        be(v, (uint32_t)(0x8000 | s), 2);
        v.push_back((uint8_t)k); v.push_back((uint8_t)z);
        addCrc(v, 0);
        for (size_t j = 0; j < s; j++) { const size_t at = j * (size_t)count + (size_t)i; v.push_back(at < block.size() ? block[at] : 0); }
        out.push_back(std::move(v));
    }
    return out;
}

static dabgen::TxConfig reference(bool uep) {
    dabgen::TxConfig c;
    c.utcSeconds = 1000000000;
    c.services = dabgen::defaultServices();
    if (uep) for (auto& s : c.services) if (!s.dabPlus) { s.uepIndex = 37; s.bitrate = 128; }   // a short-form sub-channel
    return c;
}

// the carriers of the ETI-fed transmitter against the reference's own, from frame 4 on (before that the interleaver is still filling)
static int compare(const std::deque<EtiFrame>& in, bool uep, int frames) {
    std::deque<EtiFrame> q = in;
    dabgen::Transmitter ref(reference(uep));
    dabgen::TxConfig c;
    c.external = makeEtiSource([&](EtiFrame& f) { if (q.empty()) return false; f = std::move(q.front()); q.pop_front(); return true; });
    dabgen::Transmitter eti(c);
    int differ = 0;
    std::vector<cf32> a, b;
    for (int m = 0; m < frames; m++) {
        ref.symbols((uint64_t)m, a);
        eti.symbols((uint64_t)m, b);
        if (m >= 4) for (size_t i = 0; i < a.size(); i++) if (std::abs(a[i] - b[i]) > 1e-3f) differ++;
        if (b.size() != a.size()) return -1;
    }
    return differ;
}

int main() {
    constexpr int kCifs = 48;
    for (int uep = 0; uep < 2; uep++) {
        dabgen::Transmitter tx(reference(uep));
        bool haveUep = false;
        for (const auto& l : tx.layout()) haveUep |= l.uep >= 0;
        printf("reference ensemble: %zu sub-channels%s\n", tx.layout().size(), haveUep ? " (one UEP)" : "");
        std::vector<Cif> cifs;
        for (int n = 0; n < kCifs; n++) cifs.push_back(makeCif(tx, n));

        Bytes ni, edi, framed;
        std::vector<Bytes> dgrams, pft;
        for (const Cif& c : cifs) {
            const Bytes e = etiNi(c), a = afPacket(c, (uint16_t)c.n);
            ni.insert(ni.end(), e.begin(), e.end());
            size_t len = e.size(); while (e[len - 1] == 0x55) len--;
            framed.push_back((uint8_t)len); framed.push_back((uint8_t)(len >> 8));
            framed.insert(framed.end(), e.begin(), e.begin() + (long)len);
            edi.insert(edi.end(), a.begin(), a.end());
            dgrams.push_back(a);
            for (auto& f : pftFragments(a, (uint16_t)c.n, 14)) pft.push_back(std::move(f));
        }
        // streams in pieces of an odd size
        for (const auto* stream : {&ni, &framed, &edi}) {
            std::deque<EtiFrame> q;
            Decoder d([&](const EtiFrame& f) { q.push_back(f); });
            for (size_t i = 0; i < stream->size(); i += 1009) d.feedStream(stream->data() + i, std::min<size_t>(1009, stream->size() - i));
            d.flush();
            CHECK((int)q.size() == kCifs, "stream: %zu of %d frames", q.size(), kCifs);
            CHECK(d.stats().crcBad == 0 && d.stats().edi == (stream == &edi), "stream: %llu bad CRC, edi %d", (unsigned long long)d.stats().crcBad, (int)d.stats().edi);
            if (!q.empty()) CHECK(q[0].tist == 0x123456, "TIST %x", q[0].tist);
            const int diff = compare(q, uep, kCifs / 4);
            CHECK(diff == 0, "%d carriers differ from the reference", diff);
        }
        // PFT: one fragment of every packet lost (RS repairs it), and one packet with too many lost
        {
            std::deque<EtiFrame> q;
            Decoder d([&](const EtiFrame& f) { q.push_back(f); });
            for (size_t i = 0; i < pft.size(); i++) if (i % 14 != 5) d.feedDatagram(pft[i].data(), pft[i].size());
            d.flush();
            CHECK((int)q.size() == kCifs && d.stats().pftRecovered == (uint64_t)kCifs && d.stats().pftLost == 0, "PFT: %zu frames, %llu repaired, %llu lost", q.size(),
                  (unsigned long long)d.stats().pftRecovered, (unsigned long long)d.stats().pftLost);
            CHECK(compare(q, uep, kCifs / 4) == 0, "PFT repair: carriers differ");
            q.clear();
            Decoder d2([&](const EtiFrame& f) { q.push_back(f); });
            for (size_t i = 0; i < pft.size(); i++) if (i / 14 != 7 || i % 14 > 9) d2.feedDatagram(pft[i].data(), pft[i].size());
            d2.flush();
            CHECK((int)q.size() == kCifs - 1 && d2.stats().pftLost == 1, "a packet beyond repair: %zu frames, %llu lost", q.size(), (unsigned long long)d2.stats().pftLost);
        }
        // damage: a wrong CRC is not delivered
        {
            Bytes bad = dgrams[0]; bad[40] ^= 1;
            Bytes badEti = etiNi(cifs[0]); badEti[200] ^= 1;
            int got = 0;
            Decoder d([&](const EtiFrame&) { got++; });
            d.feedDatagram(bad.data(), bad.size());
            EtiFrame f;
            CHECK(got == 0 && d.stats().crcBad == 1, "a damaged AF packet was taken");
            CHECK(!parseEtiNi(badEti.data(), badEti.size(), f), "a damaged ETI frame was taken");
        }
    }
    // no input: silence, not noise
    {
        dabgen::TxConfig c;
        c.external = makeEtiSource([](EtiFrame&) { return false; });
        dabgen::Transmitter t(c);
        std::vector<cf32> o;
        t.nextFrame(o);
        float peak = 0;
        for (const auto& s : o) peak = std::max(peak, std::abs(s));
        CHECK(o.size() == (size_t)dabgen::kFrame && peak == 0.f, "no input must give a silent frame");
    }
    // live UDP on this computer
    {
        std::string err;
        auto in = Input::open("udp://127.0.0.1:47213", 96, err);
        CHECK(in != nullptr, "UDP input: %s", err.c_str());
        if (in) {
            dabgen::Transmitter tx(reference(false));
            netInit();
            const sock_t s = ::socket(AF_INET, SOCK_DGRAM, 0);
            sockaddr_in to{}; to.sin_family = AF_INET; to.sin_port = htons(47213); inet_pton(AF_INET, "127.0.0.1", &to.sin_addr);
            for (int n = 0; n < 12; n++) { const Bytes a = afPacket(makeCif(tx, n), (uint16_t)n); sockSendTo(s, a.data(), a.size(), to); }
            sockClose(s);
            for (int i = 0; i < 200 && in->stats().queued < 12; i++) std::this_thread::sleep_for(std::chrono::milliseconds(10));
            EtiFrame f;
            int got = 0;
            while (in->pop(f)) got++;
            const InputStats st = in->stats();
            CHECK(got == 12 && st.dec.edi && st.underruns == 1 && st.services == (int)tx.layout().size(), "UDP: %d frames, edi %d, %llu underruns, %d sub-channels", got, (int)st.dec.edi,
                  (unsigned long long)st.underruns, st.services);
        }
        CHECK(!Input::open("/nonexistent.eti", 500, err), "a missing file opened");
        CHECK(!Input::open("udp://nonsense", 500, err), "a bad address opened");
    }
    printf(fails ? "test_dab_eti: %d FAILED\n" : "all ETI / EDI input checks passed\n", fails);
    return fails ? 1 : 0;
}
