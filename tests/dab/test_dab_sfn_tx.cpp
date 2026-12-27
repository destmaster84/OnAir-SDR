// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Kristijonas Adomaitis and OnAir contributors

// The timed DAB transmitter of a single-frequency network (dab_eti_timed.h): the time of a frame from ETI and EDI, the choice of the 1PPS edge
// (tx_pps.h), that every transmission frame starts at the sample its time says (with a simulated clock), and the session's refusals. No radio.
#include "dect2/dab/dab.h"
#include "dect2/dab/dab_eti_timed.h"
#include "dect2/dab/dab_eti_tx.h"
#include "dect2/tx/tx.h"
#include "dect2/tx/tx_pps.h"
#include <cmath>
#include <cstdio>
#include <memory>
#include <thread>
#include <vector>

using namespace dect2;
using dabin::EtiFrame;

static int fails = 0;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)

constexpr int64_t kSec = 1000000000;
constexpr int64_t kT0 = 1798329600;   // 2026-12-27 00:00:00 UTC

static int toBcd(int v) { return (v / 10) << 4 | v % 10; }

// ---- the time of a frame
static void testClock() {
    dabin::FrameClock c;
    // ETI: the fraction starts 100 ms before a second ends; the MNSC names 2026-12-27 10:20:30 + what has passed, over frame phases 0..3
    uint32_t tist = 16384000 - 1638400;
    const int64_t first = 1798366830;   // 2026-12-27 10:20:30 UTC
    int64_t sec = first, prev = -1;
    int stamped = 0;
    for (int i = 0; i < 200; i++) {
        EtiFrame f;
        f.fp = i % 8; f.tist = tist;
        const int s = (int)(sec - first) + 30, fp = f.fp & 3;
        f.mnsc = fp == 0 ? 0 : fp == 1 ? (uint16_t)(toBcd(s % 60) | (toBcd(20 + s / 60) | 0x80) << 8) : fp == 2 ? (uint16_t)(toBcd(10) | toBcd(27) << 8) : (uint16_t)(toBcd(12) | toBcd(26) << 8);
        c.stamp(f);
        if (f.timeNs >= 0) {
            stamped++;
            const int64_t want = sec * kSec + (int64_t)tist * kSec / 16384000;
            CHECK(f.timeNs == want, "ETI frame %d: %lld, wanted %lld", i, (long long)f.timeNs, (long long)want);
            if (prev >= 0) CHECK(f.timeNs - prev == 24000000, "ETI frame %d is %lld ns after the one before", i, (long long)(f.timeNs - prev));
            prev = f.timeNs;
        }
        tist += 393216;   // 24 ms
        if (tist >= 16384000) { tist -= 16384000; sec++; }
    }
    CHECK(stamped >= 190, "only %d ETI frames got a time", stamped);
    dabin::FrameClock e;
    EtiFrame f;
    f.hasUtc = true; f.utco = 5; f.utcSeconds = (uint32_t)(kT0 - 946684800 + 5); f.tist = 8192000;
    e.stamp(f);
    CHECK(f.timeNs == kT0 * kSec + kSec / 2, "EDI time %lld", (long long)f.timeNs);
    f.tist = 0xFFFFFF;
    e.stamp(f);
    CHECK(f.timeNs == -1, "a frame without TIST has no time");
}

static void testPps() {
    PpsStart g{100, 2.048e6, 0};
    CHECK(g.edge(97 * kSec) == 100, "early: the first edge is the second of sample 0");
    CHECK(g.edge(100 * kSec - kSec / 10) == 101, "too close to the edge: the next one");
    CHECK(g.sampleAt(101) == 2048000, "samples of one second");
    g.next = 2048001;
    CHECK(g.edge(97 * kSec) == 102, "samples already used: a later edge");
}

// ---- frames at their times
static EtiFrame frame(int n, int64_t timeNs) {
    EtiFrame f;
    f.fct = n % 250; f.fp = n % 8; f.timeNs = timeNs;
    f.fic.resize(96);
    for (int i = 0; i < 96; i++) f.fic[(size_t)i] = (uint8_t)(i * 7 + n * 13);
    dabin::EtiStream s;
    s.scid = 1; s.sad = 0; s.tpl = 0x22; s.data.resize(192);
    for (int i = 0; i < 192; i++) s.data[(size_t)i] = (uint8_t)(i * 11 + n * 29);
    f.streams.push_back(s);
    return f;
}

static void testTimed(int64_t offsetNs, size_t chunk) {
    constexpr int kTx = dabgen::kFrame;
    const int64_t streamStart = kT0 * kSec - 200000000 + 37000000;   // the first frame of the input is 163 ms before sample 0
    std::vector<EtiFrame> in;
    for (int n = 0; n < 200; n++) {
        if (n >= 80 && n < 90) continue;                               // frames lost on the way
        in.push_back(frame(n, streamStart + n * 24000000LL));
    }
    // what has to go out: the groups of four (FP 0 or 4) that are whole and not yet past, each where its first frame's time says
    std::vector<int> groups;
    for (int n = 0; n + 3 < 200; n += 4) {
        if (n + 3 >= 80 && n < 90) continue;
        const long long at = std::llround((double)(streamStart + n * 24000000LL + offsetNs - kT0 * kSec) * 2.048e-3);
        if (at >= -2) groups.push_back(n);
    }
    size_t ri = 0;
    auto ref = dabin::makeEtiSource([&](EtiFrame& f) {
        while (ri < in.size()) {
            f = in[ri++];
            const int group = f.fct - f.fct % 4;
            for (int g : groups) if (g == group) return true;
        }
        return false;
    });
    dabgen::TxConfig rc;
    rc.external = ref;
    dabgen::Transmitter rt(rc);

    size_t pos = 0;
    int64_t now = (kT0 - 3) * kSec;
    dabin::TimedConfig t;
    t.startSec = kT0; t.offsetNs = offsetNs;
    t.nowNs = [&] { return now; };
    t.wait = [&] { now += 3000000; };
    uint64_t late = 0;
    auto synth = dabin::makeTimedEtiSynth({}, t, [&](EtiFrame& f) { if (pos >= in.size()) return false; f = in[pos++]; return true; }, {},
                                          [&](int, uint64_t l, uint64_t) { late = l; });
    CHECK(synth->startSecond() == kT0, "start second");
    const size_t total = (size_t)(5.5 * 2.048e6);
    std::vector<cf32> out(total);
    for (size_t done = 0; done < total; done += chunk) synth->generate(out.data() + done, std::min(chunk, total - done));

    std::vector<uint8_t> used(total, 0);
    std::vector<cf32> want;
    for (int n : groups) {
        rt.nextFrame(want);
        const long long at = std::llround((double)(streamStart + n * 24000000LL + offsetNs - kT0 * kSec) * 2.048e-3);
        if (at >= (long long)total) break;
        double diff = 0, energy = 0;
        for (int i = 0; i < kTx; i++) {
            if (at + i < 0 || at + i >= (long long)total) continue;
            cf32 v = want[(size_t)i];
            if (std::norm(v) > 0.81f) v *= 0.9f / std::sqrt(std::norm(v));
            diff += std::norm(out[(size_t)(at + i)] - v); energy += std::norm(v);
            used[(size_t)(at + i)] = 1;
        }
        CHECK(energy > 0 && diff < 1e-9 * energy, "offset %lld ns: the frame of ETI frame %d is not at sample %lld (error %g)", (long long)offsetNs, n, at, diff / energy);
    }
    double stray = 0;
    const size_t checked = (size_t)std::llround((double)(streamStart + 196 * 24000000LL + offsetNs - kT0 * kSec) * 2.048e-3);
    for (size_t i = 0; i < std::min(total, checked); i++) if (!used[i]) stray += std::norm(out[i]);
    CHECK(stray == 0, "offset %lld ns: signal where no frame is due (%g)", (long long)offsetNs, stray);
    CHECK(groups.size() > 30 && late == 0, "%zu groups, %llu late", groups.size(), (unsigned long long)late);
}

// ---- the session starts a timed signal only on a sink that can
struct Recorder : TxSink {
    bool canStart;
    int64_t* second;
    Recorder(bool c, int64_t* s) : canStart(c), second(s) {}
    bool open(const TxTune&, std::string&) override { return true; }
    bool write(const cf32*, size_t, std::string&) override { std::this_thread::sleep_for(std::chrono::milliseconds(5)); return true; }
    void close() override {}
    double sampleRate() const override { return 2.048e6; }
    std::string name() const override { return "test (no RF)"; }
    bool startOnSecond(int64_t s, int, std::string&) override { if (canStart) *second = s; return canStart; }
};

static void testSession() {
    TxRequest r;
    r.modeId = "dab";
    r.opt["dab.source"] = 1; r.opt["dab.sfn"] = 1;
    r.texts["dab.input"] = "udp://127.0.0.1:47219";
    int64_t second = 0;
    TxSession s;
    std::string err;
    CHECK(!s.start(std::make_unique<Recorder>(false, &second), r, {}, err) && err.find("1PPS") != std::string::npos, "a sink without a PPS start is refused: %s", err.c_str());
    err.clear();
    CHECK(s.start(std::make_unique<Recorder>(true, &second), r, {}, err), "start: %s", err.c_str());
    CHECK(second > 0, "the sink was not told the second");
    s.stop();
    r.texts["dab.input"] = "some.eti";
    err.clear();
    CHECK(!s.start(std::make_unique<Recorder>(true, &second), r, {}, err), "a file cannot be timed");
}

int main() {
    testClock();
    testPps();
    testTimed(250000000, 65536);
    testTimed(1234567000, 10000);
    testTimed(40000000, 300000);
    testSession();
    if (fails) { printf("%d FAILED\n", fails); return 1; }
    printf("all timed DAB transmit checks passed\n");
    return 0;
}
