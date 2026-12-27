// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Kristijonas Adomaitis and OnAir contributors

// Which sample goes out on which 1PPS edge, for a sink that starts on an edge (TxSink::startOnSecond). Sample n of the signal belongs at
// t0 + n / rate. The radio can be armed for second s only while the edge before it has passed and s has not: the computer's clock only has to say
// which second it is, so NTP, PTP or a GNSS receiver are all good enough.
#pragma once
#include <cmath>
#include <cstdint>

namespace dect2 {

constexpr double kPpsArmEarliest = 0.8;   // arm no earlier than this before the edge (the edge before must be over, with the clock a little off)
constexpr double kPpsArmLatest = 0.25;    // and no later than this (the radio's buffer has to be filled before the edge)

struct PpsStart {
    int64_t t0 = 0;        // UTC second of sample 0
    double rate = 0;
    uint64_t next = 0;     // number of the next sample given to the sink

    // the first second whose edge can still be caught at time `nowNs` with samples from `next` on
    int64_t edge(int64_t nowNs) const {
        const double now = (double)(nowNs - t0 * 1000000000) * 1e-9;   // seconds since t0
        double s = std::ceil(now + kPpsArmLatest);
        s = std::fmax(s, std::ceil((double)next / rate - 1e-9));
        return t0 + (int64_t)std::fmax(s, 0.0);
    }
    uint64_t sampleAt(int64_t second) const { return (uint64_t)std::llround((double)(second - t0) * rate); }
};

}  // namespace dect2
