// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Kristijonas Adomaitis and OnAir contributors

// The DAB transmitter for a single-frequency network: every transmission frame of an ETI / EDI input goes out at the time the stream states for it
// (EtiFrame::timeNs) plus an offset. Sample 0 of the signal belongs at the start of the UTC second `startSec`, sample n at startSec + n / 2.048e6;
// the radio is started on that second's 1PPS edge (TxSink::startOnSecond). Where no frame is due the signal is silent, so the mapping never slips.
#pragma once
#include "dect2/dab/dab_eti.h"
#include "dect2/dab/dab_gen.h"
#include "dect2/engine/modes.h"

namespace dect2::dabin {

struct TimedConfig {
    int64_t startSec = 0;                  // UTC second (since 1970) of sample 0
    int64_t offsetNs = 0;                  // added to the stream's time, the same meaning as ODR-DabMod's "offset"
    int reference = 0;                     // for the radio: 0 external 10 MHz and PPS, 1 a GPSDO inside it
    std::function<int64_t()> nowNs;        // UTC; empty: the computer's clock
    std::function<void()> wait;            // a few ms while a frame is awaited; empty: sleeps
};

// pop: the next frame of the input, false when there is none now; report: margin (ms) of the last frame taken, frames too late, frames without time
std::unique_ptr<ModeSynth> makeTimedEtiSynth(const dabgen::TxConfig& cfg, const TimedConfig& timing, std::function<bool(EtiFrame&)> pop,
                                             std::function<void()> lost = {}, std::function<void(int, uint64_t, uint64_t)> report = {});

}  // namespace dect2::dabin
