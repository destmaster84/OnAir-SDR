// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Kristijonas Adomaitis and OnAir contributors

#include "dect2/dab/dab_eti_timed.h"
#include "dect2/common/diag.h"
#include "dect2/dab/dab.h"
#include "dect2/dab/dab_eti_tx.h"
#include <algorithm>
#include <chrono>
#include <cmath>
#include <deque>
#include <thread>

namespace dect2::dabin {
namespace {

constexpr double kSamplesPerNs = 2.048e-3;
constexpr double kWaitMarginSec = 0.3;     // a frame not here this long before its time is given up (silence in its place)
constexpr int64_t kSlack = 2;              // samples: rounding of the stream's time
constexpr int64_t kTooFar = 60 * 2048000;  // samples: a frame a minute ahead is not waited for (the longest offset is 30 s)

class TimedSynth : public ModeSynth {
public:
    TimedSynth(dabgen::TxConfig cfg, TimedConfig t, std::function<bool(EtiFrame&)> pop, std::function<void()> lost, std::function<void(int, uint64_t, uint64_t)> report)
        : t_(std::move(t)), pop_(std::move(pop)), report_(std::move(report)) {
        if (!t_.nowNs) t_.nowNs = [] { return (int64_t)std::chrono::duration_cast<std::chrono::nanoseconds>(std::chrono::system_clock::now().time_since_epoch()).count(); };
        if (!t_.wait) t_.wait = [] { std::this_thread::sleep_for(std::chrono::milliseconds(3)); };
        cfg.external = makeEtiSource([this](EtiFrame& f) {
            if (group_.empty()) return false;
            f = std::move(group_.front());
            group_.pop_front();
            return true;
        }, std::move(lost));
        tx_ = std::make_unique<dabgen::Transmitter>(cfg);
    }
    double sampleRate() const override { return dabgen::kRate; }
    int64_t startSecond() const override { return t_.startSec; }
    int startReference() const override { return t_.reference; }

    void generate(cf32* out, size_t n) override {
        for (size_t done = 0; done < n;) {
            if (at_ == buf_.size()) produce(n - done);
            const size_t k = std::min(n - done, buf_.size() - at_);
            for (size_t i = 0; i < k; i++) {
                cf32 v = buf_[at_ + i];
                const float p = std::norm(v);
                if (p > 0.81f) v *= 0.9f / std::sqrt(p);
                out[done + i] = v;
            }
            at_ += k; done += k;
        }
    }

private:
    // the sample the frame belongs at
    int64_t sampleOf(const EtiFrame& f) const { return (int64_t)std::llround((double)(f.timeNs + t_.offsetNs - t_.startSec * 1000000000) * kSamplesPerNs); }
    double secondsUntil(int64_t sample) const { return (double)(t_.startSec * 1000000000 - t_.nowNs()) * 1e-9 + (double)sample / dabgen::kRate; }

    // the next frame of the input; false when none has come by the time sample `deadline` is nearly due
    bool take(EtiFrame& f, int64_t deadline) {
        for (;;) {
            if (pop_(f)) return true;
            if (secondsUntil(deadline) <= kWaitMarginSec) return false;
            t_.wait();
        }
    }
    void silence(int64_t samples) {
        buf_.assign((size_t)samples, cf32(0, 0));
        at_ = 0; made_ += samples;
    }

    // the next piece of the signal: one transmission frame, or silence up to the next one that is due
    void produce(size_t wanted) {
        for (;;) {
            if (!held_) {
                if (!take(head_, made_)) return silence((int64_t)std::min<size_t>(std::max<size_t>(wanted, 1), 49152));
                if (head_.timeNs < 0) { untimed_++; note(); continue; }
                held_ = true;
            }
            if (head_.fp % 4 != 0) { held_ = false; continue; }     // a transmission frame starts at FP 0 or 4
            const int64_t gap = sampleOf(head_) - made_;
            if (gap > kTooFar) { held_ = false; late_++; note(); continue; }   // a time that cannot be meant: do not wait for it
            if (gap < -kSlack) {
                held_ = false;
                if (sampleOf(head_) < 0) continue;              // from before the start of the signal: not late
                late_++; note();
                DIAG_DEBUG_EVERY(548219, 10.0, "A frame of the ETI / EDI input came %.0f ms after its transmission time; check the computer's clock or raise the offset.", (double)-gap / 2048.0);
                continue;
            }
            if (gap > kSlack) return silence(std::min<int64_t>(gap, dabgen::kFrame));
            break;
        }
        const double margin = secondsUntil(made_);
        std::array<EtiFrame, 4> g;
        g[0] = std::move(head_);
        held_ = false;
        for (int i = 1; i < 4; i++) {
            if (!take(g[(size_t)i], made_)) return silence(dabgen::kFrame);
            if (g[(size_t)i].fct != (g[(size_t)i - 1].fct + 1) % g[(size_t)i].fctMod) {   // frames are missing: what follows may start the next one
                head_ = std::move(g[(size_t)i]);
                held_ = head_.timeNs >= 0;
                return silence(dabgen::kFrame);
            }
        }
        group_.assign(std::make_move_iterator(g.begin()), std::make_move_iterator(g.end()));
        tx_->nextFrame(buf_);
        group_.clear();
        at_ = 0; made_ += (int64_t)buf_.size();
        marginMs_ = (int)std::lround(margin * 1e3);
        note();
    }
    void note() { if (report_) report_(marginMs_, late_, untimed_); }

    TimedConfig t_;
    std::function<bool(EtiFrame&)> pop_;
    std::function<void(int, uint64_t, uint64_t)> report_;
    std::unique_ptr<dabgen::Transmitter> tx_;
    std::deque<EtiFrame> group_;
    EtiFrame head_;
    bool held_ = false;
    std::vector<cf32> buf_;
    size_t at_ = 0;
    int64_t made_ = 0;                    // samples made so far: the time axis
    int marginMs_ = 0;
    uint64_t late_ = 0, untimed_ = 0;
};

}  // namespace

std::unique_ptr<ModeSynth> makeTimedEtiSynth(const dabgen::TxConfig& cfg, const TimedConfig& timing, std::function<bool(EtiFrame&)> pop,
                                             std::function<void()> lost, std::function<void(int, uint64_t, uint64_t)> report) {
    return std::make_unique<TimedSynth>(cfg, timing, std::move(pop), std::move(lost), std::move(report));
}

}  // namespace dect2::dabin
