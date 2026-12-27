// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Kristijonas Adomaitis and OnAir contributors

#include "dect2/dab/dab_eti_tx.h"
#include "dect2/common/diag.h"
#include "dect2/dab/dab.h"
#include <array>
#include <cstring>
#include <map>

namespace dect2::dabin {
namespace {

using dabgen::kCifBits;

struct SubState {
    int size = 0, tpl = -1, bytes = 0;                   // capacity units; what the interleaver history belongs to
    std::array<std::vector<uint8_t>, 16> hist;           // coded logical frames, by CIF number modulo 16
};

class EtiSource : public dabgen::EnsembleSource {
public:
    EtiSource(std::function<bool(EtiFrame&)> pop, std::function<void()> lost) : pop_(std::move(pop)), lost_(std::move(lost)) {}

    bool nextBits(uint8_t* bits) override {
        // collect the four CIFs of a transmission frame: they start at a frame phase that is a multiple of 4 and follow each other
        std::array<EtiFrame, 4> f;
        int have = 0;
        for (int tries = 0; have < 4; tries++) {
            EtiFrame& x = pending_[(size_t)have];
            if (held_ > have) { have++; continue; }
            if (tries > 64 || !pop_(x)) return false;     // nothing now; what was collected is kept for the next call
            if (x.mid != 1 || x.fic.size() != 96) {
                DIAG_DEBUG_EVERY(548123, 10.0, "The ETI input is not a transmission mode I ensemble (MID %d, FIC %d bytes); only mode I is sent.", x.mid, (int)x.fic.size());
                held_ = 0; have = 0; continue;
            }
            const bool follows = last_ < 0 || x.fct == (last_ + 1) % x.fctMod;
            last_ = x.fct;
            if (!follows) {
                if (lost_) lost_();
                subs_.clear(); cif_ = 0;                  // the interleaver history no longer fits
                if (have) { pending_[0] = std::move(x); have = 0; }
            }
            EtiFrame& y = pending_[(size_t)have];
            if (have == 0 && y.fp % 4 != 0) { held_ = 0; continue; }
            held_ = ++have;
        }
        held_ = 0;
        phase_ = pending_[0].fp;
        for (int c = 0; c < 4; c++) {
            fic(pending_[(size_t)c], bits + (size_t)c * 2304);
            cif(pending_[(size_t)c], bits + (size_t)3 * 3072 + (size_t)c * kCifBits);
            cif_++;
        }
        return true;
    }

    int framePhase() const override { return phase_; }

private:
    static void fic(const EtiFrame& f, uint8_t* out) {
        uint8_t in[768], mother[4 * (768 + 6)];
        for (int i = 0; i < 768; i++) in[i] = (f.fic[(size_t)i / 8] >> (7 - i % 8)) & 1;
        dabgen::scramble(in, 768);
        dabgen::convEncode(in, 768, mother);
        dabgen::punctureFic(mother, out);
    }

    // the coded bits of one sub-channel's logical frame; empty: a protection that the standard does not have
    static std::vector<uint8_t> code(const EtiStream& s) {
        const int kbps = (int)s.data.size() / 3, info = (int)s.data.size() * 8;
        if (kbps <= 0 || kbps > 1824) return {};
        std::vector<uint8_t> in((size_t)info), mother((size_t)(4 * (info + 6))), out;
        for (int i = 0; i < info; i++) in[(size_t)i] = (s.data[(size_t)i / 8] >> (7 - i % 8)) & 1;
        dabgen::scramble(in.data(), info);
        dabgen::convEncode(in.data(), info, mother.data());
        if (s.tpl & 0x20) {                                // long form: equal error protection
            const int option = (s.tpl >> 2) & 7, level = s.tpl & 3;
            const int size = option <= 1 ? dabgen::eepSize(kbps, option, level) : 0;
            if (!size) return {};
            out.resize((size_t)size * 64);
            if (!dabgen::punctureEep(mother.data(), kbps, option, level, out.data())) return {};
        } else {                                           // short form: unequal error protection, a row of table 6 for this bit rate and level
            const int level = (s.tpl & 7) + 1;
            for (int idx = 0; idx < 64; idx++) {
                int size, br, lv, bitsInfo;
                if (!dab::uepGeometry(idx, size, br, lv, bitsInfo) || br != kbps || lv != level) continue;
                out.resize((size_t)size * 64);
                if (!dab::uepPuncture(mother.data(), idx, out.data())) return {};
                break;
            }
        }
        return out;
    }

    void cif(const EtiFrame& f, uint8_t* out) {
        static const int delay[16] = {0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15};     // EN 300 401 table 21
        static const std::vector<uint8_t> fill = [] { std::vector<uint8_t> s(511); dabgen::prbs(s.data(), 511); return s; }();
        for (int i = 0; i < kCifBits; i++) out[i] = fill[(size_t)((i + 37 * (cif_ % 511)) % 511)];   // capacity no sub-channel uses
        for (const EtiStream& s : f.streams) {
            std::vector<uint8_t> coded = code(s);
            const int size = (int)coded.size() / 64;
            if (!size || s.sad + size > dabgen::kCifCu) {
                DIAG_DEBUG_EVERY(548157, 10.0, "Sub-channel %d of the ETI input (%d kbit/s, protection 0x%02X, start %d) does not fit the standard and is left out.",
                                 s.scid, (int)s.data.size() / 3, s.tpl, s.sad);
                continue;
            }
            SubState& st = subs_[s.scid];
            if (st.size != size || st.tpl != s.tpl || st.bytes != (int)s.data.size()) {   // new or reconfigured: its history starts empty
                st.size = size; st.tpl = s.tpl; st.bytes = (int)s.data.size();
                for (auto& h : st.hist) h.assign(coded.size(), 0);
            }
            st.hist[(size_t)(cif_ % 16)] = std::move(coded);
            uint8_t* dst = out + (size_t)s.sad * 64;
            const int n = size * 64;
            for (int i = 0; i < n; i++) dst[i] = st.hist[(size_t)((cif_ - delay[i & 15] + 16) % 16)][(size_t)i];
        }
    }

    std::function<bool(EtiFrame&)> pop_;
    std::function<void()> lost_;
    std::array<EtiFrame, 4> pending_;
    int held_ = 0, last_ = -1, phase_ = -1;
    uint64_t cif_ = 0;
    std::map<int, SubState> subs_;
};

}  // namespace

std::shared_ptr<dabgen::EnsembleSource> makeEtiSource(std::function<bool(EtiFrame&)> pop, std::function<void()> lost) {
    return std::make_shared<EtiSource>(std::move(pop), std::move(lost));
}
std::shared_ptr<dabgen::EnsembleSource> makeEtiSource(std::shared_ptr<Input> in) {
    return makeEtiSource([in](EtiFrame& f) { return in->pop(f); }, [in] { in->noteDiscontinuity(); });
}

}  // namespace dect2::dabin
