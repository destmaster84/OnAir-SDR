// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Kristijonas Adomaitis and OnAir contributors

// DAB ensemble input for the transmitter: the multiplex made by an external multiplexer, as ETI(NI) (ETS 300 799) or EDI (ETSI TS 102 693 over
// DCP, TS 102 821: AF packets, or PFT fragments with or without Reed-Solomon). The source is a file, a UDP port (unicast or multicast) or a TCP
// server this computer connects to. The transmitter only codes and modulates: services, labels and FIGs are the multiplexer's.
// Timestamps (TIST, ATST) are read and shown; the transmission is NOT timed by them, so this is not yet enough for a single-frequency network.
#pragma once
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <vector>

namespace dect2::dabin {

// One sub-channel of one 24 ms frame
struct EtiStream {
    int scid = 0, sad = 0, tpl = 0;      // SubChId, start capacity unit, protection (ETS 300 799 clause 5.4.1.2)
    std::vector<uint8_t> data;           // a multiple of 8 bytes; bit rate = size / 3 kbit/s
};

// One ETI frame = one CIF
struct EtiFrame {
    int fct = 0, fctMod = 250;           // frame count and where it wraps: 250 in ETI(NI), 5000 in EDI
    int fp = 0;                          // frame phase 0..7: fp % 4 == 0 starts a transmission frame of mode I
    int mid = 1;                         // transmission mode: 1 I, 2 II, 3 III, 0 IV
    std::vector<uint8_t> fic;            // 96 bytes in mode I (three FIBs, CRC included)
    std::vector<EtiStream> streams;
    uint32_t tist = 0xFFFFFF;            // units of 1/16384000 s after the second; 0xFFFFFF: none
    bool hasUtc = false;                 // EDI ATST
    uint32_t utcSeconds = 0;             // seconds since 2000-01-01 00:00:00 UTC, with the leap second offset below
    int utco = 0;
    uint16_t mnsc = 0xFFFF;              // ETI only: the two bytes that carry, over four frames, the date and time (first byte in the low half)
    int64_t timeNs = -1;                 // UTC time of the frame in ns since 1970 as the stream states it, without any offset; -1: not stated
};

// Works out EtiFrame::timeNs from what the frames carry. EDI states the second in every frame (ATST). ETI(NI) has only the fraction (TIST); the
// date and second come from the MNSC over four frames and are counted on from there when the fraction wraps (as ODR-DabMod does, so that both
// kinds of modulator agree in one network).
class FrameClock {
public:
    void stamp(EtiFrame& f);
    void reset() { *this = FrameClock(); }
private:
    int64_t sec_ = -1;
    uint32_t lastTist_ = 0xFFFFFF;
    int hold_ = 0, have_ = 0;
    uint16_t word_[4] = {};
};

// One ETI(NI) frame from its ERR byte. Both CRCs are checked. false: why says what is wrong.
bool parseEtiNi(const uint8_t* d, size_t n, EtiFrame& out, std::string* why = nullptr);

struct DecodeStats {
    uint64_t frames = 0;         // ETI frames delivered
    uint64_t crcBad = 0;         // ETI or AF packets thrown away for a bad CRC
    uint64_t junkBytes = 0;      // bytes skipped while searching
    uint64_t pftRecovered = 0;   // AF packets rebuilt by Reed-Solomon from an incomplete set of fragments
    uint64_t pftLost = 0;        // AF packets that could not be rebuilt
    bool edi = false;            // what arrives is EDI (else ETI)
};

// Bytes in, frames out; no sockets (the tests feed it directly). Recognises ETI(NI) (raw 6144-byte frames, or the "streamed" and "framed" forms with
// length fields: the frames are found by their sync word and header CRC) and EDI.
class Decoder {
public:
    using Sink = std::function<void(const EtiFrame&)>;
    explicit Decoder(Sink sink);
    ~Decoder();
    void feedDatagram(const uint8_t* d, size_t n);   // one UDP datagram: an AF packet, a PFT fragment, or ETI bytes
    void feedStream(const uint8_t* d, size_t n);     // a piece of a TCP stream or of a file
    void flush();                                    // the end of the input: hand on what is still waiting for PFT fragments
    DecodeStats stats() const;
    struct Impl;
private:
    std::unique_ptr<Impl> p_;
};

struct InputStats {
    DecodeStats dec;
    bool open = false, connected = false;   // connected: data arrived in the last second (a file: always)
    int queued = 0;                          // frames waiting (24 ms each)
    uint64_t underruns = 0;                  // times the buffer ran empty (the transmitter is silent until it has filled again)
    uint64_t dropped = 0;                    // frames thrown away because the input runs faster than the radio
    uint64_t discontinuities = 0;            // jumps of the frame count
    uint32_t tist = 0xFFFFFF;                // of the last frame taken
    int services = 0, kbps = 0;              // sub-channels of the last frame and their total bit rate
    std::string address, note;
    bool timed = false;                      // sending at the stream's time (single-frequency network)
    int marginMs = 0;                        // timed: how long before its transmission time the last frame sent was taken from the buffer
    uint64_t late = 0, untimed = 0;          // timed: frames that came too late to be sent, and frames without a time
};

// A live or file source of frames. Spec: udp://@:12000, udp://239.1.2.3:12000, tcp://host:9000, or the path of an ETI / EDI file (played in a loop).
class Input {
public:
    // prefillMs: how much is collected before the first frame is handed out, to ride over network jitter (live inputs)
    static std::shared_ptr<Input> open(const std::string& spec, int prefillMs, std::string& err, bool timed = false);   // timed: no pre-fill, a long buffer
    ~Input();
    bool pop(EtiFrame& f);                   // never blocks. false: nothing to send now
    void noteDiscontinuity();
    void noteTiming(int marginMs, uint64_t late, uint64_t untimed);   // from the timed source: the values for stats()
    InputStats stats() const;
    struct Impl;
private:
    Input();
    std::unique_ptr<Impl> p_;
};

InputStats lastInputStats();                 // of the most recently opened input (open = false when none), for the transmit panel

}  // namespace dect2::dabin
