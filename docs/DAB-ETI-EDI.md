<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<!-- Copyright (C) 2026 Kristijonas Adomaitis and OnAir contributors -->

# DAB / DAB+ transmit from ETI or EDI

The DAB transmitter can take its ensemble from an external multiplexer (ODR-DabMux or a commercial one) instead of making it itself. OnAir then
does the channel coding and the OFDM modulation; services, labels and FIGs are the multiplexer's.

In the Transmit window choose DAB / DAB+, set **Ensemble source** to **ETI / EDI input** and give the input:

| Input | Meaning |
|---|---|
| `udp://@:12000` | listen on a UDP port (the default) |
| `udp://239.1.2.3:12000` | join a multicast group |
| `tcp://host:9000` | connect to a server that sends ETI or EDI |
| a file path | an ETI or EDI file, played in a loop |

Accepted: ETI(NI) (ETS 300 799; raw, streamed or framed) and EDI (TS 102 693 over DCP, TS 102 821: AF packets or PFT fragments, with Reed-Solomon
repair of lost fragments). Which of the two is recognised from the data. Transmission mode I only. TII can still be added by OnAir.

The network input has a jitter buffer (**Input buffer**, 500 ms). When it runs empty the transmitter is silent until it has filled again; when the
multiplexer runs faster than the radio the oldest frames are dropped. PFT adds its own delay when fragments are lost (up to 48 frames).

## Single-frequency network

Switch on **Single-frequency network**. Every transmission frame then goes out at

    the stream's time of its first ETI frame + **Transmission offset**

the same convention as ODR-DabMod, so both can be in one network. The stream's time is the EDI timestamp (ATST / TSTA), or for ETI(NI) the TIST
with the date and second from the MNSC. The multiplexer has to send timestamps.

| Needed | For |
|---|---|
| 10 MHz into the radio | carrier frequency and sample clock |
| 1PPS into the radio | the instant the signal starts |
| the computer's clock right to about 0.2 s (NTP, PTP, GNSS receiver) | knowing which second a pulse is |
| a sample rate of exactly 2.048 Msps | |

| Radio | 10 MHz | 1PPS (3.3 V) |
|---|---|---|
| HackRF One | CLKIN | pin 16 of header P28 (ground: pin 2) |
| HackRF Pro | CLKIN / P1 | SMA P2 |
| USRP | REF IN | PPS IN (or the GPSDO inside) |

The radio starts on a pulse and then runs from the 10 MHz. Where a frame is missing or late, the transmitter is silent for that time and later
frames stay at their own times. A HackRF that runs out of samples (computer too slow) stops and starts again on a later pulse. The offset has to be
larger than the network delay plus about 0.5 s. The input state line says how far ahead of its time the last frame was ready.

The offset also absorbs the fixed delay of the radio's own chain, which is **not measured**: compare the transmitter with another one of the
network (or an oscilloscope against the 1PPS) and correct the offset.

Not available: SoapySDR radios, the browser build, GPS/PPS monitoring after the start (a lost 10 MHz is not noticed).

## Verified

- `tests/dab/test_dab_eti.cpp`: ETI and EDI written by the test give the same carriers as the built-in transmitter; PFT repair; damaged input; UDP on localhost.
- Against ODR-DabMux 4.4.1 and ODR-DabMod 2.6.0 (by hand): 61 transmission frames from ETI and from EDI with PFT, EEP-A, EEP-B and UEP sub-channels,
  no bit different from ODR-DabMod in the FIC and the used capacity units.
- Live, by hand: ODR-DabMux 4.4.1 into the transmitter's generator and on into OnAir's DAB receiver (no radio), 16 s each over EDI/UDP with PFT,
  ETI/TCP and EDI/TCP: ensemble and service labels decoded, every received logical frame of the three sub-channels found in the multiplexer's input.
- `tests/dab/test_dab_sfn_tx.cpp`: ETI and EDI times; with a simulated clock every transmission frame starts at the sample its time says, also
  after lost frames; the choice of the pulse; radios without a PPS start are refused.
- Not verified: **any timing on a real radio** (HackRF, HackRF Pro, USRP: the start on the pulse, the drift over hours, the chain delay), a radio on
  the air, a commercial multiplexer, multicast, the Transmit window on screen. On a HackRF Pro update the firmware and check the trigger first
  (greatscottgadgets/hackrf issue 1802 reports a trigger that did not engage).
