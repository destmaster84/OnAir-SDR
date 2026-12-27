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

## Not done: single-frequency networks

TIST and ATST are read and not used. The transmission is not timed by them and the radio's clock is not tied to the multiplexer's, so two
transmitters fed by the same stream are **not** synchronised, and over a long run the buffer drifts unless both share a reference.

## Verified

- `tests/dab/test_dab_eti.cpp`: ETI and EDI written by the test give the same carriers as the built-in transmitter; PFT repair; damaged input; UDP on localhost.
- Against ODR-DabMux 4.4.1 and ODR-DabMod 2.6.0 (by hand): 61 transmission frames from ETI and from EDI with PFT, EEP-A, EEP-B and UEP sub-channels,
  no bit different from ODR-DabMod in the FIC and the used capacity units.
- Live, by hand: ODR-DabMux 4.4.1 into the transmitter's generator and on into OnAir's DAB receiver (no radio), 16 s each over EDI/UDP with PFT,
  ETI/TCP and EDI/TCP: ensemble and service labels decoded, every received logical frame of the three sub-channels found in the multiplexer's input.
- Not verified: a radio on the air, a commercial multiplexer, multicast, the input state line in the Transmit window on screen.
