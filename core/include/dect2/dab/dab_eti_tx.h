// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Kristijonas Adomaitis and OnAir contributors

// Channel coding of an ensemble that arrives as ETI frames (dab_eti.h): energy dispersal, convolutional code and puncturing of the FIC and of every
// sub-channel, time interleaving, CIF multiplex. The result goes to the OFDM modulator of dab_gen.h (TxConfig::external). Transmission mode I.
#pragma once
#include "dect2/dab/dab_eti.h"
#include "dect2/dab/dab_gen.h"

namespace dect2::dabin {

// pop: the next frame of the input, false when there is none now; lost: told when the frame count jumps
std::shared_ptr<dabgen::EnsembleSource> makeEtiSource(std::function<bool(EtiFrame&)> pop, std::function<void()> lost = {});
std::shared_ptr<dabgen::EnsembleSource> makeEtiSource(std::shared_ptr<Input> in);

}  // namespace dect2::dabin
