// SPDX-License-Identifier: MIT
#pragma once

#include "srt/srt.h"

// Socket options that exist only for this project's own fault-injection
// tests. They are deliberately absent from the installed headers: a library
// built without -DROBOTWEAX_SRT_ENABLE_TEST_HOOKS=ON answers both with
// SRT_EINVOP, and one of them replaces a private signing key. Their numeric
// values stay reserved in include/srt/srt.h so that no public option reuses
// them. This header is never installed.

// PRE write-only int32_t: -1 clears, 0..255 overrides the wire M1 0x7f16
// Flags byte emitted by a peer-auth caller, including values outside
// {0x00, 0x01, 0x03}.
inline constexpr SRT_SOCKOPT SRTO_ROBOTWEAX_PEERAUTH_TEST_M1_FLAGS =
    static_cast<SRT_SOCKOPT>(0x0100002f);

// PRE write-only 32-byte P-256 private scalar (or 0 bytes to clear) that
// overrides the signing key used for caller M3 while keeping the M1 offered
// identity unchanged, so tests can offer key A and prove with key B.
inline constexpr SRT_SOCKOPT SRTO_ROBOTWEAX_PEERAUTH_TEST_PROOF_KEY =
    static_cast<SRT_SOCKOPT>(0x01000030);
