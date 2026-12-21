/*
KV4P-HT (see http://kv4p.com)
Copyright (C) 2025 Vance Vagell

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with this program.  If not, see <http://www.gnu.org/licenses/>.
*/
#pragma once

#include <stdint.h>

// How the code is shown: for each of the four steps the built-in LED blinks
// (colour index + 1) times, 1 to 6, while an RGB LED (if fitted) shows the colour
// steadily. Boards without an RGB LED (v1.x) can still be checked by counting.
static constexpr uint32_t PAIR_BLINK_ON_MS = 300;
static constexpr uint32_t PAIR_BLINK_OFF_MS = 300;
static constexpr uint32_t PAIR_STEP_GAP_MS = 1200;
static constexpr uint32_t PAIR_CYCLE_PAUSE_MS = 2500;

// What the LEDs show at time t (ms) into the pairing display.
struct PairingLedFrame {
  int8_t colour;  // index into the six pairing colours, or -1 for off
  bool builtinOn; // the built-in single-colour LED
};

inline uint32_t pairingStepMs(uint8_t colour) {
  uint32_t blinks = (uint32_t)(colour % 6) + 1;
  return blinks * (PAIR_BLINK_ON_MS + PAIR_BLINK_OFF_MS) - PAIR_BLINK_OFF_MS;
}

inline PairingLedFrame pairingLedFrame(const uint8_t colours[4], uint32_t t) {
  uint32_t cycle = PAIR_CYCLE_PAUSE_MS + 3 * PAIR_STEP_GAP_MS;
  for (int i = 0; i < 4; i++) cycle += pairingStepMs(colours[i]);
  t %= cycle;
  for (int i = 0; i < 4; i++) {
    uint32_t step = pairingStepMs(colours[i]);
    if (t < step) {
      bool on = t % (PAIR_BLINK_ON_MS + PAIR_BLINK_OFF_MS) < PAIR_BLINK_ON_MS;
      return {(int8_t)(colours[i] % 6), on};
    }
    t -= step;
    if (i < 3) {
      if (t < PAIR_STEP_GAP_MS) return {-1, false};
      t -= PAIR_STEP_GAP_MS;
    }
  }
  return {-1, false};  // pause before repeating
}
