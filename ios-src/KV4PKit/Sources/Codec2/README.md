# Codec2 (vendored)

The speech codec used by FreeDV digital voice. kv4p HT uses it in 1300 bit/s
mode: 320 samples at 8 kHz in, one 7-byte (52-bit) frame out, every 40 ms.

- Source: https://github.com/drowe67/codec2 at commit
  `e39d3f90b64ab2273fc292034e23a773ad026355`, `src/` only, the files in
  upstream's `CODEC2_SRCS` list (no HF modem, LDPC or FreeDV API).
- Licence: GNU LGPL 2.1, see `COPYING`. The rest of kv4p HT is GPL 3.
- Changes from upstream:
  - `codebook*.c` are generated from upstream's `src/codebook/*.txt` by
    `ios-src/tools/gen_codebooks.py`, which reproduces upstream's
    `generate_codebook.c` output (upstream generates them at build time).
  - `include/codec2/version.h` is filled in from `cmake/version.h.in` (2.0.0).
  - `codec2.h` moved to `include/` so Swift can import it.
