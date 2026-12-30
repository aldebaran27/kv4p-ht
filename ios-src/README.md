# kv4p HT for iPhone (first version)

An iPhone app that talks to a kv4p HT radio over Bluetooth Low Energy, using
the same KISS/kv4p protocol as the Android app. iPhones can't talk to USB
accessories without Apple's paid licence, so this app is Bluetooth only.

## What works

- Find nearby radios and connect (reconnects to the last radio on launch).
- Tune (simplex or ±0.6 / ±5 MHz offset), CTCSS tones, squelch, 12.5/25 kHz, high/low power.
- Receive audio, S-meter, RX/TX status.
- On-screen PTT (hold to talk, or Sticky PTT to tap on/off); transmit is refused
  outside 144–148 and 420–450 MHz and stops after 3 minutes.
- Bluetooth headset: radio audio to the headset and transmit from the headset mic
  ("Use headset mic"), and "Headset button toggles PTT".
- **Memories:** saved channels with groups, offsets, tones and skip-on-scan;
  CHIRP CSV import/export.
- **Scanning** through the shown group, pausing on busy channels.
- **APRS:** heard list, message threads with acks and retries, and position
  beacons on the current channel or 144.390 MHz.
- **FreeDV 2400B digital voice** (Codec2 1300), when the radio's firmware supports it.
- **Radio pairing** (same as the Android app): iOS's own Bluetooth pairing,
  with the passkey the radio blinks on its LED, so the radio accepts commands
  and firmware only from your phones. What the radio transmits doesn't change.
  See `PAIRING.md`.
- **On-air encryption** (optional) of FreeDV voice and APRS messages, where your
  licence allows it; see `ON-AIR-ENCRYPTION.md`.
- **Extended transmit range** (optional, off by default) for MARS/CAP and other
  authorizations outside the ham bands.
- **Firmware updates over Bluetooth** from a paired phone (Settings › Update
  radio firmware); see `docs/ota-updates.md`.
- Keeps working with the screen locked (background audio and Bluetooth).

Pairing is in Settings › Radio pairing, and is offered automatically by a
radio that requires it; see `PAIRING.md`. The radio needs one USB
flash to get firmware that supports pairing and Bluetooth updates. Not ported
yet: repeater lookup, APRS digipeating, APRS-IS.

## Install without building

Install a custom release with AltStore or SideStore and your own Apple ID, no
Mac or paid account needed: see [IPHONE-INSTALL.md](../IPHONE-INSTALL.md).

## Build and run

You need a Mac with Xcode 15 or later, and an iPhone on iOS 17 or later.

```sh
brew install xcodegen
cd ios-src
xcodegen                 # creates KV4PHT.xcodeproj
open KV4PHT.xcodeproj
```

In Xcode, select the **KV4PHT** target → *Signing & Capabilities*, choose your
team, and change the bundle identifier to your own.
Plug in your iPhone and press Run. With a free Apple ID the app expires after
7 days; a paid developer account is needed for TestFlight or the App Store.

Power the radio from a charger or power bank, not a USB port on a phone or
computer: once a USB host talks to it, the firmware turns Bluetooth off until
it's power-cycled.

## Tests

The protocol code (KISS framing, kv4p commands, flow control, IMA ADPCM) is in
the `KV4PKit` Swift package so it can be tested without a phone:

```sh
cd ios-src/KV4PKit
swift test
```

`AdpcmVectors.swift` holds audio blocks produced by the Android app's
`ImaAdpcm.java`; the tests check the Swift codec reproduces them exactly.

## Layout

| Path | What it is |
| --- | --- |
| `KV4PKit/` | Platform-independent protocol code and tests |
| `KV4PHT/Radio/BLETransport.swift` | CoreBluetooth: scan, connect, chunked writes, notifications |
| `KV4PHT/Radio/RadioController.swift` | App state, PTT, ties everything together |
| `KV4PHT/Audio/AudioEngine.swift` | AVAudioEngine playback/capture, 16 kHz conversion, headset routing |
| `KV4PHT/Audio/HeadsetButton.swift` | Headset play/pause button as a PTT toggle |
| `KV4PHT/Views/` | SwiftUI screens |
| `project.yml` | XcodeGen project spec (Info.plist keys, background modes) |

## Export compliance and licences

The app implements no encryption itself: Bluetooth pairing and link encryption are done by iOS,
and the SHA-256 used to check firmware images is exempt. `ITSAppUsesNonExemptEncryption` is
therefore `false`, and App Store Connect doesn't ask export-compliance questions.

kv4p HT is GPL-3.0; the vendored Codec2 is LGPL-2.1 (see
`KV4PKit/Sources/Codec2/README.md`). The GPL and the App Store's terms are
widely considered incompatible, so publishing on the App Store needs the
copyright holders' agreement. Building it yourself, or with your own
developer account, is fine.
