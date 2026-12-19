# kv4p HT for iPhone (first version)

An iPhone app that talks to a kv4p HT radio over Bluetooth Low Energy, using
the same KISS/kv4p protocol as the Android app. iPhones can't talk to USB
accessories without Apple's paid licence, so this app is Bluetooth only.

## What works in this version

- Find nearby radios and connect (reconnects to the last radio on launch).
- Tune (simplex or ±0.6 / ±5 MHz offset), CTCSS tones, squelch, 12.5/25 kHz, high/low power.
- Receive audio, S-meter, RX/TX status.
- On-screen PTT (hold to talk, or Sticky PTT to tap on/off).
- Bluetooth headset: radio audio to the headset and transmit from the headset mic
  ("Use headset mic"), or listen in high quality and talk into the phone.
- "Headset button toggles PTT": the headset's play/pause button starts and stops transmit.
- Transmit is refused outside 144–148 and 420–450 MHz, and stops after 3 minutes.
- Keeps working with the screen locked (background audio and Bluetooth).

Not yet: memories, scanning, APRS, FreeDV, firmware updates, link encryption,
on-air encryption. A radio set to **require** an encrypted link won't connect;
turn that off in the Android app first.

## Build and run

You need a Mac with Xcode 15 or later, and an iPhone on iOS 17 or later.

```sh
brew install xcodegen
cd ios-src
xcodegen                 # creates KV4PHT.xcodeproj
open KV4PHT.xcodeproj
```

In Xcode, select the **KV4PHT** target → *Signing & Capabilities*, choose your
team, and change the bundle identifier from `com.example.kv4pht` to your own.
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

## Export compliance

The app has no encryption code of its own (Bluetooth pairing security is
provided by iOS), so `ITSAppUsesNonExemptEncryption` is `false`. If the AES
link or on-air encryption from the Android app is ported, set it to `true` and
answer App Store Connect's encryption questions.
