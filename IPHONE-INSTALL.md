# Installing the iPhone app

The kv4p HT (custom) iPhone app is free and open source, and it isn't on the App
Store. You install it yourself with **AltStore** (or SideStore), using your own
Apple ID. No paid Apple developer account is needed, by you or anyone else.

**Needs:** an iPhone with iOS 17 or later, your Apple ID, and a Windows PC or Mac
for the first setup.

## Limits that Apple puts on free installs

- **The app stops opening after 7 days unless it's refreshed.** AltStore refreshes it
  for you in the background while your computer (running AltServer) is on the same
  Wi-Fi, or you can tap **Refresh All** in AltStore. Refreshing keeps your settings,
  memories and pairing.
- **At most 3 sideloaded apps at once**, and AltStore itself counts as one.

## 1. Set up AltStore (once)

Follow AltStore's own guide for your computer; it takes about 10 minutes:

- Windows: https://faq.altstore.io/altstore-classic/how-to-install-altstore-windows
- Mac: https://faq.altstore.io/altstore-classic/how-to-install-altstore-macos

At the end you will have trusted your Apple ID on the iPhone
(Settings › General › VPN & Device Management) and turned on
**Developer Mode** (Settings › Privacy & Security › Developer Mode).

## 2. Add the kv4p HT source (recommended)

In AltStore, open **Sources**, tap **+**, and enter:

```
https://github.com/aldebaran27/kv4p-ht/releases/latest/download/altstore-source.json
```

Then find **kv4p HT (custom)** in the source and tap **Free** to install it.
New custom releases show up in AltStore as updates.

SideStore uses the same kind of source, so the same URL works there.

## Or: install one release by hand

Download `KV4PHT-<version>-unsigned.ipa` from a
[release](https://github.com/aldebaran27/kv4p-ht/releases), open it on the iPhone,
and share it to AltStore (or in AltStore: **My Apps › +** and pick the file).
You won't get update notices this way.

## First run

The app asks for Bluetooth (to talk to the radio), the microphone (to transmit)
and, only if you send APRS position beacons, your location. To pair with a radio,
see [PAIRING.md](PAIRING.md).

This is not an official kv4p HT app.
