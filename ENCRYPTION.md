# Encryption

kv4p HT has two separate, optional kinds of AES-256 encryption. Both are off by default.

| | Radio link | On air |
| --- | --- | --- |
| Protects | Everything between your phone and the radio over USB or Bluetooth: voice, APRS, control, radio state | FreeDV digital voice and APRS messages as they are transmitted |
| Who needs the key | Your phone and your radio | Everyone in your group |
| Legal on ham bands | Yes (nothing changes on air) | **No** in the US and most countries |

## Radio link

Use this to stop someone nearby from listening to, or taking control of, the Bluetooth link between your phone and the radio.

1. Flash firmware that includes link encryption.
2. Connect the radio to your phone **by USB**.
3. In **Settings → Encryption**, turn on **Encrypt radio link**. The phone creates a random 256-bit key and stores it on the radio over the cable. The status line changes to "The link to this radio is encrypted."
4. Optional: turn on **Require encryption over Bluetooth**. The radio then refuses unencrypted Bluetooth connections, including from other KISS apps, and reveals nothing about its settings to them.
5. Unplug. Bluetooth connections from this phone are now encrypted.

To turn it off, turn the setting off while the radio is connected by USB or over an encrypted link. USB always works without encryption, so a cable can always recover a radio.

Limits:

* One phone per radio. Setting up a second phone replaces the first phone's key.
* The key is kept in the radio's flash in readable form; anyone with the board in hand can extract it.
* On the phone, keys are encrypted with a hardware-backed Android Keystore key and are not included in backups. After a phone reset or restore, set the radio up again over USB.

## On air (FreeDV voice and APRS messages)

> **Warning.** FCC rules (47 CFR 97.113(a)(4) for amateur radio, and Part 95 for GMRS) prohibit messages encoded to obscure their meaning, and most other countries have similar rules. Only use this where your license explicitly allows encryption. You are responsible for complying with the rules that apply to you.

What it does:

* **FreeDV 2400B digital voice** is encrypted before it reaches the radio. Stations without the key hear noise. While this is on, you also cannot hear unencrypted FreeDV stations.
* **APRS messages** are sent as `#E1…` text that only stations with the key can read. They are limited to 32 characters because APRS messages max out at 67. Received messages are stored as they arrived and decrypted for display, so they stay readable while the key is set.
* **Analog FM voice is never encrypted.** Position beacons and other APRS packets are not encrypted either.

Setting up a group:

1. In **Settings → Encryption → Group key**, tap **Edit**, then **Generate**, and share the key with your group over a private channel. A long passphrase also works, but everyone must type it exactly.
2. Everyone saves the same key. Compare the code shown next to "Group key" (for example `9636-5000`): if the codes match, the keys match.
3. Turn on **Encrypt digital voice and APRS messages on air** and accept the warning.

How it works, briefly:

* APRS messages use AES-256-CTR with a random nonce and a 64-bit HMAC-SHA256 tag, so tampered messages are rejected.
* FreeDV carries only 52 bits per 40 ms frame and has no error correction, so voice uses a self-synchronizing AES-256 cipher feedback mode with a random first frame on every transmission. A dropped frame costs one more frame (40 ms), and a bit error spreads into the next frame, so weak signals degrade a little faster than without encryption. There is no room for authentication in a voice frame.

## For developers

* Protocol and handshake: [microcontroller-src/kv4p_ht_esp32_wroom_32/readme.md](microcontroller-src/kv4p_ht_esp32_wroom_32/readme.md#link-encryption)
* Reference implementation and test vectors: [tools/crypto_vectors.py](tools/crypto_vectors.py)
* Firmware: `linkCrypto.h`, `linkSession.h`, `linkKeyStore.h`. Android: `com.vagell.kv4pht.crypto` and `radio/LinkSecurityController.java`.
