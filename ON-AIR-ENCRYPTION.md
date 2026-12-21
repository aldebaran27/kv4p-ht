# On-air encryption (FreeDV voice and APRS messages)

This is separate from [pairing](PAIRING.md), which controls which phones can use the radio and changes nothing on air. On-air encryption changes what the radio transmits. It is off by default.

> **Warning.** FCC rules (47 CFR 97.113(a)(4) for amateur radio, and Part 95 for GMRS) prohibit messages encoded to obscure their meaning, and most other countries have similar rules. Only use this where your license explicitly allows encryption. You are responsible for complying with the rules that apply to you.

What it does:

* **FreeDV 2400B digital voice** is encrypted before it reaches the radio. Stations without the key hear noise. While this is on, you also cannot hear unencrypted FreeDV stations.
* **APRS messages** are sent as `#E1…` text that only stations with the key can read. They are limited to 32 characters because APRS messages max out at 67. Received messages are stored as they arrived and decrypted for display, so they stay readable while the key is set.
* **Analog FM voice is never encrypted.** Position beacons and other APRS packets are not encrypted either.

Setting up a group:

1. In **Settings → On-air encryption → Group key**, tap **Edit**, then **Generate**, and share the key with your group over a private channel. A long passphrase also works, but everyone must type it exactly.
2. Everyone saves the same key. Compare the code shown next to "Group key" (for example `9636-5000`): if the codes match, the keys match.
3. Turn on **Encrypt digital voice and APRS messages on air** and accept the warning.

How it works, briefly:

* APRS messages use AES-256-CTR with a random nonce and a 64-bit HMAC-SHA256 tag, so tampered messages are rejected.
* FreeDV carries only 52 bits per 40 ms frame and has no error correction, so voice uses a self-synchronizing AES-256 cipher feedback mode with a random first frame on every transmission. A dropped frame costs one more frame (40 ms), and a bit error spreads into the next frame, so weak signals degrade a little faster than without encryption. There is no room for authentication in a voice frame.

## For developers

Done in the apps; the firmware is not involved. Android: `com.vagell.kv4pht.crypto.AirCrypto` (keys and APRS messages), `FreeDvCipher` (voice) and `AirMessageText` (display). iPhone: `AirKeys` and `FreeDvCipher` in `ios-src/KV4PKit/Sources/KV4PKit/AirCrypto.swift` (Settings › On-air encryption). Reference implementation and test vectors: [tools/crypto_vectors.py](tools/crypto_vectors.py).
