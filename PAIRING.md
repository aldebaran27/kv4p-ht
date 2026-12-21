# Pairing your phone with the radio

By default, any phone within Bluetooth range can connect to a kv4p HT and control it: change frequency, transmit, send APRS packets. Pairing lets the radio know which phone is yours. It is optional and off by default.

Once paired:

* Every frame between your phone and the radio is signed and encrypted with AES-256-GCM, over USB or Bluetooth. Forged, altered or replayed commands are dropped.
* Only your phone can update the radio's firmware over Bluetooth ([docs/ota-updates.md](docs/ota-updates.md)).
* With **Require pairing over Bluetooth** on, unpaired phones and other KISS apps can't control the radio at all.

Nothing changes on the air. The radio transmits exactly what it would without pairing, so this is fine on amateur bands. The link is encrypted because the same AES-GCM step that proves a frame came from your phone also encrypts it, not to hide anything: what the radio receives and transmits is public anyway.

## Setting it up

You can pair over Bluetooth (no cable needed) or over USB.

### Over Bluetooth

Do this somewhere private, such as at home.

1. Flash firmware that includes pairing (once, by USB).
2. Power the radio on. It accepts pairing for 2 minutes after power-on. To reopen the window later, hold the radio's button for 5 seconds while no phone is connected; the LED flashes white.
3. Connect the phone over Bluetooth and, in **Settings → Radio pairing**, tap **Pair over Bluetooth**.
4. The phone shows four colours, and the radio's LED blinks four colours. If they match, tap **They match**. On boards with a button, also press the radio's button.
5. The key is saved on both sides, and the link is now authenticated.

If the colours don't match, tap **They don't match**, power-cycle the radio and try again. A mismatch means another device was in the middle. Protocol details: [docs/link-pairing.md](docs/link-pairing.md).

### Over USB

1. Connect the radio to your phone **by USB**.
2. In **Settings → Radio pairing**, turn on **Pair with radio**. The phone creates a random 256-bit key and stores it on the radio over the cable.

### Requiring it

Turn on **Require pairing over Bluetooth** to make the radio refuse unpaired Bluetooth connections, including from other KISS apps. It then reveals nothing about its settings to them.

To unpair, turn **Pair with radio** off while the radio is connected by USB or from the paired phone. USB always works without pairing, since it needs the radio in hand, so a cable can always recover a radio.

## Limits

* One phone per radio. Pairing a second phone replaces the first phone's key.
* The key is kept in the radio's flash in readable form; anyone with the board in hand can extract it.
* On the phone, keys are encrypted with a hardware-backed Android Keystore key and are not included in backups. After a phone reset or restore, pair again.

## For developers

* Protocol and handshake: [microcontroller-src/kv4p_ht_esp32_wroom_32/readme.md](microcontroller-src/kv4p_ht_esp32_wroom_32/readme.md#link-encryption)
* Reference implementation and test vectors: [tools/crypto_vectors.py](tools/crypto_vectors.py)
* Firmware: `linkCrypto.h`, `linkSession.h`, `linkKeyStore.h`, `linkPairing.h`, `otaUpdate.h`. Android: `com.vagell.kv4pht.crypto`, `radio/LinkSecurityController.java` and `radio/FirmwareOtaController.java`.
