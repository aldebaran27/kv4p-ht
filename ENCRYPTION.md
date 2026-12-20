# Radio link encryption

kv4p HT can encrypt everything between your phone and the radio, over USB or Bluetooth: voice, APRS, control and radio state. It uses AES-256 and is off by default.

Nothing changes on the air. The radio transmits exactly what it would without encryption, so this is fine on amateur bands.

## Setting it up

You can give the phone and radio a shared key either over Bluetooth (no cable needed) or over USB.

### Over Bluetooth (pairing)

Do this somewhere private, such as at home.

1. Flash firmware that includes link pairing (once, by USB).
2. Power the radio on. It accepts pairing for 2 minutes after power-on. To reopen the window later, hold the radio's button for 5 seconds while no phone is connected; the LED flashes white.
3. Connect the phone over Bluetooth and, in **Settings → Encryption**, tap **Pair over Bluetooth**.
4. The phone shows four colours, and the radio's LED blinks four colours. If they match, tap **They match**. On boards with a button, also press the radio's button.
5. The key is saved on both sides, and the link is now encrypted.

If the colours don't match, tap **They don't match**, power-cycle the radio and try again. A mismatch means another device was in the middle. Protocol details: [docs/link-pairing.md](docs/link-pairing.md).

### Over USB

1. Connect the radio to your phone **by USB**.
2. In **Settings → Encryption**, turn on **Encrypt radio link**. The phone creates a random 256-bit key and stores it on the radio over the cable.

### Requiring it

Turn on **Require encryption over Bluetooth** to make the radio refuse unencrypted Bluetooth connections, including from other KISS apps. It then reveals nothing about its settings to them.

To turn encryption off, turn the setting off while the radio is connected by USB or over an encrypted link. USB always works without encryption, so a cable can always recover a radio.

## Limits

* One phone per radio. Pairing or setting up a second phone replaces the first phone's key.
* The key is kept in the radio's flash in readable form; anyone with the board in hand can extract it.
* On the phone, keys are encrypted with a hardware-backed Android Keystore key and are not included in backups. After a phone reset or restore, pair again.

## Firmware updates over Bluetooth

Once the link is encrypted, the app can update the radio's firmware over Bluetooth (**Settings → Update firmware over Bluetooth**). Only a paired phone or a USB connection can update, so nobody else in range can push firmware. See [docs/ota-updates.md](docs/ota-updates.md).

## For developers

* Protocol and handshake: [microcontroller-src/kv4p_ht_esp32_wroom_32/readme.md](microcontroller-src/kv4p_ht_esp32_wroom_32/readme.md#link-encryption)
* Reference implementation and test vectors: [tools/crypto_vectors.py](tools/crypto_vectors.py)
* Firmware: `linkCrypto.h`, `linkSession.h`, `linkKeyStore.h`, `linkPairing.h`, `otaUpdate.h`. Android: `com.vagell.kv4pht.crypto`, `radio/LinkSecurityController.java` and `radio/FirmwareOtaController.java`.
