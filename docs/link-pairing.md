# Bluetooth pairing

Pairing sets the radio's link key over Bluetooth, so a phone doesn't need a USB
cable to become the radio's paired phone. The link key authenticates (and
encrypts) every frame, so the radio can tell the paired phone's commands and
firmware updates from anyone else's. See [PAIRING.md](../PAIRING.md).
Implementations: firmware `linkPairing.h`, Android `crypto/LinkPairing.java` +
`LinkSecurityController`. `tools/crypto_vectors.py` is the shared reference;
both test suites assert its vectors.

## Using it

1. Turn the radio off and on (or, on boards with a button, hold the button for
   5 seconds while no phone is connected; the blue LED blinks fast and the
   colour LED, if fitted, flashes white).
2. Within 2 minutes, tap **Pair** in the app.
3. The radio shows a four-step code, pauses and repeats. In each step the
   ESP32 board's blue LED blinks 1 to 6 times and the colour LED (if the board
   has one) shows the matching colour. The app shows the same steps as numbered
   colours. If they match, tap **It matches** (if the radio has asked for its
   button, press it first).
4. The app saves the key, and the link is authenticated from then on.

If the radio requires pairing and doesn't know the phone, the app offers
pairing instead of failing. Pairing again replaces the key, so other phones
need to pair again too. Once paired, the app can make the radio refuse unpaired
Bluetooth connections, or remove the pairing.

## Why it's safe

| Threat | What stops it |
| --- | --- |
| Someone records the Bluetooth traffic | P-256 ECDH: the key never crosses the air. |
| Someone far away pairs with your radio | Pairing only works inside the window, which needs someone at the radio (power cycle or a 5 s button hold with no phone connected). One pairing closes the window. |
| A man in the middle during pairing | The four-step code comes from both public keys. The phone commits to its key before seeing the radio's, so an attacker can't search for keys that make both sides show the same code (1 in 1296 chance per attempt, and a failed attempt is visible). |
| A man in the middle pairs *the radio* with itself | Once the radio has seen its button pressed, it only saves a key after another physical press, so a person approved it on the radio too. On boards without one (v1.x), the window is the protection: if the code doesn't match, power-cycle and pair again somewhere private. |

## Protocol

All frames are kv4p vendor frames. `COMMAND_HOST_PAIR` (0x13, phone to radio)
and `COMMAND_PAIR` (0x13, radio to phone) are accepted in plaintext even when
the radio requires encryption; they do nothing outside the pairing window.

```
phone -> COMMIT  [1, commit(32)]        commit = SHA-256("kv4p pair commit v1" || phonePub)
radio -> KEY     [1, status, radioPub(65)]
phone -> REVEAL  [2, phonePub(65)]      radio checks the commitment
radio -> SHOWING [2, status, needsButton]   LEDs now show the code
phone -> CONFIRM [3, mac(16)]           after the user says the code matches
radio -> RESULT  [3, status]            OK = key saved; BUTTON_REQUIRED = press, then confirm again
phone -> CANCEL  [4]
```

Public keys are uncompressed P-256 points (`04 || X || Y`). Status codes: 0 OK,
1 window closed, 2 busy (another phone is pairing), 3 bad request, 4 rejected,
5 button required, 6 storage error, 7 timeout (90 s per step).

```
shared  = ECDH(P-256) x-coordinate (32 bytes)
keys    = HKDF-SHA256(ikm=shared, salt=phonePub||radioPub, info="kv4p pair v1", L=96)
          -> linkKey(32) | sasKey(32) | confirmKey(32)
colours = HMAC-SHA256(sasKey, "kv4p pair sas v1")[0:2], big-endian, mod 1296,
          as 4 base-6 digits, most significant first:
          0 red, 1 green, 2 blue, 3 yellow, 4 purple, 5 white
          (colour c is also shown as c + 1 blinks of the built-in LED)
confirm = HMAC-SHA256(confirmKey, "kv4p pair host confirm v1")[0:16]
```

### How the radio shows the code

Every board config lists the optional button pins and an RGB LED pin, whether
or not those parts are fitted, so the radio shows the code both ways at once
(`pairingLed.h`). For each step it holds the colour on the RGB LED while the
built-in LED (GPIO 2 on the ESP32 board) blinks c + 1 times, 300 ms on and
300 ms off. It then waits 1.2 s before the next step, and 2.5 s before
repeating all four.

`needsButton` is set only once the radio has seen a real button press, which
it remembers in NVS (`kv4p-pair` / `button`). A configured pin with nothing
attached is pulled up and never reads as pressed, so boards without buttons
never ask for one.

After RESULT OK the phone runs the normal link handshake (`COMMAND_HOST_LINK_HELLO`)
with `linkKey`. The radio keeps its "require encryption on Bluetooth" setting
across a re-pair. A phone that gets no KEY reply within 5 seconds treats the
radio's firmware as too old to pair.
