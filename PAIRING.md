# Pairing your phone with the radio

By default, any phone within Bluetooth range can connect to a kv4p HT and control it: change frequency, transmit, send APRS packets. Pairing lets the radio know which phones are yours. It uses Bluetooth's own pairing, the same as headphones or a watch, and it's optional.

Once a phone is paired:

* Only paired phones, or a USB cable, can update the radio's firmware over Bluetooth ([docs/ota-updates.md](docs/ota-updates.md)).
* With **Require pairing over Bluetooth** on, unpaired phones can't control the radio at all.
* The Bluetooth link is encrypted by the Bluetooth hardware itself, at no cost to the radio.

Nothing changes on the air. The radio transmits exactly what it would without pairing.

## Pairing a phone

1. **Open pairing.** Turn the radio off and on. For the next 2 minutes it accepts a new phone. On boards with a button, you can also hold the button for 5 seconds while no phone is connected; the LED blinks fast to confirm.
2. **Get the code.** The radio has no screen, so it shows its random 6-digit code in two ways:
   * **On USB (every board):** plug the radio into a computer and open a serial terminal at 115200 baud, for example `python3 -m serial.tools.miniterm /dev/ttyUSB0 115200`. While pairing is open, the radio prints `Bluetooth pairing code: 123456` every 10 seconds. Keep it plugged in while you pair; Bluetooth stays on as long as nothing sends data to the radio over USB.
   * **On the blue LED, if the ESP32 board has one** (many v1.x boards only have a red power LED, which the firmware can't control): count the blinks for each digit; 10 blinks means 0. There's a short pause between digits and a long pause before the code repeats. Boards with an RGB LED blink it too.
3. **Pair.** Connect to the radio in the app, then go to **Settings → Radio pairing → Pair this phone** (or tap **Pair** when the app offers it). When your phone asks for the Bluetooth pairing code, type the 6 digits. (The **Pair** button on the *Connect radio* screen only adds the radio to the app's list; it doesn't do this pairing.)

Every time pairing opens, the radio picks a new code. After 3 wrong codes, or once a phone has paired, it stops accepting new phones until it's turned off and on again.

Other Bluetooth LE KISS apps can pair through your phone's Bluetooth settings, as long as the phone asks for the code. A pairing that needed no code isn't trusted (see below).

## If the phone pairs without asking for a code

The radio also speaks Bluetooth Classic, for older KISS apps, and pairing with it from your phone's Bluetooth settings needs no code. That pairing gives no trust: the radio only trusts a phone that typed its passkey, and the app only says "paired" once the radio confirms it. If pairing in the app finishes without a code prompt, or says it didn't work, remove the radio in your phone's Bluetooth settings (Forget / Unpair), then pair again from the app.

With a USB serial terminal open, the radio prints each result, for example `Bluetooth pairing result: NOT trusted (secured=yes, passkey-protected=no, ...)`.

## Settings

All of these are in **Settings → Radio pairing**, and only a paired phone or a USB connection can change them:

* **Require pairing over Bluetooth:** the radio ignores unpaired phones. They can see only that pairing is required. Bluetooth Classic connections, used by some older KISS apps, are refused. USB always works.
* **Let another phone pair:** opens pairing for 2 minutes with a new code, so you don't need to power-cycle the radio.
* **Forget all paired phones:** the radio forgets every phone, including the one you're using.

## If you lose your phone

Turn the radio off and on and pair your new phone within 2 minutes. To remove the lost phone, use **Forget all paired phones** from the new phone (or over USB), then turn the radio off and on and pair the new phone again.

## Limits

* Someone who can see the radio's LED during the 2 minutes after you power it on could pair too. Pair somewhere private, and check **Settings → Radio pairing** for the number of paired phones.
* Bonding keys are kept in the radio's flash. Anyone with the board in hand can read them, or reflash it.

## For developers

Protocol and implementation details: [microcontroller-src/kv4p_ht_esp32_wroom_32/readme.md](microcontroller-src/kv4p_ht_esp32_wroom_32/readme.md#bluetooth-pairing).
