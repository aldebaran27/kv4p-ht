# Custom build

This fork publishes **custom releases** of kv4p HT: each official release with this fork's extra changes on top. They're built automatically by `.github/workflows/custom-release.yml` and are not official kv4p HT releases.

## What's in it

Everything on the `custom` branch that isn't in the official code, currently:

* Radio pairing (Bluetooth bonding with a passkey blinked on the radio's LED) and firmware updates over Bluetooth
* The iPhone app
* On-air encryption of FreeDV voice and APRS messages (off by default)
* Extended transmit range for MARS/CAP (off by default)
* Headset-button PTT on Android
* A separate Android app ID (`com.vagell.kv4pht.custom`), named "kv4p HT (custom)", so it installs alongside the official app

## How releases happen

Once a day, the **Custom release** workflow:

1. Finds the newest official release tag (for example `v2.1.0.1`). If there's already a `v2.1.0.1-custom` release, it stops.
2. Replays the `custom` branch's changes onto that tag. Changes the official project has already merged unchanged are skipped automatically.
3. Builds the firmware, Android APK and unsigned iPhone app, and runs all the tests.
4. Publishes a release `v2.1.0.1-custom` with the APK, the firmware `.bin`, the unsigned `.ipa`, a git bundle of the exact changes, and `altstore-source.json`, the AltStore / SideStore source that lets iPhone users install and update the app for free ([IPHONE-INSTALL.md](IPHONE-INSTALL.md)).

Each firmware is stamped with a build label, the release plus the run number (for example `v2.1.0.1-custom+14`). The radio prints it in its USB startup text, and the custom apps show it next to the firmware version in Settings. The firmware version itself stays at the official number (19), because the apps use it as a compatibility check and the official app would refuse anything else.

It never pushes to any branch. You can also run it yourself from the **Actions** tab (**Custom release → Run workflow**), optionally naming a tag or forcing a rebuild.

## One-time setup

1. **Make `custom` the default branch.** GitHub only runs scheduled workflows from the default branch: **Settings → General → Default branch**.
2. **Turn on Issues** (**Settings → General → Features → Issues**), so the workflow can open an issue when the changes no longer apply.
3. **Create a signing key**, so each new APK installs over the previous one. On your own computer:

   ```
   keytool -genkeypair -v -keystore kv4p-custom.jks -alias kv4p-custom \
     -keyalg RSA -keysize 4096 -validity 10000
   base64 -w0 kv4p-custom.jks > kv4p-custom.jks.b64    # macOS: base64 -i kv4p-custom.jks -o kv4p-custom.jks.b64
   ```

   Then add four secrets under **Settings → Secrets and variables → Actions**:

   | Secret | Value |
   | --- | --- |
   | `KV4P_RELEASE_KEYSTORE_BASE64` | contents of `kv4p-custom.jks.b64` |
   | `KV4P_RELEASE_STORE_PASSWORD` | the keystore password |
   | `KV4P_RELEASE_KEY_ALIAS` | `kv4p-custom` |
   | `KV4P_RELEASE_KEY_PASSWORD` | the key password |

   Keep `kv4p-custom.jks` and its passwords somewhere safe. If you lose them, phones must uninstall the custom app before installing a newer one. Without the secrets, releases still work but use a debug key.

## When the changes don't apply

If the official project changes the same lines as a custom change, the workflow opens an issue naming the commit and files. To fix it, in a clone of this fork:

```
git fetch https://github.com/VanceVagell/kv4p-ht.git "refs/tags/v*:refs/tags/v*" main:upstream-main
git switch custom
git rebase --onto vX.Y.Z.W $(git merge-base custom upstream-main)
# resolve the conflicts, git add, git rebase --continue
git push --force-with-lease origin custom
```

Then run the workflow again. If the official project merged one of these features in a changed form (for example squashed), drop the custom commits for that feature during the rebase instead of resolving them.

## Adding or removing changes

Commit to the `custom` branch, or cherry-pick from a feature branch. The next official release picks the change up. To publish one right away, run the workflow with **force** on.

## Firmware

The custom firmware has the same version number as the official one, so the official app may offer to "update" a radio running custom firmware. Accepting removes the custom features until you flash the custom firmware again, from the custom app over USB, or as an update over Bluetooth from a paired phone.
