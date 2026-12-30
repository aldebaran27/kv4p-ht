#!/usr/bin/env python3
"""Writes the AltStore / SideStore source for a custom release.

People add the source's URL to AltStore or SideStore once; new custom releases
then show up there as updates. The app's version, size, minimum iOS version and
permission texts are read from the .ipa itself, so they always match it.

Usage: altstore_source.py <ipa> <release tag> <owner/repo> <output.json>
"""

import datetime
import json
import os
import plistlib
import sys
import zipfile


def app_info(ipa_path):
    with zipfile.ZipFile(ipa_path) as ipa:
        names = [n for n in ipa.namelist()
                 if n.startswith("Payload/") and n.endswith(".app/Info.plist") and n.count("/") == 2]
        if len(names) != 1:
            raise SystemExit(f"expected one app in {ipa_path}, found {names}")
        return plistlib.loads(ipa.read(names[0]))


def build_source(info, ipa_path, release, repo, now):
    base = f"https://github.com/{repo}"
    privacy = {k: v for k, v in sorted(info.items())
               if k.startswith("NS") and k.endswith("UsageDescription")}
    version = {
        "version": info["CFBundleShortVersionString"],
        "buildVersion": info["CFBundleVersion"],
        "marketingVersion": release,
        "date": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "localizedDescription": f"Custom build {release}. See the release notes on GitHub.",
        "downloadURL": f"{base}/releases/download/{release}/KV4PHT-{release}-unsigned.ipa",
        "size": os.path.getsize(ipa_path),
    }
    if "MinimumOSVersion" in info:
        version["minOSVersion"] = info["MinimumOSVersion"]
    icon = f"https://raw.githubusercontent.com/{repo}/custom/ios-src/KV4PHT/Assets.xcassets/AppIcon.appiconset/icon-1024.png"
    return {
        "name": "kv4p HT (custom)",
        "subtitle": "Unofficial custom builds of the kv4p HT radio app",
        "description": "Custom builds of the open-source kv4p HT app. Not an official kv4p HT release.",
        "iconURL": icon,
        "website": base,
        "tintColor": "#1A54A0",
        "apps": [{
            "name": info.get("CFBundleDisplayName", "kv4p HT (custom)"),
            "bundleIdentifier": info["CFBundleIdentifier"],
            "developerName": repo.split("/")[0],
            "subtitle": "Control your kv4p HT radio over Bluetooth",
            "localizedDescription": (
                "Free, open-source app for the kv4p HT handheld radio. Tune, transmit and "
                "receive over Bluetooth, with APRS, FreeDV digital voice, memories and "
                "scanning, headset push-to-talk, radio pairing and firmware updates over "
                "Bluetooth. Source: " + base),
            "iconURL": icon,
            "category": "utilities",
            "versions": [version],
            "appPermissions": {"entitlements": [], "privacy": privacy},
        }],
        "news": [],
    }


def main(argv):
    if len(argv) != 5:
        raise SystemExit(__doc__)
    ipa_path, release, repo, out = argv[1:]
    info = app_info(ipa_path)
    source = build_source(info, ipa_path, release, repo, datetime.datetime.now(datetime.timezone.utc))
    with open(out, "w") as f:
        json.dump(source, f, indent=2)
        f.write("\n")


if __name__ == "__main__":
    main(sys.argv)
