import KV4PKit
import SwiftUI

/// Pairing with the connected radio, and the on-air group key.
struct EncryptionSettingsView: View {
    @EnvironmentObject var keys: KeyStore
    @EnvironmentObject var radio: RadioController
    @State private var confirmTurnOff = false
    @Environment(\.dismiss) private var dismiss
    @State private var groupKeyText = ""
    @State private var working = false
    @State private var confirmAir = false
    @State private var message: String?

    var body: some View {
        Form {
            Section {
                if let name = radio.radioName {
                    let _ = keys.linkKeysVersion
                    LabeledContent("Radio", value: name)
                    LabeledContent("Link", value: radio.linkEncrypted ? "Paired" : "Not paired")
                    if let fp = keys.linkKeyFingerprint(for: name) {
                        LabeledContent("Key fingerprint", value: fp)
                    }
                    if radio.linkEncrypted {
                        Toggle("Require pairing over Bluetooth", isOn: Binding(
                            get: { keys.requireEncryption(for: name) },
                            set: { radio.setRequireEncryption($0) }))
                        Button("Unpair", role: .destructive) { confirmTurnOff = true }
                    }
                    if radio.isConnected {
                        Button(keys.linkKeyFingerprint(for: name) == nil ? "Pair over Bluetooth" : "Pair again") {
                            dismiss()
                            radio.offerPairing()
                        }
                    }
                } else {
                    Text("Connect to a radio to pair with it.").foregroundStyle(.secondary)
                }
            } header: {
                Text("This radio")
            } footer: {
                Text("Pairing lets the radio know which phone is yours. Every frame between them is signed and "
                     + "encrypted with AES-256, so forged commands are dropped, and only a paired phone can update "
                     + "the firmware over Bluetooth. What the radio transmits doesn't change. Turn on Require "
                     + "pairing to keep unpaired phones from controlling the radio at all.")
            }

            Section {
                if let fp = keys.airFingerprint {
                    LabeledContent("Group key fingerprint", value: fp)
                    Toggle("Encrypt digital voice and APRS messages on air", isOn: Binding(
                        get: { keys.airEncryptionEnabled },
                        set: { on in if on { confirmAir = true } else { keys.airEncryptionEnabled = false } }))
                    Button("Remove group key", role: .destructive) { keys.clearGroupKey() }
                } else {
                    TextField("Group key or passphrase", text: $groupKeyText)
                        .autocorrectionDisabled()
                        .textInputAutocapitalization(.never)
                    HStack {
                        Button("Generate") { groupKeyText = AirKeys.generateKeyText() }
                        Spacer()
                        Button("Save") {
                            working = true
                            Task {
                                let ok = await keys.setGroupKey(groupKeyText)
                                working = false
                                if ok { UIPasteboard.general.string = groupKeyText; groupKeyText = "" }
                                message = ok ? "Saved, and copied so you can share it with your group."
                                    : "Enter a key or passphrase."
                            }
                        }
                        .disabled(groupKeyText.isEmpty || working)
                    }
                    if working { ProgressView() }
                }
            } header: {
                Text("On-air encryption")
            } footer: {
                Text("Everyone in your group needs the same key; compare fingerprints to check. Analog FM is never "
                     + "encrypted. Incoming encrypted APRS messages are shown whenever a key is saved.")
            }
        }
        .navigationTitle("Pairing and encryption")
        .alert("Unpair this radio?", isPresented: $confirmTurnOff) {
            Button("Cancel", role: .cancel) {}
            Button("Unpair", role: .destructive) { radio.turnOffLinkEncryption() }
        } message: {
            Text("The radio forgets its key, so no phone is paired with it until one pairs again.")
        }
        .alert("Encrypt on air?", isPresented: $confirmAir) {
            Button("Cancel", role: .cancel) {}
            Button("Turn on") { keys.airEncryptionEnabled = true }
        } message: {
            Text("In the US (FCC Part 97.113) and most other countries, amateur radio transmissions may not be "
                 + "encoded to hide their meaning. Only use this where your licence allows it.")
        }
        .alert("On-air encryption", isPresented: Binding(get: { message != nil }, set: { if !$0 { message = nil } })) {
            Button("OK", role: .cancel) {}
        } message: { Text(message ?? "") }
    }
}
