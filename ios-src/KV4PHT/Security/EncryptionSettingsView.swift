import KV4PKit
import SwiftUI

/// Link key for the connected radio and the on-air group key.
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
                    LabeledContent("Link", value: radio.linkEncrypted ? "Encrypted" : "Not encrypted")
                    if let fp = keys.linkKeyFingerprint(for: name) {
                        LabeledContent("Key fingerprint", value: fp)
                    }
                    if radio.linkEncrypted {
                        Toggle("Refuse unencrypted Bluetooth connections", isOn: Binding(
                            get: { keys.requireEncryption(for: name) },
                            set: { radio.setRequireEncryption($0) }))
                        Button("Turn off link encryption", role: .destructive) { confirmTurnOff = true }
                    }
                    if radio.isConnected {
                        Button(keys.linkKeyFingerprint(for: name) == nil ? "Pair over Bluetooth" : "Pair again") {
                            dismiss()
                            radio.offerPairing()
                        }
                    }
                } else {
                    Text("Connect to a radio to set up its encrypted link.").foregroundStyle(.secondary)
                }
            } header: {
                Text("Phone-to-radio link")
            } footer: {
                Text("Pairing creates a key shared by this phone and the radio, so everything between them is "
                     + "encrypted with AES-256. Pairing again replaces the key; other phones then need to pair too.")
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
        .navigationTitle("Encryption")
        .alert("Turn off link encryption?", isPresented: $confirmTurnOff) {
            Button("Cancel", role: .cancel) {}
            Button("Turn off", role: .destructive) { radio.turnOffLinkEncryption() }
        } message: {
            Text("The radio forgets its key, so no phone's link to it is encrypted until one pairs again.")
        }
        .alert("Encrypt on air?", isPresented: $confirmAir) {
            Button("Cancel", role: .cancel) {}
            Button("Turn on") { keys.airEncryptionEnabled = true }
        } message: {
            Text("In the US (FCC Part 97.113) and most other countries, amateur radio transmissions may not be "
                 + "encoded to hide their meaning. Only use this where your licence allows it.")
        }
        .alert("Encryption", isPresented: Binding(get: { message != nil }, set: { if !$0 { message = nil } })) {
            Button("OK", role: .cancel) {}
        } message: { Text(message ?? "") }
    }
}
