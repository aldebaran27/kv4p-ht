import KV4PKit
import SwiftUI

/// Link key for the connected radio and the on-air group key.
struct EncryptionSettingsView: View {
    @EnvironmentObject var keys: KeyStore
    @EnvironmentObject var radio: RadioController
    @State private var linkKeyText = ""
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
                        Button("Remove link key", role: .destructive) { keys.removeLinkKey(for: name) }
                    } else {
                        TextField("Paste the link key from the Android app", text: $linkKeyText)
                            .autocorrectionDisabled()
                            .textInputAutocapitalization(.never)
                            .font(.body.monospaced())
                        Button("Save link key") {
                            if keys.importLinkKey(linkKeyText, for: name) {
                                linkKeyText = ""
                                message = "Saved. Reconnect to the radio to encrypt the link."
                            } else {
                                message = "That isn't a link key. It's 43 letters, digits, - and _."
                            }
                        }
                        .disabled(linkKeyText.isEmpty)
                    }
                } else {
                    Text("Connect to a radio to manage its link key.").foregroundStyle(.secondary)
                }
            } header: {
                Text("Phone-to-radio link")
            } footer: {
                Text("The Android app sets the radio's link key over USB. An iPhone can't set one over Bluetooth, "
                     + "so copy the same key from the Android app. Both phones then use the encrypted link.")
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
