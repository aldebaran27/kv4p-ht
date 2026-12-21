import KV4PKit
import SwiftUI

/// On-air encryption of FreeDV voice and APRS messages with a group key.
struct AirEncryptionSettingsView: View {
    @EnvironmentObject var keys: KeyStore
    @State private var groupKeyText = ""
    @State private var working = false
    @State private var confirmAir = false
    @State private var message: String?

    var body: some View {
        Form {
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
        .navigationTitle("On-air encryption")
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
