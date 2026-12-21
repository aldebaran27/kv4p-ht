import KV4PKit
import SwiftUI

/// Pairing between this phone and the connected radio.
struct EncryptionSettingsView: View {
    @EnvironmentObject var keys: KeyStore
    @EnvironmentObject var radio: RadioController
    @State private var confirmTurnOff = false
    @Environment(\.dismiss) private var dismiss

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
        }
        .navigationTitle("Radio pairing")
        .alert("Unpair this radio?", isPresented: $confirmTurnOff) {
            Button("Cancel", role: .cancel) {}
            Button("Unpair", role: .destructive) { radio.turnOffLinkEncryption() }
        } message: {
            Text("The radio forgets its key, so no phone is paired with it until one pairs again.")
        }
    }
}
