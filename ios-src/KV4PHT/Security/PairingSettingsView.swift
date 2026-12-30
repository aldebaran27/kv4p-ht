import KV4PKit
import SwiftUI

/// Pairing with the connected radio: status, and (from a paired phone) the radio's settings.
struct PairingSettingsView: View {
    @EnvironmentObject var radio: RadioController
    @State private var confirmForget = false
    @State private var windowOpened = false
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        Form {
            Section {
                if !radio.isConnected {
                    Text("Connect to a radio to pair with it.").foregroundStyle(.secondary)
                } else if let state = radio.security {
                    LabeledContent("This phone", value: state.trusted ? "Paired" : "Not paired")
                    LabeledContent("Paired phones", value: "\(state.pairedPhones)")
                    if state.trusted {
                        Toggle("Require pairing over Bluetooth", isOn: Binding(
                            get: { state.requirePairing },
                            set: { radio.setRequirePairing($0) }))
                        Button("Let another phone pair") {
                            radio.openPairingWindow()
                            windowOpened = true
                        }
                        Button("Forget all paired phones", role: .destructive) { confirmForget = true }
                    } else {
                        Button("Pair this phone") {
                            dismiss()
                            radio.offerPairing()
                        }
                    }
                } else {
                    Text("This radio's firmware doesn't support pairing. Update it by USB to use pairing.")
                        .foregroundStyle(.secondary)
                }
            } header: {
                Text(radio.radioName ?? "This radio")
            } footer: {
                Text("Pairing lets the radio know which phones are yours. Only a paired phone can update its "
                     + "firmware over Bluetooth, and with Require pairing on, unpaired phones can't control it "
                     + "at all. What the radio transmits doesn't change.")
            }
        }
        .navigationTitle("Radio pairing")
        .alert("Forget all paired phones?", isPresented: $confirmForget) {
            Button("Cancel", role: .cancel) {}
            Button("Forget", role: .destructive) { radio.forgetAllPairedPhones() }
        } message: {
            Text("The radio will forget every paired phone, including this one. To pair again, turn the radio "
                 + "off and on and pair within 2 minutes. Also remove the radio under Settings › Bluetooth on "
                 + "this iPhone.")
        }
        .alert("Pairing open", isPresented: $windowOpened) {
            Button("OK", role: .cancel) {}
        } message: {
            Text("The radio is accepting a new phone for 2 minutes. On the other phone, pair using the code "
                 + "the radio prints on USB or blinks on its blue LED.")
        }
    }
}
