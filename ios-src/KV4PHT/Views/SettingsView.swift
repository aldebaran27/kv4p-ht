import SwiftUI

struct SettingsView: View {
    @EnvironmentObject var radio: RadioController
    @Environment(\.dismiss) private var dismiss
    @State private var choosingFirmware = false
    @State private var confirmExtendedTx = false

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    Toggle("Use headset mic", isOn: $radio.useHeadsetMic)
                } footer: {
                    Text("On: a Bluetooth headset carries both your voice and the radio, like a phone call. "
                         + "Off: the radio plays through the headset in higher quality and you talk into the phone.")
                }
                Section {
                    Toggle("Headset button toggles PTT", isOn: $radio.headsetButtonPtt)
                } footer: {
                    Text("Press the headset's play/pause button once to transmit and again to stop. "
                         + "Transmit always stops after 3 minutes.")
                }
                Section("Accessibility") {
                    Toggle("Sticky PTT", isOn: $radio.stickyPtt)
                }
                Section {
                    Toggle("Extended transmit range", isOn: Binding(
                        get: { radio.extendedTxRange },
                        set: { on in if on { confirmExtendedTx = true } else { radio.extendedTxRange = false } }))
                } footer: {
                    Text("Allows transmitting anywhere the radio module can tune (VHF 134–174 MHz, UHF 400–480 MHz) "
                         + "instead of only 144–148 and 420–450 MHz. Only for operators authorized outside the ham "
                         + "bands, such as MARS or CAP.")
                }
                Section {
                    NavigationLink("Radio pairing") { PairingSettingsView() }
                    NavigationLink("On-air encryption") { AirEncryptionSettingsView() }
                }
                Section("About") {
                    LabeledContent("Firmware", value: radio.firmwareInfo ?? "Not connected")
                }
                Section {
                    Button("Update radio firmware…") { choosingFirmware = true }
                        .disabled(!radio.isConnected || !radio.linkPaired)
                } footer: {
                    Text(radio.linkPaired
                         ? "Choose a kv4p HT firmware .bin from Files. It's sent over the paired link and checked by the radio before it switches."
                         : "Firmware can only be sent from a paired phone. Pair this phone with the radio first (Radio pairing).")
                }
            }
            .alert("Transmit outside the ham bands?", isPresented: $confirmExtendedTx) {
                Button("Cancel", role: .cancel) {}
                Button("Turn on") { radio.extendedTxRange = true }
            } message: {
                Text("kv4p HT and its radio module are not certified for commercial (FCC Part 90), GMRS or FRS "
                     + "(Part 95) use, so transmitting outside the amateur bands is not allowed in the US and most "
                     + "other countries unless you hold a specific authorization, such as MARS or CAP. You are "
                     + "responsible for every transmission.")
            }
            .fileImporter(isPresented: $choosingFirmware, allowedContentTypes: [.data]) { result in
                if case .success(let url) = result { radio.updateFirmware(from: url) }
            }
            .navigationTitle("Settings")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { Button("Done") { dismiss() } }
        }
    }
}
