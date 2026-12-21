import SwiftUI

struct SettingsView: View {
    @EnvironmentObject var radio: RadioController
    @Environment(\.dismiss) private var dismiss
    @State private var choosingFirmware = false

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
                    NavigationLink("Radio pairing") { PairingSettingsView() }
                    NavigationLink("On-air encryption") { AirEncryptionSettingsView() }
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
            .fileImporter(isPresented: $choosingFirmware, allowedContentTypes: [.data]) { result in
                if case .success(let url) = result { radio.updateFirmware(from: url) }
            }
            .navigationTitle("Settings")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { Button("Done") { dismiss() } }
        }
    }
}
