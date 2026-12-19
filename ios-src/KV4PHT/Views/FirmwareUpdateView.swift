import SwiftUI

/// Progress of a firmware update sent over the encrypted link.
struct FirmwareUpdateView: View {
    @EnvironmentObject var radio: RadioController

    var body: some View {
        NavigationStack {
            VStack(spacing: 20) {
                switch radio.firmwareScreen {
                case .sending(let percent):
                    ProgressView(value: Double(percent), total: 100) {
                        Text("Sending firmware to the radio")
                    } currentValueLabel: {
                        Text("\(percent)%")
                    }
                    Text("Keep the phone near the radio. It keeps working until it restarts at the end, and goes "
                         + "back to its old firmware if the new one fails to start.")
                        .font(.footnote).foregroundStyle(.secondary)
                    Button("Cancel", role: .destructive) { radio.cancelFirmwareUpdate() }
                case .done:
                    Label("The radio accepted the new firmware and is restarting. It will reconnect in a few seconds.",
                          systemImage: "checkmark.circle.fill")
                        .foregroundStyle(.green)
                    Button("Done") { radio.firmwareScreen = nil }.buttonStyle(.borderedProminent)
                case .failed(let message):
                    Label(message, systemImage: "exclamationmark.triangle").foregroundStyle(.orange)
                    Button("Close") { radio.firmwareScreen = nil }.buttonStyle(.bordered)
                case nil:
                    EmptyView()
                }
                Spacer()
            }
            .padding()
            .navigationTitle("Update firmware")
            .navigationBarTitleDisplayMode(.inline)
        }
        .interactiveDismissDisabled()
    }
}
