import KV4PKit
import SwiftUI

/// Pairing this phone with a radio over Bluetooth: instructions, then the
/// four-colour check against the radio's LED.
struct PairingView: View {
    @EnvironmentObject var radio: RadioController

    static let swatches: [Color] = [
        Color(red: 0.90, green: 0.22, blue: 0.21), Color(red: 0.26, green: 0.63, blue: 0.28),
        Color(red: 0.12, green: 0.53, blue: 0.90), Color(red: 0.99, green: 0.85, blue: 0.21),
        Color(red: 0.56, green: 0.14, blue: 0.67), Color(white: 0.98),
    ]

    var body: some View {
        NavigationStack {
            VStack(spacing: 20) {
                content
                Spacer()
            }
            .padding()
            .navigationTitle("Pair with radio")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    if case .done = radio.pairingScreen {
                        EmptyView()
                    } else {
                        Button("Cancel") { radio.cancelPairing() }
                    }
                }
            }
        }
        .interactiveDismissDisabled()
    }

    @ViewBuilder private var content: some View {
        switch radio.pairingScreen {
        case .offer(let reason):
            if let reason { Text(reason).frame(maxWidth: .infinity, alignment: .leading) }
            Text("Pairing lets this phone control the radio over an authenticated link and update its firmware. "
                 + "It replaces any earlier pairing, so other phones will need to pair again.")
                .foregroundStyle(.secondary)
                .frame(maxWidth: .infinity, alignment: .leading)
            VStack(alignment: .leading, spacing: 8) {
                Label("Turn the radio off and on again, or hold its button for 5 seconds with no phone connected.",
                      systemImage: "power")
                Label("Then tap Pair within 2 minutes.", systemImage: "timer")
                Label("Do this somewhere private.", systemImage: "house")
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            Button("Pair") { radio.startPairing() }
                .buttonStyle(.borderedProminent)
                .controlSize(.large)
        case .working:
            ProgressView("Talking to the radio…")
        case .colours(let colours, let needsButton, let buttonReminder):
            Text(buttonReminder ? "Press the radio's button, then tap They match again."
                 : needsButton ? "The radio's light is flashing four colours. If they match these, in this order, "
                    + "press the radio's button, then tap They match."
                 : "The radio's light is flashing four colours. Do they match these, in this order?")
                .frame(maxWidth: .infinity, alignment: .leading)
            HStack(spacing: 16) {
                ForEach(Array(colours.enumerated()), id: \.offset) { _, c in
                    VStack(spacing: 6) {
                        Circle()
                            .fill(Self.swatches[Int(c) % 6])
                            .overlay(Circle().stroke(Color.secondary, lineWidth: 1))
                            .frame(width: 52, height: 52)
                        Text(LinkPairing.colourNames[Int(c) % 6]).font(.caption)
                    }
                }
            }
            .accessibilityElement(children: .ignore)
            .accessibilityLabel(colours.map { LinkPairing.colourNames[Int($0) % 6] }.joined(separator: ", "))
            HStack {
                Button("They don't match", role: .destructive) { radio.cancelPairing(mismatch: true) }
                    .buttonStyle(.bordered)
                Button("They match") { radio.confirmPairing() }
                    .buttonStyle(.borderedProminent)
            }
            .controlSize(.large)
        case .done:
            Label("Paired. The link to the radio is now authenticated.", systemImage: "lock.fill")
                .foregroundStyle(.green)
            Button("Done") { radio.closePairing() }.buttonStyle(.borderedProminent)
        case .failed(let message):
            Label(message, systemImage: "exclamationmark.triangle").foregroundStyle(.orange)
            HStack {
                Button("Close") { radio.closePairing() }.buttonStyle(.bordered)
                Button("Try again") { radio.startPairing() }.buttonStyle(.borderedProminent)
            }
        case nil:
            EmptyView()
        }
    }
}
