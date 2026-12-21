import KV4PKit
import SwiftUI

/// Pairing this phone with a radio over Bluetooth: instructions, then the
/// four-step check against the radio's LEDs (colour c = c + 1 blinks).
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
                Label("Turn the radio off and on again (or, if it has a button, hold it for 5 seconds with no phone connected).",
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
            Text(buttonReminder ? "Press the radio's button, then tap It matches again."
                 : "The radio is showing a four-step code, then repeating it. In each step its blue light blinks the "
                    + "number of times shown here, and its colour light (if it has one) shows the colour. "
                    + (needsButton ? "If it matches, in this order, press the radio's button, then tap It matches."
                        : "Does it match, in this order?"))
                .frame(maxWidth: .infinity, alignment: .leading)
            HStack(spacing: 16) {
                ForEach(Array(colours.enumerated()), id: \.offset) { _, c in
                    VStack(spacing: 6) {
                        Circle()
                            .fill(Self.swatches[Int(c) % 6])
                            .overlay(Circle().stroke(Color.secondary, lineWidth: 1))
                            .overlay(Text("\(Int(c) % 6 + 1)")
                                .font(.title2.bold())
                                .foregroundStyle(Int(c) % 6 == 3 || Int(c) % 6 == 5 ? Color.black : Color.white))
                            .frame(width: 52, height: 52)
                        Text(LinkPairing.colourNames[Int(c) % 6]).font(.caption)
                    }
                }
            }
            .accessibilityElement(children: .ignore)
            .accessibilityLabel(colours.map { c -> String in
                let blinks = Int(c) % 6 + 1
                return "\(LinkPairing.colourNames[Int(c) % 6]), \(blinks) blink\(blinks == 1 ? "" : "s")"
            }.joined(separator: "; "))
            HStack {
                Button("It doesn't match", role: .destructive) { radio.cancelPairing(mismatch: true) }
                    .buttonStyle(.bordered)
                Button("It matches") { radio.confirmPairing() }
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
