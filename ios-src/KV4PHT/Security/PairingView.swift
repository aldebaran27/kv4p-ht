import KV4PKit
import SwiftUI

/// Pairing this phone with a radio: how to read the passkey the radio's LED
/// blinks, then iOS's own Bluetooth prompt asks for it.
struct PairingView: View {
    @EnvironmentObject var radio: RadioController

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 20) {
                    content
                }
                .padding()
            }
            .navigationTitle("Pair with radio")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    if case .done = radio.pairingScreen {
                        EmptyView()
                    } else {
                        Button("Cancel") { radio.closePairing() }
                    }
                }
            }
        }
        .interactiveDismissDisabled()
    }

    @ViewBuilder private var content: some View {
        switch radio.pairingScreen {
        case .offer(let reason):
            if let reason { Text(reason) }
            Text("Pairing lets this phone control the radio and update its firmware over Bluetooth.")
                .foregroundStyle(.secondary)
            VStack(alignment: .leading, spacing: 14) {
                Label("Turn the radio off and on (or, if it has a button, hold it for 5 seconds with no phone "
                      + "connected). For the next 2 minutes it accepts a new phone.", systemImage: "1.circle")
                Label("Get the radio's 6-digit code. On every board: plug the radio into a computer and open a "
                      + "serial terminal at 115200 baud; it prints the code every 10 seconds (keep it plugged in "
                      + "while you pair). If the ESP32 board has a blue LED (many v1.x boards only have a red "
                      + "power LED), you can instead count its blinks for each digit: 10 blinks means 0, and a "
                      + "long pause comes before the code repeats.", systemImage: "2.circle")
                Label("Tap Pair, then type the 6 digits when your iPhone asks for the Bluetooth pairing code.",
                      systemImage: "3.circle")
            }
            BlinkGuide()
            Button("Pair") { radio.startPairing() }
                .buttonStyle(.borderedProminent)
                .frame(maxWidth: .infinity)
        case .working:
            HStack(spacing: 12) {
                ProgressView()
                Text("Waiting for the code… Type the radio's 6-digit code (printed on USB, or blinked on its blue LED) when your iPhone asks.")
            }
        case .done:
            Label("Paired. This phone can now control the radio and update its firmware.", systemImage: "lock.fill")
                .foregroundStyle(.green)
            Button("Done") { radio.closePairing() }
                .buttonStyle(.borderedProminent)
                .frame(maxWidth: .infinity)
        case .failed(let message):
            Text(message)
            HStack {
                Button("Close") { radio.closePairing() }.buttonStyle(.bordered)
                Button("Try again") { radio.startPairing() }.buttonStyle(.borderedProminent)
            }
            .frame(maxWidth: .infinity)
        case nil:
            EmptyView()
        }
    }
}

/// Shows how many blinks each digit is, for counting along.
private struct BlinkGuide: View {
    var body: some View {
        Grid(horizontalSpacing: 12, verticalSpacing: 4) {
            GridRow {
                ForEach(1..<6) { d in Text("\(d)").font(.headline) }
            }
            GridRow {
                ForEach(1..<6) { d in Text(String(repeating: "•", count: RadioSecurity.blinks(forDigit: d))).font(.caption) }
            }
            GridRow {
                ForEach([6, 7, 8, 9, 0], id: \.self) { d in Text("\(d)").font(.headline) }
            }
            GridRow {
                ForEach([6, 7, 8, 9, 0], id: \.self) { d in
                    Text(String(repeating: "•", count: RadioSecurity.blinks(forDigit: d))).font(.caption)
                }
            }
        }
        .frame(maxWidth: .infinity)
        .accessibilityHidden(true)
    }
}
