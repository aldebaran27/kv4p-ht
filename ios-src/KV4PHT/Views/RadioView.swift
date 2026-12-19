import KV4PKit
import SwiftUI

struct RadioView: View {
    @EnvironmentObject var radio: RadioController
    @EnvironmentObject var store: MemoryStore
    @EnvironmentObject var keys: KeyStore
    @State private var freqText = ""
    @State private var offset: Float = 0
    @State private var showSettings = false
    @FocusState private var freqFocused: Bool

    var body: some View {
        VStack(spacing: 0) {
            Form {
                Section {
                    display
                }
                Section("Tune") {
                    HStack {
                        TextField("MHz", text: $freqText)
                            .keyboardType(.decimalPad)
                            .focused($freqFocused)
                            .font(.title3.monospacedDigit())
                        Button("Tune") { tune() }
                            .buttonStyle(.borderedProminent)
                    }
                    Picker("Offset", selection: $offset) {
                        Text("Simplex").tag(Float(0))
                        Text("−0.6").tag(Float(-0.6))
                        Text("+0.6").tag(Float(0.6))
                        Text("−5").tag(Float(-5))
                        Text("+5").tag(Float(5))
                    }
                    .pickerStyle(.segmented)
                    Picker("TX tone", selection: $radio.txTone) {
                        ForEach(Tones.all.indices, id: \.self) { Text(Tones.all[$0]).tag(UInt8($0)) }
                    }
                    Picker("RX tone", selection: $radio.rxTone) {
                        ForEach(Tones.all.indices, id: \.self) { Text(Tones.all[$0]).tag(UInt8($0)) }
                    }
                    Stepper("Squelch \(radio.squelch)", value: $radio.squelch, in: 0...8)
                    Toggle("Wide (25 kHz)", isOn: $radio.wideBandwidth)
                    Toggle("High power", isOn: $radio.highPower)
                    if radio.supportsFreeDv {
                        Toggle("Digital voice (FreeDV 2400B)", isOn: $radio.freeDv)
                    }
                }
            }
            pttBar
        }
        .navigationTitle(radio.bandLabel.isEmpty ? "kv4p HT" : "kv4p HT · \(radio.bandLabel)")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .topBarLeading) {
                Button("Disconnect") { radio.disconnect() }
            }
            ToolbarItem(placement: .topBarTrailing) {
                Button { showSettings = true } label: { Image(systemName: "gearshape") }
            }
            ToolbarItemGroup(placement: .keyboard) {
                Spacer()
                Button("Tune") { tune() }
            }
        }
        .onChange(of: radio.closeSettingsRequest) { _, _ in showSettings = false }
        .sheet(isPresented: $showSettings) { SettingsView().environmentObject(radio).environmentObject(keys) }
        .onAppear { freqText = String(format: "%.4f", radio.rxMHz) }
        .onChange(of: radio.rxMHz) { _, mhz in
            if !freqFocused { freqText = String(format: "%.4f", mhz) }
        }
    }

    private var display: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(alignment: .firstTextBaseline) {
                Text(String(format: "%.4f", radio.rxMHz))
                    .font(.system(size: 44, weight: .semibold, design: .monospaced))
                Text("MHz").foregroundStyle(.secondary)
                Spacer()
                Text(radio.isTransmitting ? "TX" : (radio.isSquelched ? "" : "RX"))
                    .font(.headline)
                    .foregroundStyle(radio.isTransmitting ? .red : .green)
            }
            if radio.isMemoryScanning {
                Label("Scanning \(store.memory(radio.activeMemoryId)?.name ?? "")", systemImage: "dot.radiowaves.right")
                    .font(.subheadline).foregroundStyle(Color.accentColor)
            } else if let m = store.memory(radio.activeMemoryId), !m.name.isEmpty {
                Text(m.name).font(.headline)
            }
            if radio.txMHz != radio.rxMHz {
                Text(String(format: "TX %.4f MHz", radio.txMHz))
                    .font(.subheadline.monospacedDigit()).foregroundStyle(.secondary)
            }
            SMeterView(value: radio.sMeter)
            Label(radio.audioRoute.isEmpty ? "Audio: phone" : "Audio: \(radio.audioRoute)",
                  systemImage: "headphones")
                .font(.footnote).foregroundStyle(.secondary)
            if radio.linkEncrypted {
                Label("Encrypted link", systemImage: "lock.fill").font(.footnote).foregroundStyle(.green)
            }
            if keys.airEncryptionEnabled {
                Label("On-air encryption on (digital modes)", systemImage: "lock.shield")
                    .font(.footnote).foregroundStyle(.orange)
            }
            if !radio.txAllowed {
                Label("Receive only on this frequency", systemImage: "nosign")
                    .font(.footnote).foregroundStyle(.orange)
            }
            if let warning = radio.firmwareWarning {
                Label(warning, systemImage: "exclamationmark.triangle")
                    .font(.footnote).foregroundStyle(.orange)
            }
        }
    }

    private var pttBar: some View {
        PTTButton(active: radio.pttActive,
                  enabled: radio.txAllowed,
                  sticky: radio.stickyPtt,
                  onPress: { radio.pttPressed() },
                  onRelease: { radio.pttReleased() })
            .padding(.vertical, 16)
            .frame(maxWidth: .infinity)
            .background(.bar)
    }

    private func tune() {
        freqFocused = false
        let cleaned = freqText.replacingOccurrences(of: ",", with: ".")
        guard let mhz = Float(cleaned), mhz > 100, mhz < 500 else {
            radio.notice = "Enter a frequency in MHz, like 146.520."
            return
        }
        radio.tune(rx: mhz, offset: offset)
        freqText = String(format: "%.4f", mhz)
    }
}

struct SMeterView: View {
    let value: Int // 0...13

    var body: some View {
        HStack(spacing: 3) {
            ForEach(1...13, id: \.self) { i in
                RoundedRectangle(cornerRadius: 1)
                    .fill(i <= value ? (i > 9 ? Color.orange : Color.green) : Color.secondary.opacity(0.25))
                    .frame(width: 8, height: CGFloat(4 + i))
            }
            Text(value == 0 ? "" : (value <= 9 ? "S\(value)" : "S9+"))
                .font(.caption.monospacedDigit()).foregroundStyle(.secondary)
                .padding(.leading, 6)
        }
        .frame(height: 18, alignment: .bottom)
        .accessibilityLabel(value == 0 ? "No signal" : "Signal S\(min(value, 9))")
    }
}

/// Hold to talk, or tap to latch when Sticky PTT is on.
struct PTTButton: View {
    let active: Bool
    let enabled: Bool
    let sticky: Bool
    let onPress: () -> Void
    let onRelease: () -> Void
    @State private var touching = false

    var body: some View {
        Circle()
            .fill(active ? Color.red : (enabled ? Color.accentColor : Color.gray))
            .frame(width: 96, height: 96)
            .overlay(Text(active ? "TX" : "PTT").font(.title2.bold()).foregroundStyle(.white))
            .shadow(radius: active ? 12 : 4)
            .gesture(
                DragGesture(minimumDistance: 0)
                    .onChanged { _ in
                        guard !touching else { return }
                        touching = true
                        onPress()
                    }
                    .onEnded { _ in
                        touching = false
                        onRelease()
                    }
            )
            .accessibilityLabel("Push to talk")
            .accessibilityHint(sticky ? "Double-tap to start or stop transmitting" : "Touch and hold to transmit")
            .accessibilityAction { onPress(); if !sticky { onRelease() } }
            .sensoryFeedback(.impact, trigger: active)
    }
}
