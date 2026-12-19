import SwiftUI

struct ContentView: View {
    @EnvironmentObject var radio: RadioController

    var body: some View {
        Group {
            if radio.isConnected {
                TabView {
                    NavigationStack { RadioView() }
                        .tabItem { Label("Radio", systemImage: "dot.radiowaves.left.and.right") }
                    NavigationStack { MemoriesView() }
                        .tabItem { Label("Memories", systemImage: "list.bullet") }
                    NavigationStack { AprsView() }
                        .tabItem { Label("APRS", systemImage: "location.north.line") }
                }
            } else {
                NavigationStack { ConnectView() }
            }
        }
        .sheet(isPresented: Binding(get: { radio.pairingScreen != nil },
                                    set: { if !$0 { radio.closePairing() } })) {
            PairingView().environmentObject(radio)
        }
        .sheet(isPresented: Binding(get: { radio.firmwareScreen != nil },
                                    set: { if !$0 { radio.firmwareScreen = nil } })) {
            FirmwareUpdateView().environmentObject(radio)
        }
        .alert("kv4p HT", isPresented: Binding(get: { radio.notice != nil },
                                                  set: { if !$0 { radio.notice = nil } })) {
                Button("OK", role: .cancel) {}
            } message: {
                Text(radio.notice ?? "")
            }
    }
}

/// Finds nearby radios. A radio advertises over Bluetooth while it's powered
/// from a charger or power bank, not while it's plugged into a USB host.
struct ConnectView: View {
    @EnvironmentObject var radio: RadioController
    @EnvironmentObject var keys: KeyStore
    @State private var showSettings = false

    var body: some View {
        List {
            Section {
                statusRow
            }
            Section("Nearby radios") {
                if radio.nearbyRadios.isEmpty {
                    Text(radio.link == .scanning ? "Looking for radios…" : "Tap Scan to look for radios.")
                        .foregroundStyle(.secondary)
                }
                ForEach(radio.nearbyRadios) { r in
                    Button {
                        radio.connect(r)
                    } label: {
                        HStack {
                            Image(systemName: "antenna.radiowaves.left.and.right")
                            Text(r.name)
                            Spacer()
                            Text("\(r.rssi) dBm").font(.caption).foregroundStyle(.secondary)
                        }
                    }
                }
            }
            Section {
                Text("Power the radio from a charger or power bank (not your phone) so it "
                     + "advertises over Bluetooth. Radios that require an encrypted link can't "
                     + "connect from iPhone yet.")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
        }
        .navigationTitle("kv4p HT")
        .onChange(of: radio.closeSettingsRequest) { _, _ in showSettings = false }
        .sheet(isPresented: $showSettings) { SettingsView().environmentObject(radio).environmentObject(keys) }
        .toolbar {
            ToolbarItem(placement: .topBarLeading) {
                Button { showSettings = true } label: { Image(systemName: "gearshape") }
            }
            ToolbarItem(placement: .topBarTrailing) {
                if radio.link == .scanning {
                    Button("Stop") { radio.stopScan() }
                } else {
                    Button("Scan") { radio.startScan() }
                }
            }
        }
        .onAppear { if radio.link == .disconnected { radio.startScan() } }
    }

    @ViewBuilder private var statusRow: some View {
        switch radio.link {
        case .disconnected: Label("Not connected", systemImage: "bolt.horizontal.circle")
        case .scanning: Label("Scanning…", systemImage: "dot.radiowaves.left.and.right")
        case .connecting(let name): Label("Connecting to \(name)…", systemImage: "hourglass")
        case .connected(let name): Label(name, systemImage: "checkmark.circle")
        case .problem(let message):
            Label(message, systemImage: "exclamationmark.triangle").foregroundStyle(.orange)
        }
    }
}
