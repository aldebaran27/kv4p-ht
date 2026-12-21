import KV4PKit
import SwiftUI

struct AprsView: View {
    @EnvironmentObject var aprs: AprsStore
    @EnvironmentObject var radio: RadioController
    @State private var tab = 0
    @State private var showSettings = false
    @State private var composeTo = ""
    @State private var showCompose = false
    @State private var chatPeer: String?

    var body: some View {
        VStack(spacing: 0) {
            Picker("", selection: $tab) {
                Text("Feed").tag(0)
                Text("Messages").tag(1)
            }
            .pickerStyle(.segmented)
            .padding(.horizontal)
            .padding(.bottom, 6)
            if tab == 0 { feed } else { conversations }
        }
        .navigationTitle("APRS")
        .toolbar {
            ToolbarItem(placement: .topBarLeading) {
                Button { showSettings = true } label: { Image(systemName: "gearshape") }
            }
            ToolbarItem(placement: .topBarTrailing) {
                if tab == 0 {
                    Button { aprs.beaconNow() } label: { Label("Beacon", systemImage: "location.circle") }
                } else {
                    Button { showCompose = true } label: { Image(systemName: "square.and.pencil") }
                }
            }
        }
        .sheet(isPresented: $showSettings) { AprsSettingsView().environmentObject(aprs) }
        .alert("New message", isPresented: $showCompose) {
            TextField("Callsign", text: $composeTo).textInputAutocapitalization(.characters)
            Button("Cancel", role: .cancel) { composeTo = "" }
            Button("Open") {
                let peer = composeTo.uppercased().trimmingCharacters(in: .whitespaces)
                composeTo = ""
                if !peer.isEmpty { chatPeer = peer }
            }
        }
        .navigationDestination(item: $chatPeer) { ChatView(peer: $0) }
        .alert("APRS", isPresented: Binding(get: { aprs.notice != nil }, set: { if !$0 { aprs.notice = nil } })) {
            Button("OK", role: .cancel) {}
        } message: { Text(aprs.notice ?? "") }
    }

    private var feed: some View {
        List {
            Section {
                HStack {
                    Toggle("Beacon every \(aprs.beaconMinutes) min", isOn: $aprs.beaconEnabled)
                }
                if let last = aprs.lastBeacon {
                    Text("Last beacon \(last.formatted(date: .omitted, time: .shortened))")
                        .font(.caption).foregroundStyle(.secondary)
                }
            }
            Section("Heard") {
                if aprs.feed.isEmpty {
                    Text("Nothing heard yet. Tune to the APRS frequency (144.390 MHz in North America) to see packets.")
                        .foregroundStyle(.secondary)
                }
                ForEach(aprs.feed) { item in
                    VStack(alignment: .leading, spacing: 2) {
                        HStack {
                            Text(item.from).font(.headline)
                            if let d = distance(item) { Text(d).font(.caption).foregroundStyle(.secondary) }
                            Spacer()
                            Text(item.time.formatted(date: .omitted, time: .shortened))
                                .font(.caption).foregroundStyle(.secondary)
                        }
                        Text(item.summary).font(.subheadline).lineLimit(2)
                    }
                    .contextMenu {
                        Button("Copy raw packet") { UIPasteboard.general.string = item.tnc2 }
                        if let lat = item.latitude, let lon = item.longitude,
                           let url = URL(string: "http://maps.apple.com/?ll=\(lat),\(lon)&q=\(item.from)") {
                            Link("Show on map", destination: url)
                        }
                    }
                }
            }
        }
    }

    private var conversations: some View {
        List {
            if aprs.conversations.isEmpty {
                Text("No messages. Tap the pencil to message a callsign.").foregroundStyle(.secondary)
            }
            ForEach(aprs.conversations, id: \.peer) { convo in
                NavigationLink {
                    ChatView(peer: convo.peer)
                } label: {
                    VStack(alignment: .leading) {
                        Text(convo.peer).font(.headline)
                        Text(convo.last.text).font(.subheadline).foregroundStyle(.secondary).lineLimit(1)
                    }
                }
            }
        }
    }

    private func distance(_ item: AprsStore.FeedItem) -> String? {
        guard let me = aprs.myPosition, let lat = item.latitude, let lon = item.longitude else { return nil }
        let km = me.distanceKm(to: AprsPosition(latitude: lat, longitude: lon))
        return Locale.current.measurementSystem == .us
            ? String(format: "%.1f mi", km / 1.609) : String(format: "%.1f km", km)
    }
}

struct ChatView: View {
    @EnvironmentObject var aprs: AprsStore
    let peer: String
    @State private var draft = ""

    var body: some View {
        VStack(spacing: 0) {
            ScrollViewReader { proxy in
                List(aprs.thread(with: peer)) { m in
                    HStack {
                        if m.outgoing { Spacer(minLength: 40) }
                        VStack(alignment: m.outgoing ? .trailing : .leading, spacing: 2) {
                            Text(m.text)
                                .padding(8)
                                .background(m.outgoing ? Color.accentColor.opacity(0.8) : Color.secondary.opacity(0.2))
                                .clipShape(RoundedRectangle(cornerRadius: 10))
                            Text(status(m)).font(.caption2).foregroundStyle(.secondary)
                        }
                        if !m.outgoing { Spacer(minLength: 40) }
                    }
                    .listRowSeparator(.hidden)
                    .id(m.id)
                }
                .listStyle(.plain)
                .onAppear { proxy.scrollTo(aprs.thread(with: peer).last?.id) }
                .onChange(of: aprs.messages.count) { _, _ in proxy.scrollTo(aprs.thread(with: peer).last?.id) }
            }
            HStack {
                TextField("Message", text: $draft, axis: .vertical)
                    .textFieldStyle(.roundedBorder)
                    .lineLimit(1...3)
                Text("\(67 - draft.count)").font(.caption2).foregroundStyle(draft.count > 67 ? .red : .secondary)
                Button("Send") {
                    aprs.send(draft, to: peer)
                    draft = ""
                }
                .disabled(draft.trimmingCharacters(in: .whitespaces).isEmpty || draft.count > 67)
            }
            .padding()
            .background(.bar)
        }
        .navigationTitle(peer)
        .navigationBarTitleDisplayMode(.inline)
    }

    private func status(_ m: AprsStore.Message) -> String {
        let time = m.time.formatted(date: .omitted, time: .shortened)
        guard m.outgoing else { return time }
        switch m.state {
        case .sending: return "\(time) · sending (try \(m.tries))"
        case .acked: return "\(time) · delivered"
        case .failed: return "\(time) · not delivered"
        case .received: return time
        }
    }
}

struct AprsSettingsView: View {
    @EnvironmentObject var aprs: AprsStore
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    TextField("Callsign", text: $aprs.callsign)
                        .textInputAutocapitalization(.characters)
                        .autocorrectionDisabled()
                    Stepper("SSID \(aprs.ssid)", value: $aprs.ssid, in: 0...15)
                } footer: {
                    Text("Your licensed callsign is required to transmit. SSID 7 is the usual choice for a handheld.")
                }
                Section("Position beacon") {
                    Picker("Icon", selection: $aprs.symbolCode) {
                        ForEach(AprsStore.symbols, id: \.code) { Text($0.name).tag($0.code) }
                    }
                    TextField("Comment", text: $aprs.comment)
                    Picker("Send on", selection: $aprs.beaconFrequency) {
                        ForEach(AprsStore.BeaconFrequency.allCases) { Text($0.label).tag($0) }
                    }
                    Picker("Every", selection: $aprs.beaconMinutes) {
                        ForEach([5, 10, 15, 30], id: \.self) { Text("\($0) min").tag($0) }
                    }
                    Toggle("Approximate position (about 1 km)", isOn: $aprs.approximatePosition)
                }
                Section {
                    Button("Clear heard list", role: .destructive) { aprs.clearFeed() }
                }
            }
            .navigationTitle("APRS settings")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { Button("Done") { dismiss() } }
        }
    }
}
