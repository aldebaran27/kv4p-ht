import KV4PKit
import SwiftUI
import UniformTypeIdentifiers

/// Saved channels: tap to tune, swipe to edit or delete, scan the shown group.
struct MemoriesView: View {
    @EnvironmentObject var radio: RadioController
    @EnvironmentObject var store: MemoryStore
    @State private var editing: ChannelMemory?
    @State private var importing = false
    @State private var exportURL: URL?

    var body: some View {
        List {
            if !store.groups.isEmpty {
                Picker("Group", selection: $store.selectedGroup) {
                    Text("All").tag(String?.none)
                    ForEach(store.groups, id: \.self) { Text($0).tag(String?.some($0)) }
                }
            }
            Section {
                if store.visible.isEmpty {
                    Text("No saved channels yet. Tap + to add one, or import a CHIRP CSV file.")
                        .foregroundStyle(.secondary)
                }
                ForEach(store.visible) { m in
                    Button { radio.tune(memory: m) } label: { row(m) }
                        .swipeActions(edge: .trailing) {
                            Button(role: .destructive) { store.delete(ids: [m.id]) } label: {
                                Label("Delete", systemImage: "trash")
                            }
                            Button { editing = m } label: { Label("Edit", systemImage: "pencil") }
                                .tint(.blue)
                        }
                }
                .onMove { store.move(fromOffsets: $0, toOffset: $1) }
            }
        }
        .navigationTitle("Memories")
        .toolbar {
            ToolbarItem(placement: .topBarTrailing) {
                Button {
                    editing = ChannelMemory(id: store.nextId, name: "",
                                            frequency: Double(radio.rxMHz),
                                            group: store.selectedGroup ?? "")
                } label: { Image(systemName: "plus") }
            }
            ToolbarItem(placement: .topBarTrailing) {
                Menu {
                    Button("Import CHIRP CSV…") { importing = true }
                    if let exportURL {
                        ShareLink(item: exportURL) { Text("Export CSV…") }
                    }
                    EditButton()
                } label: { Image(systemName: "ellipsis.circle") }
            }
            ToolbarItem(placement: .bottomBar) {
                Button {
                    radio.isMemoryScanning ? radio.stopMemoryScan() : radio.startMemoryScan(store.visible)
                } label: {
                    Label(radio.isMemoryScanning ? "Stop scan" : "Scan", systemImage: "dot.radiowaves.right")
                }
                .disabled(store.visible.isEmpty || !radio.isConnected)
            }
        }
        .sheet(item: $editing) { m in
            MemoryEditView(memory: m, groups: store.groups) { store.save($0) }
        }
        .fileImporter(isPresented: $importing,
                      allowedContentTypes: [.commaSeparatedText, .plainText]) { result in
            guard case .success(let url) = result else { return }
            let access = url.startAccessingSecurityScopedResource()
            defer { if access { url.stopAccessingSecurityScopedResource() } }
            guard let text = try? String(contentsOf: url, encoding: .utf8) else {
                radio.notice = "Couldn't read that file."
                return
            }
            let count = store.importCSV(text)
            radio.notice = count == 0 ? "No channels found in that file." : "Imported \(count) channels."
        }
        .onAppear(perform: writeExport)
        .onChange(of: store.memories) { _, _ in writeExport() }
    }

    private func row(_ m: ChannelMemory) -> some View {
        HStack {
            VStack(alignment: .leading) {
                Text(m.name.isEmpty ? m.frequencyText : m.name)
                    .foregroundStyle(.primary)
                HStack(spacing: 8) {
                    Text(m.frequencyText).monospacedDigit()
                    if m.offset != .none { Text(m.offset == .up ? "+\(m.offsetKhz) kHz" : "−\(m.offsetKhz) kHz") }
                    if m.txTone != 0 { Text("T \(Tones.name(m.txTone))") }
                    if m.skipDuringScan { Image(systemName: "forward.end") }
                }
                .font(.caption).foregroundStyle(.secondary)
            }
            Spacer()
            if radio.activeMemoryId == m.id {
                Image(systemName: radio.isMemoryScanning ? "dot.radiowaves.right" : "checkmark")
                    .foregroundStyle(Color.accentColor)
            }
        }
    }

    private func writeExport() {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("kv4p-memories.csv")
        do {
            try store.exportCSV().write(to: url, atomically: true, encoding: .utf8)
            exportURL = url
        } catch {
            exportURL = nil
        }
    }
}

struct MemoryEditView: View {
    @Environment(\.dismiss) private var dismiss
    @State var memory: ChannelMemory
    let groups: [String]
    let onSave: (ChannelMemory) -> Void
    @State private var freqText = ""

    var body: some View {
        NavigationStack {
            Form {
                TextField("Name", text: $memory.name)
                TextField("Frequency (MHz)", text: $freqText)
                    .keyboardType(.decimalPad)
                Picker("Offset", selection: $memory.offset) {
                    Text("None").tag(ChannelMemory.Offset.none)
                    Text("Down").tag(ChannelMemory.Offset.down)
                    Text("Up").tag(ChannelMemory.Offset.up)
                }
                if memory.offset != .none {
                    Stepper("Offset \(memory.offsetKhz) kHz", value: $memory.offsetKhz, in: 100...10_000, step: 100)
                }
                Picker("TX tone", selection: $memory.txTone) {
                    ForEach(Tones.all.indices, id: \.self) { Text(Tones.all[$0]).tag(UInt8($0)) }
                }
                Picker("RX tone", selection: $memory.rxTone) {
                    ForEach(Tones.all.indices, id: \.self) { Text(Tones.all[$0]).tag(UInt8($0)) }
                }
                Section {
                    TextField("Group (optional)", text: $memory.group)
                    if !groups.isEmpty {
                        ScrollView(.horizontal, showsIndicators: false) {
                            HStack {
                                ForEach(groups, id: \.self) { g in
                                    Button(g) { memory.group = g }.buttonStyle(.bordered)
                                }
                            }
                        }
                    }
                }
                Toggle("Skip when scanning", isOn: $memory.skipDuringScan)
            }
            .navigationTitle(memory.name.isEmpty ? "Channel" : memory.name)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Save") {
                        guard let f = Double(freqText.replacingOccurrences(of: ",", with: ".")),
                              f > 100, f < 500 else { return }
                        memory.frequency = f
                        memory.group = memory.group.trimmingCharacters(in: .whitespaces)
                        onSave(memory)
                        dismiss()
                    }
                    .disabled(Double(freqText.replacingOccurrences(of: ",", with: ".")) == nil)
                }
            }
            .onAppear { freqText = memory.frequency > 0 ? memory.frequencyText : "" }
        }
    }
}
