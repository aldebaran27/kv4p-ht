import Foundation
import KV4PKit

/// Saved channels, kept as JSON in the app's Application Support folder.
@MainActor
final class MemoryStore: ObservableObject {
    @Published private(set) var memories: [ChannelMemory] = []
    /// Group shown in the list and used for scanning; nil = all.
    @Published var selectedGroup: String? {
        didSet { UserDefaults.standard.set(selectedGroup, forKey: "selectedMemoryGroup") }
    }

    private let fileURL: URL

    init() {
        let dir = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        fileURL = dir.appendingPathComponent("memories.json")
        selectedGroup = UserDefaults.standard.string(forKey: "selectedMemoryGroup")
        load()
    }

    var groups: [String] {
        Array(Set(memories.map(\.group).filter { !$0.isEmpty })).sorted()
    }

    /// The memories in the selected group, in list order.
    var visible: [ChannelMemory] {
        guard let group = selectedGroup else { return memories }
        return memories.filter { $0.group == group }
    }

    func memory(_ id: Int32?) -> ChannelMemory? {
        guard let id else { return nil }
        return memories.first { $0.id == id }
    }

    var nextId: Int32 { (memories.map(\.id).max() ?? 0) + 1 }

    func save(_ memory: ChannelMemory) {
        if let i = memories.firstIndex(where: { $0.id == memory.id }) {
            memories[i] = memory
        } else {
            memories.append(memory)
        }
        persist()
    }

    func delete(ids: [Int32]) {
        memories.removeAll { ids.contains($0.id) }
        if let group = selectedGroup, !groups.contains(group) { selectedGroup = nil }
        persist()
    }

    func move(fromOffsets source: IndexSet, toOffset destination: Int) {
        // Moves happen within the visible list; map them back onto the full list.
        var visibleList = visible
        visibleList.move(fromOffsets: source, toOffset: destination)
        if selectedGroup == nil {
            memories = visibleList
        } else {
            let others = memories.filter { $0.group != selectedGroup }
            memories = others + visibleList
        }
        persist()
    }

    func importCSV(_ text: String) -> Int {
        let added = MemoryCSV.parse(text, firstId: nextId)
        memories.append(contentsOf: added)
        persist()
        return added.count
    }

    func exportCSV() -> String { MemoryCSV.export(memories) }

    private func load() {
        guard let data = try? Data(contentsOf: fileURL),
              let list = try? JSONDecoder().decode([ChannelMemory].self, from: data) else { return }
        memories = list
    }

    private func persist() {
        do {
            let data = try JSONEncoder().encode(memories)
            try data.write(to: fileURL, options: .atomic)
        } catch {
            NSLog("kv4p: couldn't save memories: \(error)")
        }
    }
}
