import SwiftUI

@main
struct KV4PHTApp: App {
    @StateObject private var radio = RadioController()
    @StateObject private var memories = MemoryStore()

    var body: some Scene {
        WindowGroup {
            ContentView()
                .environmentObject(radio)
                .environmentObject(memories)
                .preferredColorScheme(.dark)
        }
    }
}
