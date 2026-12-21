import SwiftUI

@main
struct KV4PHTApp: App {
    @StateObject private var radio: RadioController
    @StateObject private var memories = MemoryStore()
    @StateObject private var aprs: AprsStore

    init() {
        let aprs = AprsStore()
        _aprs = StateObject(wrappedValue: aprs)
        _radio = StateObject(wrappedValue: RadioController(aprs: aprs))
    }

    var body: some Scene {
        WindowGroup {
            ContentView()
                .environmentObject(radio)
                .environmentObject(memories)
                .environmentObject(aprs)
                .preferredColorScheme(.dark)
        }
    }
}
