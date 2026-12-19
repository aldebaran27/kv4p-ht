import SwiftUI

@main
struct KV4PHTApp: App {
    @StateObject private var radio: RadioController
    @StateObject private var memories = MemoryStore()
    @StateObject private var aprs: AprsStore
    @StateObject private var keys: KeyStore

    init() {
        let keys = KeyStore()
        let aprs = AprsStore(keys: keys)
        _keys = StateObject(wrappedValue: keys)
        _aprs = StateObject(wrappedValue: aprs)
        _radio = StateObject(wrappedValue: RadioController(aprs: aprs, keys: keys))
    }

    var body: some Scene {
        WindowGroup {
            ContentView()
                .environmentObject(radio)
                .environmentObject(memories)
                .environmentObject(aprs)
                .environmentObject(keys)
                .preferredColorScheme(.dark)
        }
    }
}
