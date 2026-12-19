import SwiftUI

@main
struct KV4PHTApp: App {
    @StateObject private var radio = RadioController()

    var body: some Scene {
        WindowGroup {
            ContentView()
                .environmentObject(radio)
                .preferredColorScheme(.dark)
        }
    }
}
