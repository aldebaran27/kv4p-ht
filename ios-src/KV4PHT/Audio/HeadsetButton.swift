import MediaPlayer

/// Turns a headset's play/pause (or call) button into a PTT toggle.
///
/// Bluetooth headsets usually send the press and release together when the
/// button is let go, so hold-to-talk can't be detected; each press toggles
/// transmit instead, the same as the Android app's "Headset button toggles PTT".
final class HeadsetButton {
    private var targets: [Any] = []
    private var lastPress = Date.distantPast
    private let onToggle: () -> Void

    init(onToggle: @escaping () -> Void) {
        self.onToggle = onToggle
    }

    var isEnabled: Bool { !targets.isEmpty }

    func setEnabled(_ enabled: Bool) {
        enabled ? enable() : disable()
    }

    private func enable() {
        guard targets.isEmpty else { return }
        let center = MPRemoteCommandCenter.shared()
        let handler: (MPRemoteCommandEvent) -> MPRemoteCommandHandlerStatus = { [weak self] _ in
            self?.pressed()
            return .success
        }
        for command in [center.togglePlayPauseCommand, center.playCommand, center.pauseCommand] {
            command.isEnabled = true
            targets.append(command.addTarget(handler: handler))
        }
        // iOS only routes buttons to an app that shows as "now playing".
        MPNowPlayingInfoCenter.default().nowPlayingInfo = [
            MPMediaItemPropertyTitle: "kv4p HT radio",
            MPNowPlayingInfoPropertyPlaybackRate: 1.0,
        ]
    }

    private func disable() {
        let center = MPRemoteCommandCenter.shared()
        for command in [center.togglePlayPauseCommand, center.playCommand, center.pauseCommand] {
            for target in targets { command.removeTarget(target) }
        }
        targets.removeAll()
        MPNowPlayingInfoCenter.default().nowPlayingInfo = nil
    }

    private func pressed() {
        // Some headsets send both "pause" and "toggle" for one press.
        let now = Date()
        guard now.timeIntervalSince(lastPress) > 0.4 else { return }
        lastPress = now
        DispatchQueue.main.async { self.onToggle() }
    }
}
