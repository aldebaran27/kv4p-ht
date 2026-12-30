/// Pairing with the radio (the firmware's blePairing.h). Pairing is ordinary
/// Bluetooth LE bonding with a passkey: the radio blinks a 6-digit code on its
/// LEDs and iOS's own pairing prompt asks for it. A paired (bonded and
/// encrypted) link is "trusted" and may change these settings and update the
/// firmware.
public enum RadioSecurity {
    public enum Op: UInt8 {
        case get = 0, setRequire = 1, forgetAll = 2, openWindow = 3
    }

    public enum Status: UInt8 {
        case ok = 0, notAuthorized = 1, badRequest = 2, storageError = 3
    }

    /// What the radio last said about pairing.
    public struct State: Equatable {
        /// The radio refuses unpaired Bluetooth connections.
        public var requirePairing: Bool
        /// This connection is paired, so it may change settings and update firmware.
        public var trusted: Bool
        /// The radio is accepting new pairings right now (its LEDs blink the passkey).
        public var windowOpen: Bool
        /// How many phones are paired with the radio.
        public var pairedPhones: Int

        public init(requirePairing: Bool, trusted: Bool, windowOpen: Bool, pairedPhones: Int) {
            self.requirePairing = requirePairing
            self.trusted = trusted
            self.windowOpen = windowOpen
            self.pairedPhones = pairedPhones
        }
    }

    /// One COMMAND_SECURITY reply: [op, status, flags, pairedPhones].
    public struct Reply: Equatable {
        public var op: UInt8
        public var status: Status
        public var state: State
        /// A custom release's build label after the 4 reply bytes (e.g. "v2.1.0.1-custom+14"), if any.
        public var buildLabel: String?

        public init?(_ payload: [UInt8]) {
            guard payload.count >= 4 else { return nil }
            if payload.count > 4 {
                let label = String(decoding: payload[4...], as: UTF8.self)
                    .trimmingCharacters(in: .whitespacesAndNewlines)
                buildLabel = label.isEmpty ? nil : label
            }
            op = payload[0]
            status = Status(rawValue: payload[1]) ?? .badRequest
            let flags = payload[2]
            state = State(requirePairing: flags & 1 != 0, trusted: flags & 2 != 0,
                          windowOpen: flags & 4 != 0, pairedPhones: Int(payload[3]))
        }
    }

    static let get: [UInt8] = [Op.get.rawValue]
    static let forgetAll: [UInt8] = [Op.forgetAll.rawValue]
    static let openWindow: [UInt8] = [Op.openWindow.rawValue]
    static func setRequire(_ on: Bool) -> [UInt8] { [Op.setRequire.rawValue, on ? 1 : 0] }

    /// How the radio shows a passkey: each digit is this many blinks (0 is 10).
    public static func blinks(forDigit digit: Int) -> Int {
        digit % 10 == 0 ? 10 : digit % 10
    }
}
