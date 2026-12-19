/// CTCSS tones in the order the radio indexes them (ToneHelper.VALID_TONE_STRINGS).
/// Index 0 means no tone.
public enum Tones {
    public static let all: [String] = [
        "None", "67", "71.9", "74.4", "77", "79.7", "82.5", "85.4", "88.5",
        "91.5", "94.8", "97.4", "100", "103.5", "107.2", "110.9", "114.8",
        "118.8", "123", "127.3", "131.8", "136.5", "141.3", "146.2", "151.4",
        "156.7", "162.2", "167.9", "173.8", "179.9", "186.2", "192.8", "203.5",
        "210.7", "218.1", "225.7", "233.6", "241.8", "250.3",
    ]

    public static func name(_ index: UInt8) -> String {
        Int(index) < all.count ? all[Int(index)] : "None"
    }
}

/// Where the app lets the radio transmit. Defaults match the Android app's US
/// amateur limits (2 m 144–148 MHz, 70 cm 420–450 MHz); change them for your region.
public struct BandPlan: Equatable {
    public var vhf: ClosedRange<Float>
    public var uhf: ClosedRange<Float>

    public init(vhf: ClosedRange<Float> = 144.0...148.0, uhf: ClosedRange<Float> = 420.0...450.0) {
        self.vhf = vhf
        self.uhf = uhf
    }

    public func allowsTx(_ mhz: Float) -> Bool {
        vhf.contains(mhz) || uhf.contains(mhz)
    }
}
