import CoreLocation
import Foundation
import KV4PKit

/// APRS on the phone: the received-packet feed, message threads with acks and
/// retries, and position beacons. The radio does the AFSK modem; this only
/// reads and builds packets.
@MainActor
final class AprsStore: NSObject, ObservableObject {

    struct FeedItem: Identifiable, Codable, Equatable {
        var id = UUID()
        var time: Date
        var tnc2: String
        var from: String
        var summary: String
        var latitude: Double?
        var longitude: Double?
        var symbol: String
    }

    struct Message: Identifiable, Codable, Equatable {
        enum State: String, Codable { case received, sending, acked, failed }
        var id = UUID()
        var time: Date
        var peer: String
        var outgoing: Bool
        var text: String
        var msgId: String?
        var state: State
        var tries = 0
        /// What actually goes on air (ciphertext when encrypted); nil = `text`.
        var wireText: String?
    }

    enum BeaconFrequency: String, CaseIterable, Identifiable {
        case current, aprs14439
        var id: String { rawValue }
        var label: String { self == .current ? "Current channel" : "144.390 MHz" }
    }

    // Settings (persisted)
    @Published var callsign = UserDefaults.standard.string(forKey: "aprsCallsign") ?? "" {
        didSet { UserDefaults.standard.set(callsign.uppercased(), forKey: "aprsCallsign") }
    }
    @Published var ssid = UserDefaults.standard.object(forKey: "aprsSsid") as? Int ?? 7 {
        didSet { UserDefaults.standard.set(ssid, forKey: "aprsSsid") }
    }
    @Published var symbolCode = UserDefaults.standard.string(forKey: "aprsSymbol") ?? "$" {
        didSet { UserDefaults.standard.set(symbolCode, forKey: "aprsSymbol") }
    }
    @Published var comment = UserDefaults.standard.string(forKey: "aprsComment") ?? "kv4p HT" {
        didSet { UserDefaults.standard.set(comment, forKey: "aprsComment") }
    }
    @Published var approximatePosition = UserDefaults.standard.bool(forKey: "aprsApprox") {
        didSet { UserDefaults.standard.set(approximatePosition, forKey: "aprsApprox") }
    }
    @Published var beaconFrequency = BeaconFrequency(rawValue: UserDefaults.standard.string(forKey: "aprsBeaconFreq") ?? "") ?? .current {
        didSet { UserDefaults.standard.set(beaconFrequency.rawValue, forKey: "aprsBeaconFreq") }
    }
    @Published var beaconMinutes = UserDefaults.standard.object(forKey: "aprsBeaconMinutes") as? Int ?? 5 {
        didSet { UserDefaults.standard.set(beaconMinutes, forKey: "aprsBeaconMinutes"); rescheduleBeacon() }
    }
    @Published var beaconEnabled = false {
        didSet { if beaconEnabled != oldValue { beaconEnabled ? startBeaconing() : stopBeaconing() } }
    }

    // State
    @Published private(set) var feed: [FeedItem] = []
    @Published private(set) var messages: [Message] = []
    @Published private(set) var lastBeacon: Date?
    @Published private(set) var myPosition: AprsPosition?
    @Published var notice: String?

    static let symbols: [(code: String, name: String)] = [
        ("$", "Phone"), ("[", "Person"), (">", "Car"), ("-", "House"), ("b", "Bicycle"),
        ("<", "Motorcycle"), ("k", "Truck"), ("Y", "Boat"), (";", "Campground"),
    ]
    static let maxFeed = 300
    static let retryInterval: TimeInterval = 30
    static let maxTries = 3

    /// Sends an AX.25 frame; `frequency` nil = current channel. Returns false if refused.
    var sendFrame: (([UInt8], Float?) -> Bool)?

    private let location = CLLocationManager()
    private var beaconTimer: Timer?
    private var retryTimer: Timer?
    private var nextMsgNumber = UserDefaults.standard.integer(forKey: "aprsNextMsgId")
    private var recentlyAcked: [String: Date] = [:]
    private var wantsBeaconFix = false
    private let fileURL: URL

    private let keys: KeyStore

    init(keys: KeyStore) {
        self.keys = keys
        let dir = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        fileURL = dir.appendingPathComponent("aprs.json")
        super.init()
        location.delegate = self
        location.desiredAccuracy = kCLLocationAccuracyHundredMeters
        load()
        retryTimer = Timer.scheduledTimer(withTimeInterval: 5, repeats: true) { [weak self] _ in
            Task { @MainActor in self?.retryMessages() }
        }
    }

    var myAddress: Ax25Address? {
        Ax25Address(callsign.isEmpty ? "" : (ssid == 0 ? callsign : "\(callsign)-\(ssid)"))
    }

    var conversations: [(peer: String, last: Message)] {
        var latest: [String: Message] = [:]
        for m in messages where (latest[m.peer]?.time ?? .distantPast) <= m.time { latest[m.peer] = m }
        return latest.map { ($0.key, $0.value) }.sorted { $0.last.time > $1.last.time }
    }

    func thread(with peer: String) -> [Message] {
        messages.filter { $0.peer == peer }.sorted { $0.time < $1.time }
    }

    // MARK: Receive

    func receive(_ bytes: [UInt8]) {
        guard let frame = Ax25Frame(bytes) else { return }
        let packet = AprsPacket(frame: frame)
        let from = frame.source.description
        let pos = packet.position
        feed.insert(FeedItem(time: Date(), tnc2: frame.tnc2, from: from, summary: summary(packet),
                             latitude: pos?.latitude, longitude: pos?.longitude,
                             symbol: pos.map { String($0.symbolTable) + String($0.symbolCode) } ?? ""),
                    at: 0)
        if feed.count > Self.maxFeed { feed.removeLast(feed.count - Self.maxFeed) }
        handleMessageTraffic(packet, from: from)
        persist()
    }

    private func handleMessageTraffic(_ packet: AprsPacket, from: String) {
        guard let me = myAddress?.description else { return }
        switch packet.payload {
        case .message(let to, let text, let id) where to.caseInsensitiveCompare(me) == .orderedSame:
            if let id {
                transmit(info: Aprs.ack(to: from, id: id))
                // Senders repeat until they hear our ack; show each message once.
                let key = from + "#" + id
                if let seen = recentlyAcked[key], Date().timeIntervalSince(seen) < 600 { return }
                recentlyAcked[key] = Date()
            }
            messages.append(Message(time: Date(), peer: from, outgoing: false, text: readable(text),
                                    msgId: id, state: .received))
        case .ack(let to, let id) where to.caseInsensitiveCompare(me) == .orderedSame:
            updateOutgoing(peer: from, id: id, to: .acked)
        case .reject(let to, let id) where to.caseInsensitiveCompare(me) == .orderedSame:
            updateOutgoing(peer: from, id: id, to: .failed)
        default:
            break
        }
    }

    private func updateOutgoing(peer: String, id: String, to state: Message.State) {
        if let i = messages.firstIndex(where: { $0.outgoing && $0.msgId == id
            && $0.peer.caseInsensitiveCompare(peer) == .orderedSame }) {
            messages[i].state = state
        }
    }

    private func summary(_ p: AprsPacket) -> String {
        switch p.payload {
        case .position(_, let comment, _): return comment.isEmpty ? "Position" : comment
        case .micE(_, let speed, let course, let status, let comment):
            let motion = speed > 0 ? " · \(Int(Double(speed) * 1.852)) km/h \(course)°" : ""
            return status + motion + (comment.isEmpty ? "" : " · " + comment)
        case .object(let name, let alive, _, let comment):
            return "Object \(name)\(alive ? "" : " (killed)")" + (comment.isEmpty ? "" : " · " + comment)
        case .message(let to, let text, _): return "To \(to): \(readable(text))"
        case .ack(let to, let id): return "Ack to \(to) #\(id)"
        case .reject(let to, let id): return "Reject to \(to) #\(id)"
        case .status(let s): return s
        case .other(let raw): return raw
        }
    }

    /// Decrypts "#E1" on-air encrypted message text when a group key is saved.
    private func readable(_ text: String) -> String {
        guard AirKeys.isEncryptedMessage(text) else { return text }
        return "🔒 " + (keys.airKeys?.decryptMessage(text) ?? "(encrypted message)")
    }

    // MARK: Send

    private func frame(info: [UInt8]) -> [UInt8]? {
        guard let me = myAddress else { return nil }
        let path = Aprs.defaultPath.compactMap { Ax25Address($0) }
        return Ax25Frame(destination: Ax25Address(call: Aprs.tocall), source: me,
                         path: path, info: info).encode()
    }

    @discardableResult
    private func transmit(info: [UInt8], frequency: Float? = nil) -> Bool {
        guard let bytes = frame(info: info) else { return false }
        return sendFrame?(bytes, frequency) ?? false
    }

    /// Sends a message to `peer` (a callsign) on the current channel; acks are tracked.
    func send(_ text: String, to peer: String) {
        guard myAddress != nil else { notice = "Set your callsign in APRS settings first."; return }
        let to = peer.uppercased().trimmingCharacters(in: .whitespaces)
        guard !to.isEmpty, to.count <= 9, !text.isEmpty else { return }
        var wireText = text
        if let airKeys = keys.outgoingAirKeys {
            guard let sealed = airKeys.encryptMessage(text) else {
                notice = "Encrypted messages are limited to \(AirKeys.maxMessageBytes) bytes."
                return
            }
            wireText = sealed
        }
        nextMsgNumber = (nextMsgNumber % 999) + 1
        UserDefaults.standard.set(nextMsgNumber, forKey: "aprsNextMsgId")
        var msg = Message(time: Date(), peer: to, outgoing: true,
                          text: wireText == text ? text : "🔒 " + text,
                          msgId: String(nextMsgNumber), state: .sending)
        msg.wireText = wireText
        msg.tries = 1
        messages.append(msg)
        if !transmit(info: Aprs.message(to: to, text: wireText, id: msg.msgId)) {
            messages[messages.count - 1].state = .failed
            notice = "Couldn't send: the current channel isn't allowed for transmit."
        }
        persist()
    }

    private var retryAt: [UUID: Date] = [:]

    private func retryMessages() {
        let now = Date()
        for i in messages.indices where messages[i].outgoing && messages[i].state == .sending {
            let m = messages[i]
            let due = retryAt[m.id] ?? m.time.addingTimeInterval(Self.retryInterval)
            guard now >= due else { continue }
            if m.tries >= Self.maxTries {
                messages[i].state = .failed
                continue
            }
            messages[i].tries += 1
            retryAt[m.id] = now.addingTimeInterval(Self.retryInterval)
            transmit(info: Aprs.message(to: m.peer, text: m.wireText ?? m.text, id: m.msgId))
        }
    }

    // MARK: Beacon

    func beaconNow() {
        guard myAddress != nil else { notice = "Set your callsign in APRS settings first."; return }
        wantsBeaconFix = true
        switch location.authorizationStatus {
        case .notDetermined: location.requestWhenInUseAuthorization()
        case .denied, .restricted: notice = "Allow location for kv4p HT in Settings to send beacons."
        default: location.requestLocation()
        }
    }

    private func startBeaconing() {
        beaconNow()
        rescheduleBeacon()
    }

    private func stopBeaconing() {
        beaconTimer?.invalidate()
        beaconTimer = nil
    }

    private func rescheduleBeacon() {
        beaconTimer?.invalidate()
        guard beaconEnabled else { return }
        beaconTimer = Timer.scheduledTimer(withTimeInterval: TimeInterval(beaconMinutes * 60), repeats: true) { [weak self] _ in
            Task { @MainActor in self?.beaconNow() }
        }
    }

    private func sendBeacon(at loc: CLLocation) {
        var lat = loc.coordinate.latitude
        var lon = loc.coordinate.longitude
        if approximatePosition {
            lat = (lat * 100).rounded() / 100
            lon = (lon * 100).rounded() / 100
        }
        let pos = AprsPosition(latitude: lat, longitude: lon, symbolTable: "/",
                               symbolCode: symbolCode.first ?? "$")
        myPosition = pos
        let freq: Float? = beaconFrequency == .aprs14439 ? Aprs.defaultFrequency : nil
        if transmit(info: Aprs.positionReport(pos, comment: comment), frequency: freq) {
            lastBeacon = Date()
        } else {
            notice = "Beacon not sent: that frequency isn't allowed for transmit, or the radio is busy."
        }
    }

    // MARK: Storage

    private struct Saved: Codable { var feed: [FeedItem]; var messages: [Message] }

    private func load() {
        guard let data = try? Data(contentsOf: fileURL),
              let saved = try? JSONDecoder().decode(Saved.self, from: data) else { return }
        feed = saved.feed
        messages = saved.messages.map {
            var m = $0
            if m.state == .sending { m.state = .failed } // don't resend after a relaunch
            return m
        }
    }

    private func persist() {
        if let data = try? JSONEncoder().encode(Saved(feed: feed, messages: messages)) {
            try? data.write(to: fileURL, options: .atomic)
        }
    }

    func clearFeed() {
        feed.removeAll()
        persist()
    }
}

extension AprsStore: CLLocationManagerDelegate {
    nonisolated func locationManagerDidChangeAuthorization(_ manager: CLLocationManager) {
        Task { @MainActor in
            if self.wantsBeaconFix,
               [.authorizedWhenInUse, .authorizedAlways].contains(manager.authorizationStatus) {
                manager.requestLocation()
            }
        }
    }

    nonisolated func locationManager(_ manager: CLLocationManager, didUpdateLocations locations: [CLLocation]) {
        guard let loc = locations.last else { return }
        Task { @MainActor in
            guard self.wantsBeaconFix else { return }
            self.wantsBeaconFix = false
            self.sendBeacon(at: loc)
        }
    }

    nonisolated func locationManager(_ manager: CLLocationManager, didFailWithError error: Error) {
        Task { @MainActor in
            self.wantsBeaconFix = false
            self.notice = "Couldn't get your location for the beacon."
        }
    }
}
