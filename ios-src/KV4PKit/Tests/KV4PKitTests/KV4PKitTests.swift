import XCTest
@testable import KV4PKit
#if canImport(CryptoKit)
import CryptoKit
#endif

final class ImaAdpcmTests: XCTestCase {
    func testEncoderMatchesAndroid() {
        var encoder = ImaAdpcm.Encoder()
        XCTAssertEqual(encoder.encodeBlock(AdpcmVectors.pcm[0..<249]), AdpcmVectors.block1)
        XCTAssertEqual(encoder.encodeBlock(AdpcmVectors.pcm[249..<498]), AdpcmVectors.block2)
    }

    func testDecoderMatchesAndroid() {
        XCTAssertEqual(ImaAdpcm.decodeBlock(AdpcmVectors.block2, maxSamples: 249), AdpcmVectors.decoded2)
    }

    func testFrameIs128Bytes() {
        XCTAssertEqual(Audio.frameBytes, 128)
    }
}

final class KissTests: XCTestCase {
    func testVendorFrameEscapesSpecialBytes() {
        let frame = Kiss.encodeVendorFrame(command: 0x0D, payload: [0xC0, 0x01, 0xDB])
        XCTAssertEqual(frame, [0xC0, 0x06, 0x4B, 0x56, 0x34, 0x50, 0x01, 0x0D,
                               0xDB, 0xDC, 0x01, 0xDB, 0xDD, 0xC0])
    }

    func testParserHandlesSplitAndBackToBackFrames() {
        let a = Kiss.encodeVendorFrame(command: 0x0C, payload: [1, 0xC0, 3])
        let b = Kiss.encodeVendorFrame(command: 0x09, payload: [4, 0, 0, 0])
        let stream = a + b
        var parser = Kiss.Parser()
        var frames: [Kiss.Frame] = []
        for chunk in stride(from: 0, to: stream.count, by: 3) {
            frames += parser.feed(stream[chunk..<min(chunk + 3, stream.count)])
        }
        XCTAssertEqual(frames, [.vendor(command: 0x0C, payload: [1, 0xC0, 3]),
                                .vendor(command: 0x09, payload: [4, 0, 0, 0])])
    }

    func testParserDropsBadEscape() {
        var parser = Kiss.Parser()
        XCTAssertEqual(parser.feed([0xC0, 0x06, 0xDB, 0x00, 0xC0]), [])
    }
}

final class ProtocolTests: XCTestCase {
    func testDesiredStateLayout() {
        var s = HostDesiredState()
        s.sequence = 2
        s.memoryId = -1
        s.flags = [.radioConfigValid, .rxAudioOpen]
        s.bandwidth = .wide
        s.freqTx = 146.52
        s.freqRx = 146.52
        s.ctcssTx = 12
        s.squelch = 3
        s.ctcssRx = 0
        let b = s.encode()
        XCTAssertEqual(b.count, HostDesiredState.byteCount)
        XCTAssertEqual(Array(b[0..<4]), [2, 0, 0, 0])
        XCTAssertEqual(Array(b[4..<8]), [0xFF, 0xFF, 0xFF, 0xFF])
        XCTAssertEqual(Array(b[8..<10]), [0x05, 0x00])
        XCTAssertEqual(b[10], 0x01)
        XCTAssertEqual(Array(b[11..<15]), littleEndian(Float(146.52)))
        XCTAssertEqual(Array(b[19..<22]), [12, 3, 0])
    }

    func testHelloRoundTrip() throws {
        let hello = try XCTUnwrap(Hello(sampleHello(windowSize: 1024)))
        XCTAssertEqual(hello.firmware.version, 19)
        XCTAssertEqual(hello.firmware.moduleType, .vhf)
        XCTAssertEqual(hello.firmware.windowSize, 1024)
        XCTAssertEqual(hello.deviceState.freqRx, 146.52)
        XCTAssertEqual(hello.name, "kv4p-vhf-A1B2C3")
        XCTAssertFalse(hello.requiresLinkEncryption)
    }

    func testSMeter() {
        XCTAssertEqual(SMeter.value(rssi: 0), 0)
        XCTAssertEqual(SMeter.value(rssi: 56), 8)   // -93.6 dBm
        XCTAssertEqual(SMeter.value(rssi: 57), 9)   // -92.4 dBm
        XCTAssertEqual(SMeter.value(rssi: 255), 13)
    }
}

final class RadioSessionTests: XCTestCase {
    var sent: [[UInt8]] = []
    var events: [RadioSession.Event] = []

    func makeSession() -> RadioSession {
        sent = []
        events = []
        return RadioSession(send: { self.sent.append($0) }, onEvent: { self.events.append($0) })
    }

    private func desiredStates() -> [HostDesiredState.Decoded] {
        var parser = Kiss.Parser()
        return sent.flatMap { parser.feed($0) }.compactMap {
            if case let .vendor(cmd, payload) = $0, cmd == HostCommand.desiredState.rawValue {
                return HostDesiredState.Decoded(payload)
            }
            return nil
        }
    }

    func testHelloOpensAudioAndAllowsTxInBand() {
        let session = makeSession()
        session.receive(Kiss.encodeVendorFrame(command: DeviceCommand.hello.rawValue,
                                               payload: sampleHello(windowSize: 1024)), now: 0)
        XCTAssertTrue(session.isReady)
        let last = desiredStates().last
        XCTAssertEqual(last?.sequence, 8) // seeded 7 from the radio, then +1
        XCTAssertTrue(last?.flags.contains([.rxAudioOpen, .enableStatusReports, .txAllowed]) ?? false)
    }

    func testPttRefusedOutOfBand() {
        let session = makeSession()
        session.receive(Kiss.encodeVendorFrame(command: DeviceCommand.hello.rawValue,
                                               payload: sampleHello(windowSize: 1024)), now: 0)
        session.tune(rxMHz: 162.55, now: 1) // NOAA weather: receive only
        XCTAssertFalse(session.isTxAllowed)
        XCTAssertFalse(session.pttDown(now: 2))
        session.tune(rxMHz: 146.52, now: 3)
        XCTAssertTrue(session.pttDown(now: 4))
        XCTAssertTrue(desiredStates().last?.flags.contains(.pttRequested) ?? false)
    }

    func testExtendedTxRangeUsesModuleRange() {
        let session = makeSession()
        session.receive(Kiss.encodeVendorFrame(command: DeviceCommand.hello.rawValue,
                                               payload: sampleHello(windowSize: 1024)), now: 0)
        session.tune(rxMHz: 143.9, now: 1)   // outside 2 m, inside the 134-174 module range
        XCTAssertFalse(session.isTxAllowed)
        session.extendedTxRange = true
        XCTAssertTrue(session.isTxAllowed)
        XCTAssertFalse(session.allowsTx(175))  // still limited to what the module can tune
        session.extendedTxRange = false
        XCTAssertFalse(session.isTxAllowed)
    }

    func testDesiredStateWaitsForWindowCredit() {
        let session = makeSession()
        session.receive(Kiss.encodeVendorFrame(command: DeviceCommand.hello.rawValue,
                                               payload: sampleHello(windowSize: 40)), now: 0)
        let afterHello = sent.count        // 22-byte state + 8-byte header + framing ≈ 32 bytes
        session.setSquelch(4, now: 1)      // not enough credit left
        XCTAssertEqual(sent.count, afterHello)
        session.receive(Kiss.encodeVendorFrame(command: DeviceCommand.windowUpdate.rawValue,
                                               payload: [64, 0, 0, 0]), now: 2)
        XCTAssertEqual(sent.count, afterHello + 1)
        XCTAssertEqual(desiredStates().last?.squelch, 4)
    }

    func testRxAudioDecoded() {
        let session = makeSession()
        session.receive(Kiss.encodeVendorFrame(command: DeviceCommand.hello.rawValue,
                                               payload: sampleHello(windowSize: 1024)), now: 0)
        session.receive(Kiss.encodeVendorFrame(command: DeviceCommand.rxAudio.rawValue,
                                               payload: AdpcmVectors.block2), now: 1)
        XCTAssertTrue(events.contains(.rxAudio(AdpcmVectors.decoded2)))
    }

    func testLinkEncryptionRequiredIsReported() {
        let session = makeSession()
        session.receive(Kiss.encodeVendorFrame(command: DeviceCommand.hello.rawValue,
                                               payload: sampleHello(windowSize: 1024, lastError: 3)), now: 0)
        XCTAssertFalse(session.isReady)
        XCTAssertEqual(events, [.linkEncryptionRequired])
    }
}

// MARK: - Helpers

func littleEndian(_ f: Float) -> [UInt8] {
    let v = f.bitPattern
    return [UInt8(v & 0xFF), UInt8((v >> 8) & 0xFF), UInt8((v >> 16) & 0xFF), UInt8(v >> 24)]
}

func sampleHello(windowSize: UInt32, lastError: UInt8 = 0) -> [UInt8] {
    var w = ByteWriter()
    // FirmwareVersion (17)
    w.uint16(19); w.uint8(UInt8(ascii: "f")); w.uint32(windowSize); w.uint8(0)
    w.float(134); w.float(174); w.uint8(0x01 | 0x02 | 0x08)
    // DeviceState (26)
    w.int32(7); w.int32(-1); w.uint16(StateFlags([.radioConfigValid, .highPower]).rawValue)
    w.uint8(1); w.float(146.52); w.float(146.52); w.uint8(0); w.uint8(1); w.uint8(0)
    w.uint8(UInt8(ascii: "f")); w.uint8(1); w.uint8(lastError); w.uint8(40)
    let name = Array("kv4p-vhf-A1B2C3".utf8)
    w.uint8(UInt8(name.count))
    return w.bytes + name
}

extension HostDesiredState {
    /// Test-only decoder for frames the session sends.
    struct Decoded {
        let sequence: Int32
        let flags: StateFlags
        let squelch: UInt8
        init?(_ p: [UInt8]) {
            guard p.count == HostDesiredState.byteCount else { return nil }
            var r = ByteReader(p[...])
            sequence = r.int32()
            _ = r.int32()
            flags = StateFlags(rawValue: r.uint16())
            _ = r.uint8(); _ = r.float(); _ = r.float(); _ = r.uint8()
            squelch = r.uint8()
        }
    }
}

final class MemoryTests: XCTestCase {
    let list = [
        ChannelMemory(id: 1, name: "A", frequency: 146.52),
        ChannelMemory(id: 2, name: "B", frequency: 147.00, offset: .up, skipDuringScan: true),
        ChannelMemory(id: 3, name: "C", frequency: 446.00),     // outside a VHF radio
        ChannelMemory(id: 4, name: "D", frequency: 145.33, offset: .down),
    ]

    func testScannerSkipsAndWraps() {
        let vhf = 134.0...174.0
        XCTAssertEqual(MemoryScanner.next(after: nil, in: list, tunable: vhf)?.id, 1)
        XCTAssertEqual(MemoryScanner.next(after: 1, in: list, tunable: vhf)?.id, 4)
        XCTAssertEqual(MemoryScanner.next(after: 4, in: list, tunable: vhf)?.id, 1)
        XCTAssertNil(MemoryScanner.next(after: 1, in: [list[1]], tunable: vhf))
    }

    func testOffsets() {
        XCTAssertEqual(list[1].txFrequency, 147.6, accuracy: 0.0001)
        XCTAssertEqual(list[3].txFrequency, 144.73, accuracy: 0.0001)
    }

    func testCsvRoundTrip() {
        var withTones = list
        withTones[0].txTone = 12   // 100.0
        withTones[0].rxTone = 12
        withTones[3].txTone = 8    // 88.5
        withTones[3].group = "Club, North"
        let parsed = MemoryCSV.parse(MemoryCSV.export(withTones), firstId: 1)
        XCTAssertEqual(parsed, withTones)
    }

    func testChirpImport() {
        let csv = """
        Location,Name,Frequency,Duplex,Offset,Tone,rToneFreq,cToneFreq,DtcsCode,Mode,Skip,Comment
        0,W0ABC,146.940000,-,0.600000,Tone,103.5,88.5,023,FM,,Denver
        1,Simplex,146.520000,,0.000000,,88.5,88.5,023,FM,S,
        """
        let parsed = MemoryCSV.parse(csv, firstId: 10)
        XCTAssertEqual(parsed.count, 2)
        XCTAssertEqual(parsed[0].id, 10)
        XCTAssertEqual(parsed[0].offset, .down)
        XCTAssertEqual(parsed[0].offsetKhz, 600)
        XCTAssertEqual(Tones.name(parsed[0].txTone), "103.5")
        XCTAssertEqual(parsed[0].rxTone, 0)
        XCTAssertEqual(parsed[0].group, "Denver")
        XCTAssertTrue(parsed[1].skipDuringScan)
    }
}

final class Ax25AprsTests: XCTestCase {
    func testAx25RoundTrip() throws {
        let frame = Ax25Frame(destination: Ax25Address(call: "APKVPA"),
                              source: try XCTUnwrap(Ax25Address("N0CALL-7")),
                              path: [try XCTUnwrap(Ax25Address("WIDE1-1")), try XCTUnwrap(Ax25Address("WIDE2-1"))],
                              info: Array("=hello".utf8))
        let bytes = frame.encode()
        XCTAssertEqual(Array(bytes[0..<7]), [0x82, 0xA0, 0x96, 0xAC, 0xA0, 0x82, 0xE0]) // APKVPA, C bit
        XCTAssertEqual(bytes[13], 0x60 | (7 << 1))                                     // N0CALL-7, not last
        XCTAssertEqual(bytes[27] & 0x01, 1)                                            // last address
        XCTAssertEqual(Array(bytes[28...29]), [0x03, 0xF0])
        let decoded = try XCTUnwrap(Ax25Frame(bytes))
        XCTAssertEqual(decoded, frame)
        XCTAssertEqual(decoded.tnc2, "N0CALL-7>APKVPA,WIDE1-1,WIDE2-1:=hello")
    }

    func testRepeatedDigipeaterShowsStar() throws {
        var digi = try XCTUnwrap(Ax25Address("WIDE1"))
        digi.repeated = true
        let frame = Ax25Frame(destination: Ax25Address(call: "APRS"), source: Ax25Address(call: "K0ABC"),
                              path: [digi], info: Array(">hi".utf8))
        XCTAssertEqual(Ax25Frame(frame.encode())?.tnc2, "K0ABC>APRS,WIDE1*:>hi")
    }

    func testUncompressedPosition() {
        guard case let .position(p, comment, messaging) = Aprs.decode(info: Array("!4903.50N/07201.75W-Test".utf8),
                                                                      destination: "APRS") else {
            return XCTFail("not a position")
        }
        XCTAssertEqual(p.latitude, 49.058333, accuracy: 0.00001)
        XCTAssertEqual(p.longitude, -72.029167, accuracy: 0.00001)
        XCTAssertEqual(p.symbolCode, "-")
        XCTAssertEqual(comment, "Test")
        XCTAssertFalse(messaging)
    }

    func testCompressedPositionFromSpec() {
        guard case let .position(p, _, _) = Aprs.decode(info: Array("=/5L!!<*e7>7P[".utf8), destination: "APRS") else {
            return XCTFail("not a position")
        }
        XCTAssertEqual(p.latitude, 49.5, accuracy: 0.0001)
        XCTAssertEqual(p.longitude, -72.75, accuracy: 0.0001)
        XCTAssertEqual(p.symbolCode, ">")
    }

    func testPositionReportRoundTrip() {
        let me = AprsPosition(latitude: 39.7392, longitude: -104.9903, symbolTable: "/", symbolCode: "$")
        let info = Aprs.positionReport(me, comment: "kv4p HT")
        guard case let .position(p, comment, messaging) = Aprs.decode(info: info, destination: Aprs.tocall) else {
            return XCTFail("not a position")
        }
        XCTAssertEqual(p.latitude, me.latitude, accuracy: 0.0001)
        XCTAssertEqual(p.longitude, me.longitude, accuracy: 0.0001)
        XCTAssertTrue(messaging)
        XCTAssertEqual(comment, "kv4p HT")
    }

    func testMicE() {
        guard case let .micE(p, speed, course, status, _) =
                Aprs.decode(info: Array("`(_fn\"Oj/".utf8), destination: "S32U6T") else {
            return XCTFail("not Mic-E")
        }
        XCTAssertEqual(p.latitude, 33 + 25.64 / 60, accuracy: 0.00001)
        XCTAssertEqual(p.longitude, -(12 + 7.74 / 60), accuracy: 0.00001)
        XCTAssertEqual(speed, 20)
        XCTAssertEqual(course, 251)
        XCTAssertEqual(p.symbolCode, "j")
        XCTAssertEqual(status, "Returning")
    }

    func testMessagesAndAcks() {
        XCTAssertEqual(String(decoding: Aprs.message(to: "n0call-7", text: "hi {there}", id: "12"), as: UTF8.self),
                       ":N0CALL-7 :hi  there}{12")
        XCTAssertEqual(Aprs.decode(info: Array(":N0CALL-7 :hello{42".utf8), destination: "APRS"),
                       .message(addressee: "N0CALL-7", text: "hello", id: "42"))
        XCTAssertEqual(Aprs.decode(info: Array(":N0CALL-7 :ack42".utf8), destination: "APRS"),
                       .ack(addressee: "N0CALL-7", id: "42"))
        XCTAssertEqual(Aprs.decode(info: Array(":N0CALL   :reply{AB}12".utf8), destination: "APRS"),
                       .message(addressee: "N0CALL", text: "reply", id: "AB"))
    }

    func testSessionPassesAx25AndSendsWithOverride() throws {
        var sent: [[UInt8]] = []
        var events: [RadioSession.Event] = []
        let session = RadioSession(send: { sent.append($0) }, onEvent: { events.append($0) })
        session.receive(Kiss.encodeVendorFrame(command: DeviceCommand.hello.rawValue,
                                               payload: sampleHello(windowSize: 4096)), now: 0)
        session.receive(Kiss.encodeFrame(kissCommand: Kiss.cmdData, payload: [1, 2, 3]), now: 1)
        XCTAssertTrue(events.contains(.ax25([1, 2, 3])))

        XCTAssertTrue(session.sendAx25([9, 9], frequency: 144.39))
        var parser = Kiss.Parser()
        let last = try XCTUnwrap(parser.feed(try XCTUnwrap(sent.last)).first)
        guard case let .vendor(cmd, payload) = last else { return XCTFail("expected vendor frame") }
        XCTAssertEqual(cmd, HostCommand.txAx25.rawValue)
        XCTAssertEqual(Array(payload[0..<4]), littleEndian(Float(144.39)))
        XCTAssertEqual(Array(payload[6...]), [9, 9])
        XCTAssertFalse(session.sendAx25([9], frequency: 162.55)) // not a ham frequency
    }
}

#if canImport(CryptoKit)
/// Vectors from tools/crypto_vectors.py on the aes256-encryption branch, which the
/// firmware and Android tests also assert.
final class CryptoVectorTests: XCTestCase {
    let linkKey = Array(UInt8(0)..<32)
    let hostNonce = Array(UInt8(0x40)..<0x50)
    let deviceNonce = Array(UInt8(0x80)..<0x90)
    let inner: [UInt8] = [0x00] + Array("TEST-AX25".utf8)

    func testLinkKeySchedule() throws {
        let keys = try XCTUnwrap(LinkCrypto.deriveSessionKeys(linkKey: linkKey, hostNonce: hostNonce,
                                                              deviceNonce: deviceNonce))
        XCTAssertEqual(hex(keys.hostToDevice), "21edefd79f81338c7d052008a335ff343e0a5ac3e3aa9f597c7a0788954c0340")
        XCTAssertEqual(hex(keys.deviceToHost), "6c8af383c7b5b44a5b0f4d3bdee75b26016a5f561df649bcedee0b350ed2f078")
        XCTAssertEqual(hex(keys.confirm), "0ad9f8c62b08c384c71195e1fa918f23")
    }

    func testLinkSealAndOpen() throws {
        let keys = try XCTUnwrap(LinkCrypto.deriveSessionKeys(linkKey: linkKey, hostNonce: hostNonce,
                                                              deviceNonce: deviceNonce))
        let host = LinkCipher(txKey: keys.hostToDevice, rxKey: keys.deviceToHost)
        XCTAssertEqual(hex(host.seal(inner)),
                       "01000000000000006a89392c8822da5fa9797c3923ce734bd49c4e672624c71fec1e")
        let fromRadio = bytes("07000000000000001210c546cebf5c8bb73225708b986a747958263b279f407ec888")
        XCTAssertEqual(host.open(fromRadio), inner)
        XCTAssertNil(host.open(fromRadio), "replayed frame must be rejected")
        var forged = fromRadio
        forged[10] ^= 1
        XCTAssertNil(LinkCipher(txKey: keys.hostToDevice, rxKey: keys.deviceToHost).open(forged))
    }

    func testKeyFingerprint() {
        XCTAssertEqual(LinkCrypto.fingerprint(Array(UInt8(0xA0)..<0xC0)), "9636-5000")
    }

    func testAirVectors() throws {
        let raw = Array(UInt8(0xA0)..<0xC0)
        XCTAssertEqual(AirKeys.base64url(raw), "oKGio6SlpqeoqaqrrK2ur7CxsrO0tba3uLm6u7y9vr8")
        XCTAssertEqual(AirKeys.deriveGroupKey("oKGio6SlpqeoqaqrrK2ur7CxsrO0tba3uLm6u7y9vr8"), raw)
        let keys = try XCTUnwrap(AirKeys(groupKey: raw))
        XCTAssertEqual(hex(keys.messageEnc), "7a1baccae40a00f3314021a3f7be00d57bb1998f6731538a46227521ab5e66e7")
        XCTAssertEqual(hex(keys.messageMac), "bf4267f0aac020d14d9fe3c81b6c11fb823a47ad290904a2d7c9f51e420412bd")
        XCTAssertEqual(hex(keys.voice), "7b627abae08f8e9312ebb8eec8cda0e6b47401f6623eff95754d2bbfe9328642")
        XCTAssertEqual(keys.fingerprint, "9636-5000")
        let msg = keys.encryptMessage("Meet at 5", nonce: Array(UInt8(1)...8))
        XCTAssertEqual(msg, "#E1AQIDBAUGBwgZQHgv3QjSULrPPEctZLbRwQ")
        XCTAssertEqual(keys.decryptMessage("#E1AQIDBAUGBwgZQHgv3QjSULrPPEctZLbRwQ"), "Meet at 5")
        XCTAssertNil(keys.decryptMessage("#E1AQIDBAUGBwgYQHgv3QjSULrPPEctZLbRwQ"))
    }

    func testPassphrase() {
        XCTAssertEqual(AirKeys.deriveGroupKey("correct horse battery staple").map(hexBytes),
                       "8461ced0fac608e10675198faafc1aa687c130eabfabfacdfe668eafb6ec2b74")
    }

    func testVoiceFrames() throws {
        let keys = try XCTUnwrap(AirKeys(groupKey: Array(UInt8(0xA0)..<0xC0)))
        let tx = FreeDvCipher(keys: keys)
        let lead = tx.startTransmission(lead: [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x70])
        let frame: [UInt8] = [0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xD0]
        let c1 = tx.encrypt(frame)
        let c2 = tx.encrypt(frame)
        XCTAssertEqual(hexBytes(c1), "5043af84377970")
        XCTAssertEqual(hexBytes(c2), "282cffaf14f440")
        let rx = FreeDvCipher(keys: keys)
        XCTAssertNil(rx.decrypt(lead, now: 0))
        XCTAssertEqual(rx.decrypt(c1, now: 0.04), frame)
        XCTAssertEqual(rx.decrypt(c2, now: 0.08), frame)
    }

    /// Plays the radio's side of the handshake and checks the session ends up encrypted.
    func testSessionHandshake() throws {
        var sent: [[UInt8]] = []
        var events: [RadioSession.Event] = []
        let session = RadioSession(send: { sent.append($0) }, onEvent: { events.append($0) })
        session.linkKeyFor = { _ in self.linkKey }
        // Redacted HELLO from a radio that requires encryption and has a key (features 0x10 | 0x80).
        var hello = sampleHello(windowSize: 4096, lastError: 3)
        hello[16] = 0x10 | 0x80
        session.receive(Kiss.encodeVendorFrame(command: DeviceCommand.hello.rawValue, payload: hello), now: 0)
        XCTAssertFalse(session.isReady)
        var parser = Kiss.Parser()
        guard case let .vendor(cmd, nonce) = try XCTUnwrap(parser.feed(try XCTUnwrap(sent.last)).first) else {
            return XCTFail("expected LINK_HELLO")
        }
        XCTAssertEqual(cmd, HostCommand.linkHello.rawValue)
        XCTAssertEqual(nonce.count, 16)

        let keys = try XCTUnwrap(LinkCrypto.deriveSessionKeys(linkKey: linkKey, hostNonce: nonce,
                                                              deviceNonce: deviceNonce))
        session.receive(Kiss.encodeVendorFrame(command: DeviceCommand.linkHello.rawValue,
                                               payload: [0] + deviceNonce + keys.confirm), now: 0.1)
        XCTAssertTrue(session.isLinkEncrypted)
        XCTAssertTrue(events.contains(.linkEncrypted(true)))

        // The radio re-sends the real HELLO, sealed with its device-to-host key.
        let radio = LinkCipher(txKey: keys.deviceToHost, rxKey: keys.hostToDevice)
        hello[16] = 0x10 | 0x80
        var full = sampleHello(windowSize: 4096)
        full[16] = 0x10 | 0x80
        let sealedHello = radio.seal(Kiss.vendorInner(command: DeviceCommand.hello.rawValue, payload: full))
        session.receive(Kiss.encodeVendorFrame(command: DeviceCommand.encrypted.rawValue, payload: sealedHello), now: 0.2)
        XCTAssertTrue(session.isReady)

        // Everything the phone sends now is sealed, and the radio can open it.
        guard case let .vendor(outCmd, sealed) = try XCTUnwrap(parser.feed(try XCTUnwrap(sent.last)).first) else {
            return XCTFail("expected an encrypted frame")
        }
        XCTAssertEqual(outCmd, HostCommand.encrypted.rawValue)
        let opened = try XCTUnwrap(radio.open(sealed))
        guard case let .vendor(innerCmd, _) = try XCTUnwrap(Kiss.Parser.decode(opened)) else { return XCTFail() }
        XCTAssertEqual(innerCmd, HostCommand.desiredState.rawValue)

        // Plaintext frames other than HELLO are ignored on an encrypted link.
        events.removeAll()
        session.receive(Kiss.encodeVendorFrame(command: DeviceCommand.rxAudio.rawValue, payload: AdpcmVectors.block2), now: 0.3)
        XCTAssertTrue(events.isEmpty)
    }

    func testWrongKeyIsRejected() throws {
        var sent: [[UInt8]] = []
        var events: [RadioSession.Event] = []
        let session = RadioSession(send: { sent.append($0) }, onEvent: { events.append($0) })
        session.linkKeyFor = { _ in Array(repeating: 7, count: 32) }
        var hello = sampleHello(windowSize: 4096, lastError: 3)
        hello[16] = 0x10 | 0x80
        session.receive(Kiss.encodeVendorFrame(command: DeviceCommand.hello.rawValue, payload: hello), now: 0)
        var parser = Kiss.Parser()
        guard case let .vendor(_, nonce) = try XCTUnwrap(parser.feed(try XCTUnwrap(sent.last)).first) else { return XCTFail() }
        let real = try XCTUnwrap(LinkCrypto.deriveSessionKeys(linkKey: linkKey, hostNonce: nonce, deviceNonce: deviceNonce))
        session.receive(Kiss.encodeVendorFrame(command: DeviceCommand.linkHello.rawValue,
                                               payload: [0] + deviceNonce + real.confirm), now: 0.1)
        XCTAssertFalse(session.isLinkEncrypted)
        XCTAssertEqual(events.last, .linkKeyRejected(radioName: "kv4p-vhf-A1B2C3"))
    }
}

final class PairingTests: XCTestCase {
    let hostPub = bytes("04515c3d6eb9e396b904d3feca7f54fdcd0cc1e997bf375dca515ad0a6c3b4035f4536be3a50f318fbf9a5475902a221502bef0d57e08c53b2cc0a56f17d9f9354")
    let devicePub = bytes("041f140146bfb1b251f84f4ddbe0d4cdcfd77afd984a9520e35794021f8312bb9eec995a08b1fa7704df3dcc0b50a9665263fb7711f95f9f8a449c5096e47c892b")

    func testReferenceVectors() throws {
        let hostPriv = try P256.KeyAgreement.PrivateKey(rawRepresentation: Array(UInt8(1)...32))
        let devicePriv = try P256.KeyAgreement.PrivateKey(rawRepresentation: Array(UInt8(0x21)...0x40))
        XCTAssertEqual(Array(hostPriv.publicKey.x963Representation), hostPub)
        XCTAssertEqual(Array(devicePriv.publicKey.x963Representation), devicePub)
        XCTAssertEqual(hexBytes(LinkPairing.commit(hostPub: hostPub)),
                       "2f87e1c6b62e5826ee072dab494ca9a2bd9bcb756f024e50b9b68a1bb46fe2eb")
        let shared = try XCTUnwrap(LinkPairing.sharedSecret(hostPriv, peerPub: devicePub))
        XCTAssertEqual(hexBytes(shared), "4fe243908f378aa1c2a69538822e6ed908c3225d8692575507c649901245150a")
        XCTAssertEqual(LinkPairing.sharedSecret(devicePriv, peerPub: hostPub), shared)
        let keys = LinkPairing.deriveKeys(shared: shared, hostPub: hostPub, devicePub: devicePub)
        XCTAssertEqual(hexBytes(keys.linkKey), "43f19392f87f9d306887c34fc492150f98556b8bcd304ddb54f4585be9c7f340")
        XCTAssertEqual(hexBytes(keys.sasKey), "43cbef0b056f1efba191f64826512e06ac9b4d8fabf22777e23001eee928c617")
        XCTAssertEqual(LinkPairing.colours(keys), [4, 4, 4, 2])
        XCTAssertEqual(hexBytes(LinkPairing.hostConfirm(keys)), "bf141484393e50ca4f22760fb0041525")
        var bad = devicePub
        bad[64] ^= 1
        XCTAssertNil(LinkPairing.sharedSecret(hostPriv, peerPub: bad))
    }

    /// Plays the radio's side of pairing on a radio that requires encryption, then the handshake.
    func testSessionPairsThenEncrypts() throws {
        var sent: [[UInt8]] = []
        var events: [RadioSession.Event] = []
        var savedKey: [UInt8]?
        let session = RadioSession(send: { sent.append($0) }, onEvent: { events.append($0) })
        session.linkKeyFor = { _ in savedKey }
        var hello = sampleHello(windowSize: 4096, lastError: 3)
        hello[16] = 0x10 | 0x80
        session.receive(Kiss.encodeVendorFrame(command: DeviceCommand.hello.rawValue, payload: hello), now: 0)
        XCTAssertEqual(events.last, .linkKeyMissing(radioName: "kv4p-vhf-A1B2C3"))

        var parser = Kiss.Parser()
        func lastVendor() throws -> (UInt8, [UInt8]) {
            guard case let .vendor(cmd, payload) = try XCTUnwrap(parser.feed(try XCTUnwrap(sent.last)).last) else {
                throw XCTSkip("not a vendor frame")
            }
            return (cmd, payload)
        }

        session.startPairing(now: 1)
        XCTAssertEqual(events.last, .pairing(.started))
        var (cmd, payload) = try lastVendor()
        XCTAssertEqual(cmd, HostCommand.pair.rawValue)
        XCTAssertEqual(payload.first, LinkPairing.Op.commit.rawValue)
        let commit = Array(payload.dropFirst())

        let radio = P256.KeyAgreement.PrivateKey()
        let radioPub = Array(radio.publicKey.x963Representation)
        session.receive(Kiss.encodeVendorFrame(command: DeviceCommand.pair.rawValue, payload: [1, 0] + radioPub), now: 1.1)
        (cmd, payload) = try lastVendor()
        XCTAssertEqual(payload.first, LinkPairing.Op.reveal.rawValue)
        let phonePub = Array(payload.dropFirst())
        XCTAssertEqual(LinkPairing.commit(hostPub: phonePub), commit, "reveal must match the commitment")
        let shared = try XCTUnwrap(LinkPairing.sharedSecret(radio, peerPub: phonePub))
        let keys = LinkPairing.deriveKeys(shared: shared, hostPub: phonePub, devicePub: radioPub)

        session.receive(Kiss.encodeVendorFrame(command: DeviceCommand.pair.rawValue, payload: [2, 0, 0]), now: 1.2)
        XCTAssertEqual(events.last, .pairing(.showColours(LinkPairing.colours(keys), needsButton: false)))

        session.confirmPairing(now: 5)
        (cmd, payload) = try lastVendor()
        XCTAssertEqual(Array(payload.dropFirst()), LinkPairing.hostConfirm(keys))

        session.receive(Kiss.encodeVendorFrame(command: DeviceCommand.pair.rawValue, payload: [3, 0]), now: 5.1)
        XCTAssertTrue(events.contains(.pairing(.paired(radioName: "kv4p-vhf-A1B2C3", linkKey: keys.linkKey))))
        savedKey = keys.linkKey
        (cmd, payload) = try lastVendor()
        XCTAssertEqual(cmd, HostCommand.linkHello.rawValue, "goes straight on to the link handshake")
    }

    func testClosedWindowAndSilentRadio() {
        var events: [RadioSession.Event] = []
        let session = RadioSession(send: { _ in }, onEvent: { events.append($0) })
        session.receive(Kiss.encodeVendorFrame(command: DeviceCommand.hello.rawValue,
                                               payload: { var h = sampleHello(windowSize: 4096); h[16] = 0x10; return h }()), now: 0)
        session.startPairing(now: 1)
        session.receive(Kiss.encodeVendorFrame(command: DeviceCommand.pair.rawValue, payload: [1, 1]), now: 1.1)
        XCTAssertEqual(events.last, .pairing(.failed(.windowClosed)))
        session.startPairing(now: 2)
        session.tick(now: 2 + RadioSession.pairReplyTimeout + 0.1)
        XCTAssertEqual(events.last, .pairing(.failed(.unsupported)))
        XCTAssertFalse(session.isPairing)
    }
}

final class FirmwareUpdateTests: XCTestCase {
    func fakeImage(_ n: Int) -> [UInt8] {
        var img = (0..<n).map { UInt8(truncatingIfNeeded: $0 * 7 + 3) }
        img[0] = 0xE9
        img.replaceSubrange(32..<36, with: [0x32, 0x54, 0xCD, 0xAB])
        return img
    }

    func testFullUpdateAgainstSimulatedRadio() {
        var sent: [[UInt8]] = []
        var progress: [Int] = []
        var finished = false
        var failure: FirmwareUpdate.Problem?
        let update = FirmwareUpdate(send: { sent.append($0) }, onProgress: { progress.append($0) },
                                    onFinished: { finished = true }, onFailed: { failure = $0 })
        let img = fakeImage(2500)
        XCTAssertTrue(FirmwareUpdate.looksLikeAppImage(img))
        update.start(img, now: 0)
        XCTAssertEqual(sent.last, [0])
        update.handleReply([0, 0, 0x00, 0x04, 0x00, 0x00, 0x1E, 0x00], now: 0.1) // chunk 1024, slot 0x1E0000
        XCTAssertEqual(sent.last?.first, 1)
        XCTAssertEqual(Array(sent.last![5...]), FirmwareUpdate.sha256(img))
        update.handleReply([1, 0], now: 0.2)
        var received: [UInt8] = []
        while sent.last?.first == 2 {
            let p = sent.last!
            let off = Int(p[1]) | Int(p[2]) << 8 | Int(p[3]) << 16
            XCTAssertEqual(off, received.count)
            received += p[5...]
            let n = UInt32(received.count)
            update.handleReply([2, 0, UInt8(n & 0xFF), UInt8(n >> 8 & 0xFF), UInt8(n >> 16 & 0xFF), 0], now: 0.3)
        }
        XCTAssertEqual(received, img)
        XCTAssertEqual(sent.last, [3])
        update.handleReply([3, 0], now: 1)
        XCTAssertTrue(finished)
        XCTAssertNil(failure)
        XCTAssertEqual(progress.last, 100)
    }

    func testTimeoutsAndRefusals() {
        var failure: FirmwareUpdate.Problem?
        var sent: [[UInt8]] = []
        let update = FirmwareUpdate(send: { sent.append($0) }, onProgress: { _ in },
                                    onFinished: {}, onFailed: { failure = $0 })
        update.start(fakeImage(1000), now: 0)
        update.tick(now: FirmwareUpdate.replyTimeout + 1) // old firmware ignores QUERY
        XCTAssertEqual(failure, .unsupported)

        update.start(fakeImage(1000), now: 10)
        update.handleReply([0, 1], now: 10.1)
        XCTAssertEqual(failure, .notAuthorized)

        update.start(fakeImage(5000), now: 20)
        update.handleReply([0, 0, 0x00, 0x04, 0xA0, 0x0F, 0, 0], now: 20.1) // slot 4000 bytes
        XCTAssertEqual(failure, .tooLarge)

        update.start(fakeImage(3000), now: 30)
        update.handleReply([0, 0, 0xE8, 0x03, 0x00, 0x00, 0x1E, 0x00], now: 30.1)
        update.handleReply([1, 0], now: 30.2)
        let before = sent.count
        update.tick(now: 36)
        XCTAssertEqual(sent.count, before + 1, "resends the same chunk")
        XCTAssertEqual(sent.last, sent[before - 1])
        for t in 1...FirmwareUpdate.maxRetries { update.tick(now: 36 + Double(t) * 6) }
        XCTAssertEqual(failure, .timeout)
        XCTAssertEqual(sent.last, [4], "aborts on the radio")
    }

    func testSessionRequiresEncryptedLink() {
        var events: [RadioSession.Event] = []
        let session = RadioSession(send: { _ in }, onEvent: { events.append($0) })
        session.startFirmwareUpdate(fakeImage(1000), now: 0)
        XCTAssertEqual(events.last, .firmwareUpdateFailed(.notAuthorized))
    }
}

func hex(_ key: SymmetricKey) -> String { key.withUnsafeBytes { hexBytes(Array($0)) } }
func hex(_ b: [UInt8]) -> String { hexBytes(b) }
func hexBytes(_ b: [UInt8]) -> String { b.map { String(format: "%02x", $0) }.joined() }
func bytes(_ hex: String) -> [UInt8] {
    var out: [UInt8] = []
    var i = hex.startIndex
    while i < hex.endIndex {
        let j = hex.index(i, offsetBy: 2)
        out.append(UInt8(hex[i..<j], radix: 16)!)
        i = j
    }
    return out
}
#endif

final class FreeDvTests: XCTestCase {
    func tone16k(_ n: Int) -> [Int16] {
        (0..<n).map { Int16(8000 * sin(2 * Double.pi * 440 * Double($0) / 16000)) }
    }

    /// A speech-like voiced signal: 150 Hz fundamental with falling harmonics.
    func voiced16k(_ n: Int) -> [Int16] {
        (0..<n).map { i in
            let t = Double(i) / 16000
            let v = (1...12).reduce(0.0) { $0 + sin(2 * Double.pi * 150 * Double($1) * t) / Double($1) }
            return Int16(4000 * v)
        }
    }

    func testCodec2RoundTrip() throws {
        let voice = try XCTUnwrap(FreeDvVoicePath())
        let input = voiced16k(640 * 25) // one second
        let frames = voice.encode16k(input)
        XCTAssertEqual(frames.count, 25)
        XCTAssertTrue(frames.allSatisfy { $0.count == 7 })
        let pcm = frames.flatMap { voice.decode16k($0) }
        XCTAssertEqual(pcm.count, input.count)
        func power(_ x: ArraySlice<Int16>) -> Double { x.reduce(0.0) { $0 + Double($1) * Double($1) } / Double(x.count) }
        let ratio = power(pcm.suffix(8000)) / power(input.suffix(8000))
        // A vocoder doesn't preserve the waveform, but level should come back within about 10 dB.
        XCTAssertGreaterThan(ratio, 0.1, "decoded level \(ratio) of input")
        XCTAssertLessThan(ratio, 10)
    }

    func testSessionSendsDigitalFramesWhilePtt() throws {
        var sent: [[UInt8]] = []
        let session = RadioSession(send: { sent.append($0) }, onEvent: { _ in })
        session.receive(Kiss.encodeVendorFrame(command: DeviceCommand.hello.rawValue,
                                               payload: sampleHello(windowSize: 8192)), now: 0)
        session.setFreeDv(true, now: 1)
        XCTAssertTrue(session.isFreeDv)
        XCTAssertTrue(session.pttDown(now: 2))
        sent.removeAll()
        let audio = tone16k(249 * 6)
        for i in 0..<6 { session.sendTxAudio(audio[(i * 249)..<((i + 1) * 249)], now: 2.1) }
        var parser = Kiss.Parser()
        let digital = sent.flatMap { parser.feed($0) }.compactMap { frame -> [UInt8]? in
            if case let .vendor(cmd, payload) = frame, cmd == HostCommand.txDigital.rawValue { return payload }
            return nil
        }
        XCTAssertEqual(digital.count, 2)              // 1494 samples at 16 kHz = 2 frames
        XCTAssertTrue(digital.allSatisfy { $0.count == 7 })
    }

    #if canImport(CryptoKit)
    func testEncryptedFreeDvSendsLeadFrame() throws {
        var sent: [[UInt8]] = []
        let session = RadioSession(send: { sent.append($0) }, onEvent: { _ in })
        session.receive(Kiss.encodeVendorFrame(command: DeviceCommand.hello.rawValue,
                                               payload: sampleHello(windowSize: 8192)), now: 0)
        session.airKeys = AirKeys(groupKey: Array(UInt8(0xA0)..<0xC0))
        session.setFreeDv(true, now: 1)
        XCTAssertTrue(session.pttDown(now: 2))
        sent.removeAll()
        let audio = tone16k(249 * 3)
        for i in 0..<3 { session.sendTxAudio(audio[(i * 249)..<((i + 1) * 249)], now: 2.1) }
        var parser = Kiss.Parser()
        let digital = sent.flatMap { parser.feed($0) }.filter {
            if case let .vendor(cmd, _) = $0 { return cmd == HostCommand.txDigital.rawValue }
            return false
        }
        XCTAssertEqual(digital.count, 2) // random lead-in + one encrypted voice frame
    }
    #endif
}
