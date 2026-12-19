import XCTest
@testable import KV4PKit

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
