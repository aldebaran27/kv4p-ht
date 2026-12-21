import AVFoundation
import KV4PKit

/// Plays radio receive audio and captures microphone audio for transmit.
///
/// Routing: with "Use headset mic" on, the session allows Bluetooth hands-free
/// (HFP), so a connected headset carries both directions, like a phone call.
/// With it off, listening uses high-quality A2DP and the phone's own mic is
/// used to talk.
final class AudioEngine {

    var onTxBlock: ((ArraySlice<Int16>) -> Void)?
    var onRouteChange: ((String) -> Void)?

    private let engine = AVAudioEngine()
    private let player = AVAudioPlayerNode()
    private let radioFormat = AVAudioFormat(commonFormat: .pcmFormatFloat32,
                                            sampleRate: Audio.sampleRate, channels: 1,
                                            interleaved: false)!
    private var converter: AVAudioConverter?
    private var txFifo: [Int16] = []
    private let lock = NSLock()
    private var capturing = false
    private var useHeadsetMic = true
    private var observers: [NSObjectProtocol] = []

    init() {
        engine.attach(player)
        engine.connect(player, to: engine.mainMixerNode, format: radioFormat)
        let center = NotificationCenter.default
        observers.append(center.addObserver(forName: AVAudioSession.routeChangeNotification,
                                            object: nil, queue: .main) { [weak self] _ in
            self?.reportRoute()
        })
        observers.append(center.addObserver(forName: .AVAudioEngineConfigurationChange,
                                            object: engine, queue: .main) { [weak self] _ in
            // Route or sample-rate change (headset connected, call ended): rebuild the tap.
            self?.restart()
        })
        observers.append(center.addObserver(forName: AVAudioSession.interruptionNotification,
                                            object: nil, queue: .main) { [weak self] note in
            guard let raw = note.userInfo?[AVAudioSessionInterruptionTypeKey] as? UInt,
                  AVAudioSession.InterruptionType(rawValue: raw) == .ended else { return }
            self?.restart()
        })
    }

    deinit { observers.forEach { NotificationCenter.default.removeObserver($0) } }

    func start(useHeadsetMic: Bool) {
        self.useHeadsetMic = useHeadsetMic
        restart()
    }

    func stop() {
        engine.inputNode.removeTap(onBus: 0)
        player.stop()
        engine.stop()
        try? AVAudioSession.sharedInstance().setActive(false, options: .notifyOthersOnDeactivation)
    }

    private func restart() {
        engine.inputNode.removeTap(onBus: 0)
        engine.stop()
        do {
            try configureSession()
            installTap()
            try engine.start()
            player.play()
        } catch {
            NSLog("kv4p audio start failed: \(error)")
        }
        reportRoute()
    }

    private func configureSession() throws {
        let session = AVAudioSession.sharedInstance()
        var options: AVAudioSession.CategoryOptions = [.allowBluetoothA2DP, .defaultToSpeaker]
        if useHeadsetMic {
            options.insert(.allowBluetooth) // HFP: headset mic + earpiece audio
        }
        try session.setCategory(.playAndRecord, mode: .default, options: options)
        try session.setPreferredIOBufferDuration(0.02)
        try session.setActive(true)
        if !useHeadsetMic, let builtIn = session.availableInputs?.first(where: { $0.portType == .builtInMic }) {
            try? session.setPreferredInput(builtIn)
        } else {
            try? session.setPreferredInput(nil)
        }
    }

    // MARK: Receive

    /// Plays one decoded 16 kHz block. Safe from any thread.
    func play(_ pcm: [Int16]) {
        guard !capturing, engine.isRunning,
              let buffer = AVAudioPCMBuffer(pcmFormat: radioFormat,
                                            frameCapacity: AVAudioFrameCount(pcm.count)) else { return }
        buffer.frameLength = AVAudioFrameCount(pcm.count)
        let out = buffer.floatChannelData![0]
        for i in 0..<pcm.count { out[i] = Float(pcm[i]) / 32768 }
        player.scheduleBuffer(buffer, completionHandler: nil)
        if !player.isPlaying { player.play() }
    }

    // MARK: Transmit

    /// Starts or stops handing 249-sample microphone blocks to `onTxBlock`.
    func setCapturing(_ on: Bool) {
        lock.lock()
        capturing = on
        txFifo.removeAll(keepingCapacity: true)
        lock.unlock()
        if on { player.stop() } else { player.play() } // Don't play receive audio over our own TX.
    }

    private func installTap() {
        let input = engine.inputNode
        let hwFormat = input.outputFormat(forBus: 0)
        guard hwFormat.sampleRate > 0, hwFormat.channelCount > 0 else { return }
        converter = AVAudioConverter(from: hwFormat, to: radioFormat)
        input.installTap(onBus: 0, bufferSize: 1024, format: hwFormat) { [weak self] buffer, _ in
            self?.handleMic(buffer)
        }
    }

    private func handleMic(_ buffer: AVAudioPCMBuffer) {
        lock.lock()
        let on = capturing
        lock.unlock()
        guard on, let converter else { return }
        let ratio = radioFormat.sampleRate / buffer.format.sampleRate
        let capacity = AVAudioFrameCount(Double(buffer.frameLength) * ratio) + 32
        guard let out = AVAudioPCMBuffer(pcmFormat: radioFormat, frameCapacity: capacity) else { return }
        var fed = false
        var error: NSError?
        _ = converter.convert(to: out, error: &error) { _, status in
            if fed {
                status.pointee = .noDataNow
                return nil
            }
            fed = true
            status.pointee = .haveData
            return buffer
        }
        guard error == nil, out.frameLength > 0, let samples = out.floatChannelData?[0] else { return }

        var blocks: [[Int16]] = []
        lock.lock()
        for i in 0..<Int(out.frameLength) {
            let s = max(-1, min(1, samples[i]))
            txFifo.append(Int16(s * 32767))
        }
        while txFifo.count >= Audio.frameSamples {
            blocks.append(Array(txFifo.prefix(Audio.frameSamples)))
            txFifo.removeFirst(Audio.frameSamples)
        }
        lock.unlock()
        for block in blocks {
            DispatchQueue.main.async { [weak self] in self?.onTxBlock?(block[...]) }
        }
    }

    // MARK: Route

    private func reportRoute() {
        let route = AVAudioSession.sharedInstance().currentRoute
        let output = route.outputs.first?.portName ?? "None"
        let input = route.inputs.first?.portName ?? "None"
        let text = output == input ? output : "\(output) · mic: \(input)"
        DispatchQueue.main.async { [weak self] in self?.onRouteChange?(text) }
    }
}
