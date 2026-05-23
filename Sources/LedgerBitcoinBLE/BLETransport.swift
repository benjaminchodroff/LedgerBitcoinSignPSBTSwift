// CoreBluetooth-backed transport for the Ledger Bitcoin app.
//
// Cross-platform across iOS 17+ and macOS 14+. The Ledger Nano X
// exposes its APDU service at the static UUID below, plus the
// standard Battery service which we use for a keep-alive
// heartbeat during long user-confirmation prompts.
//
// Wire framing (per ledgerctl docs):
//   tag(0x05) || idx(2 BE) || total_len(2 BE first packet) || payload
//
// The first packet of a multi-packet response carries the total
// payload length; subsequent packets carry only `tag + idx + chunk`.

import Foundation

#if canImport(CoreBluetooth)
import CoreBluetooth

// Ledger Nano X custom GATT service for APDU exchange.
private nonisolated(unsafe) let ledgerServiceUUID = CBUUID(string: "13d63400-2c97-0004-0000-4c6564676572")
private nonisolated(unsafe) let ledgerWriteUUID   = CBUUID(string: "13d63400-2c97-0004-0002-4c6564676572")
private nonisolated(unsafe) let ledgerNotifyUUID  = CBUUID(string: "13d63400-2c97-0004-0001-4c6564676572")

// Standard Battery Service. Used purely as a heartbeat target:
// periodic GATT reads on its Battery Level characteristic
// generate BLE LL traffic that resets the Ledger's supervision-
// timeout countdown while the user is reading the on-device
// confirmation screen. It's on a completely separate service
// from the APDU pipe, so it can't interfere with or crash the
// Bitcoin app.
private nonisolated(unsafe) let batteryServiceUUID = CBUUID(string: "180F")
private nonisolated(unsafe) let batteryLevelUUID   = CBUUID(string: "2A19")

private let bleApduTag: UInt8 = 0x05

/// Internal CoreBluetooth-backed transport. Owns the central
/// manager, peripheral, characteristic resolution, response
/// reassembly, and the keep-alive heartbeat.
///
/// This class is `@unchecked Sendable` because CoreBluetooth
/// callbacks fire on a Dispatch queue (the main queue here) and we
/// manage continuation lifecycles manually. All mutation runs on
/// the main queue; the public API methods are async and bridge
/// across via continuations.
final class BLETransport: NSObject, @unchecked Sendable {
    private let configuration: LedgerBitcoinClient.Configuration

    private var central: CBCentralManager?
    private var peripheral: CBPeripheral?
    private var writeChar: CBCharacteristic?
    private var notifyChar: CBCharacteristic?
    private var batteryLevelChar: CBCharacteristic?

    private var poweredOnCont: CheckedContinuation<Void, Swift.Error>?
    private var connectedCont: CheckedContinuation<Void, Swift.Error>?
    private var discoveredCont: CheckedContinuation<Void, Swift.Error>?

    private var pendingAPDU: PendingAPDU?
    private struct PendingAPDU {
        var totalLength: Int
        var buffer: Data
        var continuation: CheckedContinuation<Data, Swift.Error>?
    }

    init(configuration: LedgerBitcoinClient.Configuration) {
        self.configuration = configuration
        super.init()
    }

    // MARK: -- Public API used by LedgerBitcoinClient

    func connect() async throws {
        if let p = peripheral, p.state == .connected, writeChar != nil, notifyChar != nil {
            return
        }
        // Tear down any stale cached state.
        central?.stopScan()
        if let p = peripheral, let c = central {
            c.cancelPeripheralConnection(p)
        }
        peripheral = nil
        writeChar = nil
        notifyChar = nil
        batteryLevelChar = nil
        connectedCont = nil
        discoveredCont = nil

        if central == nil {
            central = CBCentralManager(delegate: self, queue: nil)
        }
        try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Swift.Error>) in
            if let central, central.state == .poweredOn {
                cont.resume()
            } else {
                self.poweredOnCont = cont
            }
        }

        // Prefer reconnecting to a known peripheral if iOS still
        // holds one. Avoids the silent connect-hang failure mode
        // that follows a stale pairing.
        var skipScan = false
        if let central, let knownPeripheral = central.retrieveConnectedPeripherals(withServices: [ledgerServiceUUID]).first {
            self.peripheral = knownPeripheral
            knownPeripheral.delegate = self
            try await withTimeout(seconds: configuration.connectTimeout, label: "BLE direct-connect") {
                try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Swift.Error>) in
                    self.connectedCont = cont
                    if knownPeripheral.state == .connected {
                        cont.resume()
                        self.connectedCont = nil
                    } else {
                        central.connect(knownPeripheral, options: nil)
                    }
                }
            }
            skipScan = true
        }

        if !skipScan {
            try await withTimeout(seconds: configuration.connectTimeout, label: "BLE scan") {
                try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Swift.Error>) in
                    self.connectedCont = cont
                    self.central?.scanForPeripherals(withServices: [ledgerServiceUUID], options: nil)
                }
            }
        }

        try await withTimeout(seconds: configuration.connectTimeout, label: "BLE service discovery") {
            try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Swift.Error>) in
                self.discoveredCont = cont
                // Discover both the Ledger APDU service and Battery
                // service. The latter is for keep-alive only.
                self.peripheral?.discoverServices([ledgerServiceUUID, batteryServiceUUID])
            }
        }
    }

    func disconnect() async {
        central?.stopScan()
        if let p = peripheral, let c = central {
            c.cancelPeripheralConnection(p)
        }
        peripheral = nil
        writeChar = nil
        notifyChar = nil
        batteryLevelChar = nil
        central = nil
    }

    /// Send a complete APDU and wait for the reassembled response
    /// plus 16-bit status word. Throws on timeout or disconnect.
    func sendAPDU(_ apdu: Data) async throws -> (data: Data, sw: UInt16) {
        guard let writeChar, let peripheral, peripheral.state == .connected else {
            throw LedgerBitcoinClientError.disconnected("BLE not connected")
        }
        if let stale = pendingAPDU?.continuation {
            stale.resume(throwing: LedgerBitcoinClientError.protocolError("Previous APDU was abandoned"))
        }
        pendingAPDU = nil

        // BLE keep-alive heartbeat. The Ledger Nano X tolerates
        // ~600-800ms of LL silence before its BLE supervision
        // timeout fires. We use Battery Service reads as
        // GATT-layer activity that's strictly on a separate
        // service from the APDU pipe.
        let heartbeatInterval = configuration.heartbeatInterval
        let heartbeatInitialDelay = configuration.heartbeatInitialDelay
        let heartbeat = Task { @MainActor [weak self] in
            do {
                try await Task.sleep(nanoseconds: UInt64(heartbeatInitialDelay * 1_000_000_000))
                while !Task.isCancelled {
                    guard let self,
                          self.peripheral?.state == .connected,
                          let batChar = self.batteryLevelChar else { break }
                    self.peripheral?.readValue(for: batChar)
                    try await Task.sleep(nanoseconds: UInt64(heartbeatInterval * 1_000_000_000))
                }
            } catch {
                // Cancellation: parent op completed.
            }
        }
        defer { heartbeat.cancel() }

        let raw = try await withTimeout(seconds: configuration.apduTimeout, label: "APDU response") {
            try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Data, Swift.Error>) in
                self.pendingAPDU = PendingAPDU(totalLength: -1, buffer: Data(), continuation: cont)
                // CoreBluetooth sometimes reports a much larger
                // maximumWriteValueLength than the Ledger Nano X
                // actually accepts. Cap at the proven-safe 153
                // bytes (verified at full SIGN_PSBT 200+ rounds).
                let reportedMtu = peripheral.maximumWriteValueLength(for: .withResponse) - 3
                let mtu = max(20, min(153, reportedMtu))
                for packet in framedPackets(apdu: apdu, mtu: mtu) {
                    peripheral.writeValue(packet, for: writeChar, type: .withResponse)
                }
            }
        }
        guard raw.count >= 2 else {
            throw LedgerBitcoinClientError.protocolError("APDU response too short (\(raw.count) bytes)")
        }
        let sw = (UInt16(raw[raw.count - 2]) << 8) | UInt16(raw[raw.count - 1])
        let data = Data(raw.prefix(raw.count - 2))
        return (data, sw)
    }

    // MARK: -- Helpers

    private func withTimeout<T>(
        seconds: Double,
        label: String,
        op: () async throws -> T
    ) async throws -> T {
        let deadline = Date().addingTimeInterval(seconds)
        var didTimeout = false
        let timerTask = Task {
            try await Task.sleep(nanoseconds: UInt64(seconds * 1_000_000_000))
            if Date() >= deadline {
                didTimeout = true
                self.tripTimeout(label: label)
            }
        }
        do {
            let result = try await op()
            timerTask.cancel()
            return result
        } catch {
            timerTask.cancel()
            if didTimeout {
                throw LedgerBitcoinClientError.timeout(label)
            }
            throw error
        }
    }

    private func tripTimeout(label: String) {
        let err = LedgerBitcoinClientError.timeout(label)
        pendingAPDU?.continuation?.resume(throwing: err)
        pendingAPDU = nil
        connectedCont?.resume(throwing: err)
        connectedCont = nil
        discoveredCont?.resume(throwing: err)
        discoveredCont = nil
    }
}

// MARK: -- BLE framing

/// Break a complete APDU into Ledger-framed BLE packets.
///
/// Format per packet:
///   tag(0x05) || idx(2 BE) || [first packet only: total_len(2 BE)] || chunk
///
/// `mtu` is the maximum number of payload bytes the radio will
/// accept per write (i.e. ATT MTU minus 3 bytes of L2CAP framing).
func framedPackets(apdu: Data, mtu: Int) -> [Data] {
    var packets: [Data] = []
    var remaining = apdu
    var idx: UInt16 = 0
    while !remaining.isEmpty {
        var header = Data()
        header.append(bleApduTag)
        header.append(UInt8(idx >> 8))
        header.append(UInt8(idx & 0xff))
        if idx == 0 {
            header.append(UInt8(apdu.count >> 8))
            header.append(UInt8(apdu.count & 0xff))
        }
        var take = mtu - header.count
        if take > remaining.count { take = remaining.count }
        var pkt = header
        pkt.append(remaining.prefix(take))
        packets.append(pkt)
        remaining = remaining.dropFirst(take)
        idx &+= 1
    }
    return packets
}

// MARK: -- CB delegates

extension BLETransport: CBCentralManagerDelegate {
    func centralManagerDidUpdateState(_ central: CBCentralManager) {
        switch central.state {
        case .poweredOn:
            poweredOnCont?.resume()
            poweredOnCont = nil
        case .unauthorized:
            poweredOnCont?.resume(throwing: LedgerBitcoinClientError.bluetoothUnavailable(
                "Bluetooth permission denied. Grant Bluetooth access in System Settings."
            ))
            poweredOnCont = nil
        case .poweredOff:
            poweredOnCont?.resume(throwing: LedgerBitcoinClientError.bluetoothUnavailable(
                "Bluetooth is off. Enable Bluetooth and retry."
            ))
            poweredOnCont = nil
        case .unsupported:
            poweredOnCont?.resume(throwing: LedgerBitcoinClientError.bluetoothUnavailable(
                "This device does not support Bluetooth Low Energy."
            ))
            poweredOnCont = nil
        default:
            break
        }
    }

    func centralManager(_ central: CBCentralManager,
                        didDiscover peripheral: CBPeripheral,
                        advertisementData: [String: Any],
                        rssi RSSI: NSNumber) {
        central.stopScan()
        self.peripheral = peripheral
        peripheral.delegate = self
        central.connect(peripheral, options: nil)
    }

    func centralManager(_ central: CBCentralManager, didConnect peripheral: CBPeripheral) {
        connectedCont?.resume()
        connectedCont = nil
    }

    func centralManager(_ central: CBCentralManager,
                        didFailToConnect peripheral: CBPeripheral,
                        error: Swift.Error?) {
        let reason = error?.localizedDescription ?? "unknown failure"
        connectedCont?.resume(throwing: LedgerBitcoinClientError.disconnected("connect failed: \(reason)"))
        connectedCont = nil
    }

    func centralManager(_ central: CBCentralManager,
                        didDisconnectPeripheral peripheral: CBPeripheral,
                        error: Swift.Error?) {
        let reason = error?.localizedDescription ?? "device disconnected"
        let err = LedgerBitcoinClientError.disconnected(reason)
        pendingAPDU?.continuation?.resume(throwing: err)
        pendingAPDU = nil
        connectedCont?.resume(throwing: err)
        connectedCont = nil
        discoveredCont?.resume(throwing: err)
        discoveredCont = nil
        writeChar = nil
        notifyChar = nil
        batteryLevelChar = nil
        self.peripheral = nil
    }
}

extension BLETransport: CBPeripheralDelegate {
    func peripheral(_ peripheral: CBPeripheral, didDiscoverServices error: Swift.Error?) {
        if let error {
            discoveredCont?.resume(throwing: LedgerBitcoinClientError.disconnected(
                "service discovery failed: \(error.localizedDescription)"
            ))
            discoveredCont = nil
            return
        }
        for svc in peripheral.services ?? [] {
            if svc.uuid == ledgerServiceUUID {
                peripheral.discoverCharacteristics([ledgerWriteUUID, ledgerNotifyUUID], for: svc)
            } else if svc.uuid == batteryServiceUUID {
                peripheral.discoverCharacteristics([batteryLevelUUID], for: svc)
            }
        }
    }

    func peripheral(_ peripheral: CBPeripheral,
                    didDiscoverCharacteristicsFor service: CBService,
                    error: Swift.Error?) {
        let chars = service.characteristics ?? []
        if service.uuid == batteryServiceUUID {
            batteryLevelChar = chars.first { $0.uuid == batteryLevelUUID }
            return
        }
        writeChar = chars.first { $0.uuid == ledgerWriteUUID }
        notifyChar = chars.first { $0.uuid == ledgerNotifyUUID }
        guard let notifyChar else {
            discoveredCont?.resume(throwing: LedgerBitcoinClientError.characteristicMissing(
                "Ledger notify characteristic"
            ))
            discoveredCont = nil
            return
        }
        peripheral.setNotifyValue(true, for: notifyChar)
        discoveredCont?.resume()
        discoveredCont = nil
    }

    func peripheral(_ peripheral: CBPeripheral,
                    didUpdateValueFor characteristic: CBCharacteristic,
                    error: Swift.Error?) {
        if characteristic.uuid == batteryLevelUUID { return }
        guard characteristic.uuid == ledgerNotifyUUID, let data = characteristic.value else { return }
        guard var pending = pendingAPDU else { return }
        pendingAPDU = nil
        guard data.count >= 3, data[0] == bleApduTag else {
            pendingAPDU = pending
            return
        }
        let packetIdx = (UInt16(data[1]) << 8) | UInt16(data[2])
        var offset = 3
        if packetIdx == 0 {
            guard data.count >= 5 else {
                pendingAPDU = pending
                return
            }
            pending.totalLength = (Int(data[3]) << 8) | Int(data[4])
            offset = 5
        }
        pending.buffer.append(data.suffix(from: offset))
        if pending.totalLength > 0, pending.buffer.count >= pending.totalLength {
            let final = Data(pending.buffer.prefix(pending.totalLength))
            pending.continuation?.resume(returning: final)
            pending.continuation = nil
        } else {
            pendingAPDU = pending
        }
    }
}

#endif
