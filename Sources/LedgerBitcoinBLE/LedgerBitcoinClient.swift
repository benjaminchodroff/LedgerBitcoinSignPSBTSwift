// High-level Ledger Bitcoin client over BLE.
//
// Wraps a CoreBluetooth transport with the SIGN_PSBT v2 protocol
// state machine from LedgerBitcoinProtocol. The public surface is
// deliberately small: connect → optional getMasterFingerprint /
// getExtendedPubkey → signPSBT → disconnect.
//
// Thread model: the client is an actor. All public methods are
// async and serialize against the actor's executor. CoreBluetooth
// delegate callbacks dispatch onto the main queue and bridge into
// the actor via continuations.

import Foundation
import LedgerBitcoinProtocol

#if canImport(CoreBluetooth)
import CoreBluetooth
#endif

/// Public errors specific to the BLE client. Wraps protocol-layer
/// errors verbatim where they pass through, and adds BLE-specific
/// failure modes (pairing state, supervision timeouts, missing
/// characteristics, etc.).
public enum LedgerBitcoinClientError: Swift.Error, LocalizedError {
    case bluetoothUnavailable(String)
    case noDeviceFound
    case disconnected(String)
    case timeout(String)
    case characteristicMissing(String)
    case deviceRejected(statusWord: UInt16, message: String)
    case protocolError(String)

    public var errorDescription: String? {
        switch self {
        case .bluetoothUnavailable(let s):     return "Bluetooth unavailable: \(s)"
        case .noDeviceFound:                   return "No Ledger device found"
        case .disconnected(let s):             return "Ledger disconnected: \(s)"
        case .timeout(let s):                  return "Timed out: \(s)"
        case .characteristicMissing(let s):    return "Required BLE characteristic missing: \(s)"
        case .deviceRejected(let sw, let m):   return "Ledger rejected (0x\(String(sw, radix: 16, uppercase: true))): \(m)"
        case .protocolError(let s):            return "Ledger protocol error: \(s)"
        }
    }
}

/// Optional progress reporting for long signing flows. The callback
/// is invoked from the actor's executor; do not block it.
public struct LedgerBitcoinSignProgress: Sendable {
    /// Round-trip count completed so far. A typical SIGN_PSBT
    /// session is 150-250 rounds depending on input/output count.
    public let rounds: Int
    /// Number of `YIELD` records collected so far. One per signed
    /// input.
    public let yields: Int
}

/// Bitcoin network selector used by `signPSBT` and `getExtendedPubkey`.
public enum LedgerBitcoinNetwork: Sendable {
    /// Mainnet (BIP-44 coin type 0). xpub / ypub / zpub.
    case mainnet
    /// Testnet, signet, regtest (BIP-44 coin type 1). tpub / upub / vpub.
    case testnet

    public var coinType: UInt32 {
        switch self {
        case .mainnet: return 0
        case .testnet: return 1
        }
    }
}

#if canImport(CoreBluetooth)

/// Top-level Ledger Bitcoin BLE client.
///
/// Lifecycle:
///   1. `let client = LedgerBitcoinClient()`
///   2. `try await client.connect()`
///   3. Any number of `getMasterFingerprint() / getExtendedPubkey() /
///      signPSBT()` calls in any order.
///   4. `await client.disconnect()` (or let the actor deallocate).
///
/// Concurrency: serialized via Swift actor isolation. The first
/// `connect()` brings up the central manager and resolves the
/// peripheral; subsequent calls reuse the link.
public actor LedgerBitcoinClient {
    private let transport: BLETransport

    /// Configuration knobs for the BLE link.
    public struct Configuration: Sendable {
        /// Total time budget for `connect()` including scan +
        /// pairing + characteristic discovery.
        public var connectTimeout: TimeInterval = 30
        /// Per-APDU response timeout. Set generously for the
        /// SIGN_PSBT round that prompts the user.
        public var apduTimeout: TimeInterval = 60
        /// Keep-alive heartbeat interval. The Ledger Nano X drops
        /// the BLE link after ~600-800ms of LL silence. 500ms is
        /// the verified-stable interval. Reducing this further
        /// causes mid-protocol disconnects (CBError 6) under load.
        public var heartbeatInterval: TimeInterval = 0.5
        /// Delay before the first heartbeat fires inside an APDU
        /// exchange. Fast back-to-back rounds (<400ms) skip the
        /// heartbeat entirely; only long waits (user confirmation)
        /// hit it.
        public var heartbeatInitialDelay: TimeInterval = 0.4

        public init() {}
    }

    /// Create a client with the default configuration. Construct a
    /// `Configuration` and pass to `init(configuration:)` if you
    /// need to override anything.
    public init() {
        self.transport = BLETransport(configuration: Configuration())
    }

    public init(configuration: Configuration) {
        self.transport = BLETransport(configuration: configuration)
    }

    /// Scan, connect, and discover characteristics on the Ledger
    /// Nano X. Throws `noDeviceFound` if scan times out, or
    /// `disconnected` if the device drops the link mid-handshake.
    ///
    /// Idempotent: a second call while already connected is a no-op.
    public func connect() async throws {
        try await transport.connect()
    }

    /// Tear down the BLE link. Safe to call multiple times.
    public func disconnect() async {
        await transport.disconnect()
    }

    /// Returns the master public key fingerprint of the device's
    /// loaded seed. 4 bytes, displayed lowercase hex e.g.
    /// `f5acc2fd`. Use this for `signPSBT(fingerprint:)`.
    public func getMasterFingerprint() async throws -> Data {
        let apdu = buildAPDU(cla: 0xE1, ins: 0x05, p1: 0x00, p2: 0x01, data: Data())
        let (resp, sw) = try await transport.sendAPDU(apdu)
        guard sw == 0x9000 else {
            throw LedgerBitcoinClientError.deviceRejected(
                statusWord: sw,
                message: "GET_MASTER_FINGERPRINT"
            )
        }
        guard resp.count == 4 else {
            throw LedgerBitcoinClientError.protocolError(
                "GET_MASTER_FINGERPRINT returned \(resp.count) bytes, expected 4"
            )
        }
        return resp
    }

    /// Return the BIP-32 extended public key at standard
    /// `m/84'/<coin>'/<account>'` for the given network and
    /// account index. Does NOT prompt on-device; use for read-only
    /// receive-address derivation.
    ///
    /// - Parameter network: `.mainnet` → xpub, `.testnet` → tpub.
    /// - Parameter account: BIP-44 account index, typically 0.
    public func getExtendedPubkey(
        network: LedgerBitcoinNetwork,
        account: UInt32
    ) async throws -> String {
        // Path: m/84'/<coin>'/<account>'
        let path: [UInt32] = [
            0x80000054,                     // 84'
            0x80000000 | network.coinType,  // <coin>'
            0x80000000 | account,           // <account>'
        ]
        var body = Data()
        body.append(UInt8(0))                              // display=false
        body.append(UInt8(path.count))                     // path length
        for elem in path {
            var be = elem.bigEndian
            body.append(Data(bytes: &be, count: 4))
        }
        let apdu = buildAPDU(cla: 0xE1, ins: 0x00, p1: 0x00, p2: 0x01, data: body)
        let (resp, sw) = try await transport.sendAPDU(apdu)
        guard sw == 0x9000 else {
            throw LedgerBitcoinClientError.deviceRejected(
                statusWord: sw,
                message: "GET_EXTENDED_PUBKEY"
            )
        }
        // Response is the ASCII xpub/tpub string, sometimes
        // terminated with a length byte. Trim non-base58 bytes.
        guard let str = String(data: resp, encoding: .ascii) else {
            throw LedgerBitcoinClientError.protocolError("GET_EXTENDED_PUBKEY returned non-ASCII")
        }
        let trimmed = str.trimmingCharacters(in: CharacterSet.alphanumerics.inverted)
        return trimmed
    }

    /// Sign a PSBT v0 with a default BIP-84 single-sig watch-only
    /// wallet policy.
    ///
    /// - Parameters:
    ///   - base64: BIP-174 PSBT v0 in base64. Must contain
    ///     PSBT_IN_BIP32_DERIVATION on each signing input.
    ///   - fingerprint: 4-byte master fingerprint matching the
    ///     loaded seed. Get via `getMasterFingerprint()`.
    ///   - accountXpub: extended public key at
    ///     `m/84'/<coin>'/<account>'`. Get via `getExtendedPubkey`.
    ///   - account: BIP-44 account index. Must match the one used
    ///     to derive `accountXpub`.
    ///   - network: `.mainnet` or `.testnet`.
    ///   - onProgress: optional progress callback fired after each
    ///     CCMD round. Useful for spinner UI.
    /// - Returns: PSBT v0 base64 with PSBT_IN_PARTIAL_SIG entries
    ///   merged in. Feed to a finalizer (BDK, libwally, Bitcoin
    ///   Core) to extract the signed transaction.
    public func signPSBT(
        base64 unsignedPSBT: String,
        fingerprint: Data,
        accountXpub: String,
        account: UInt32,
        network: LedgerBitcoinNetwork,
        onProgress: (@Sendable (LedgerBitcoinSignProgress) -> Void)? = nil
    ) async throws -> String {
        guard fingerprint.count == 4 else {
            throw LedgerBitcoinClientError.protocolError(
                "fingerprint must be 4 bytes, got \(fingerprint.count)"
            )
        }
        let fingerprintHex = fingerprint.map { String(format: "%02x", $0) }.joined()

        let converted: LedgerBitcoinSignPSBT.ConvertedPSBT
        do {
            converted = try LedgerBitcoinSignPSBT.convertV0ToV2(base64: unsignedPSBT)
        } catch let e as LedgerBitcoinSignPSBT.Error {
            throw LedgerBitcoinClientError.protocolError(e.errorDescription ?? "PSBT conversion failed")
        }

        let walletPolicy = LedgerBitcoinSignPSBT.defaultBIP84WalletPolicy(
            fingerprintHex: fingerprintHex,
            accountXpub: accountXpub,
            coinType: network.coinType,
            account: account
        )
        let walletHmac = Data(repeating: 0, count: 32)
        let prep = LedgerBitcoinSignPSBT.prepareSignPSBT(
            psbt: converted,
            walletPolicy: walletPolicy,
            walletHmac: walletHmac
        )

        // P2 = protocol_version. Version 1 makes the device include
        // the pubkey in YIELD payloads (added in Bitcoin app 2.1.0).
        let signApdu = buildAPDU(cla: 0xE1, ins: 0x04, p1: 0x00, p2: 0x01, data: prep.commandBody)
        var (resp, sw) = try await transport.sendAPDU(signApdu)

        var yields: [LedgerBitcoinSignPSBT.YieldRecord] = []
        var rounds = 0
        let roundCap = 1000  // protocol terminates well before this
        while sw == 0xE000 {
            rounds += 1
            if rounds > roundCap {
                throw LedgerBitcoinClientError.protocolError(
                    "CCMD loop exceeded \(roundCap) rounds"
                )
            }
            let result: LedgerBitcoinSignPSBT.CommandResult
            do {
                result = try LedgerBitcoinSignPSBT.handleCommand(resp, ctx: prep.context)
            } catch let e as LedgerBitcoinSignPSBT.Error {
                throw LedgerBitcoinClientError.protocolError(
                    "host-side CCMD error after \(rounds) rounds: \(e.errorDescription ?? "\(e)")"
                )
            }
            let payload: Data
            switch result {
            case .respond(let d):
                payload = d
            case .yield(let y):
                yields.append(y)
                payload = Data()
            case .unsupported(let c):
                throw LedgerBitcoinClientError.protocolError(
                    "Unsupported CCMD 0x\(String(format: "%02X", c)) at round \(rounds)"
                )
            }
            if let onProgress {
                onProgress(LedgerBitcoinSignProgress(rounds: rounds, yields: yields.count))
            }
            let continueApdu = buildAPDU(cla: 0xF8, ins: 0x01, p1: 0x00, p2: 0x01, data: payload)
            (resp, sw) = try await transport.sendAPDU(continueApdu)
        }
        guard sw == 0x9000 else {
            throw LedgerBitcoinClientError.deviceRejected(
                statusWord: sw,
                message: "SIGN_PSBT failed after \(rounds) CCMD rounds"
            )
        }

        do {
            return try LedgerBitcoinSignPSBT.injectPartialSigs(
                intoV0Base64: unsignedPSBT,
                yields: yields
            )
        } catch let e as LedgerBitcoinSignPSBT.Error {
            throw LedgerBitcoinClientError.protocolError(e.errorDescription ?? "PSBT merge failed")
        }
    }
}

// MARK: -- APDU framing helpers (also useful externally for tests)

/// Encode a complete APDU: CLA INS P1 P2 [Lc data] (no Le).
public func buildAPDU(cla: UInt8, ins: UInt8, p1: UInt8, p2: UInt8, data: Data) -> Data {
    var apdu = Data([cla, ins, p1, p2])
    if !data.isEmpty {
        apdu.append(UInt8(data.count))
        apdu.append(data)
    }
    return apdu
}

#endif
