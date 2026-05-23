// macOS CLI for end-to-end Ledger Bitcoin signing over BLE.
//
// Usage:
//   ledger-bitcoin-cli sign \
//     --fingerprint <8 hex chars> \
//     --xpub <tpub or xpub> \
//     --account <uint> \
//     --network <mainnet|testnet> \
//     --psbt <base64 PSBT v0>
//
//   ledger-bitcoin-cli fingerprint
//   ledger-bitcoin-cli xpub --account <uint> --network <mainnet|testnet>
//
// Prerequisites:
//   - Pair the Ledger Nano X with macOS via System Settings >
//     Bluetooth FIRST. The CLI reuses the OS pairing.
//   - Unlock the device.
//   - Open the Bitcoin app (mainnet) or Bitcoin Test (testnet).

import Foundation
import LedgerBitcoinBLE

@main
struct CLI {
    static func main() async {
        let args = Array(CommandLine.arguments.dropFirst())
        guard let subcommand = args.first else {
            printUsage()
            exit(1)
        }
        do {
            switch subcommand {
            case "fingerprint":
                try await cmdFingerprint()
            case "xpub":
                try await cmdXpub(args: Array(args.dropFirst()))
            case "sign":
                try await cmdSign(args: Array(args.dropFirst()))
            case "-h", "--help", "help":
                printUsage()
            default:
                FileHandle.standardError.write("unknown subcommand: \(subcommand)\n".data(using: .utf8)!)
                printUsage()
                exit(1)
            }
        } catch {
            FileHandle.standardError.write("FAIL: \(error.localizedDescription)\n".data(using: .utf8)!)
            exit(2)
        }
    }

    static func cmdFingerprint() async throws {
        let client = LedgerBitcoinClient()
        try await client.connect()
        defer { Task { await client.disconnect() } }
        let fp = try await client.getMasterFingerprint()
        print(fp.map { String(format: "%02x", $0) }.joined())
    }

    static func cmdXpub(args: [String]) async throws {
        let parsed = try parse(args: args, required: ["account", "network"], allowed: [])
        guard let account = UInt32(parsed["account"] ?? "") else {
            throw CLIError("--account must be a uint")
        }
        let network = try parseNetwork(parsed["network"] ?? "")
        let client = LedgerBitcoinClient()
        try await client.connect()
        defer { Task { await client.disconnect() } }
        let xpub = try await client.getExtendedPubkey(network: network, account: account)
        print(xpub)
    }

    static func cmdSign(args: [String]) async throws {
        let parsed = try parse(
            args: args,
            required: ["fingerprint", "xpub", "account", "network", "psbt"],
            allowed: []
        )
        guard parsed["fingerprint"]!.count == 8,
              let fingerprint = Data(hexString: parsed["fingerprint"]!)
        else {
            throw CLIError("--fingerprint must be 8 hex characters")
        }
        guard let account = UInt32(parsed["account"]!) else {
            throw CLIError("--account must be a uint")
        }
        let network = try parseNetwork(parsed["network"]!)

        let client = LedgerBitcoinClient()
        try await client.connect()
        defer { Task { await client.disconnect() } }

        FileHandle.standardError.write("Sending PSBT to Ledger. Confirm on device when prompted.\n"
            .data(using: .utf8)!)

        let signed = try await client.signPSBT(
            base64: parsed["psbt"]!,
            fingerprint: fingerprint,
            accountXpub: parsed["xpub"]!,
            account: account,
            network: network,
            onProgress: { progress in
                if progress.rounds % 25 == 0 {
                    FileHandle.standardError.write(
                        "  ... \(progress.rounds) rounds, \(progress.yields) yields\n"
                            .data(using: .utf8)!
                    )
                }
            }
        )
        print(signed)
    }

    // MARK: -- arg parsing

    static func parse(
        args: [String],
        required: [String],
        allowed: [String]
    ) throws -> [String: String] {
        var out: [String: String] = [:]
        var i = 0
        while i < args.count {
            let token = args[i]
            guard token.hasPrefix("--") else {
                throw CLIError("unexpected positional arg: \(token)")
            }
            let key = String(token.dropFirst(2))
            guard i + 1 < args.count else {
                throw CLIError("--\(key) requires a value")
            }
            out[key] = args[i + 1]
            i += 2
        }
        for r in required where out[r] == nil {
            throw CLIError("missing required --\(r)")
        }
        return out
    }

    static func parseNetwork(_ s: String) throws -> LedgerBitcoinNetwork {
        switch s {
        case "mainnet": return .mainnet
        case "testnet": return .testnet
        default:        throw CLIError("--network must be 'mainnet' or 'testnet'")
        }
    }

    static func printUsage() {
        print("""
        ledger-bitcoin-cli

        Subcommands:
          fingerprint           Print master pubkey fingerprint (4 hex bytes).
          xpub                  Print BIP-84 account xpub. Required:
                                --account <uint> --network <mainnet|testnet>
          sign                  Sign a PSBT v0. Required:
                                --fingerprint <8 hex>
                                --xpub <tpub|xpub>
                                --account <uint>
                                --network <mainnet|testnet>
                                --psbt <base64 PSBT v0>

        Prerequisites: pair the Ledger Nano X via System Settings →
        Bluetooth, unlock it, and open the Bitcoin app.
        """)
    }
}

struct CLIError: LocalizedError {
    let message: String
    var errorDescription: String? { message }
    init(_ m: String) { self.message = m }
}

extension Data {
    init?(hexString: String) {
        let trimmed = hexString.hasPrefix("0x") ? String(hexString.dropFirst(2)) : hexString
        guard trimmed.count % 2 == 0 else { return nil }
        var data = Data()
        var index = trimmed.startIndex
        while index < trimmed.endIndex {
            let next = trimmed.index(index, offsetBy: 2)
            guard let byte = UInt8(trimmed[index..<next], radix: 16) else { return nil }
            data.append(byte)
            index = next
        }
        self = data
    }
}
