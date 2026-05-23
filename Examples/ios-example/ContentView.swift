// Minimal SwiftUI example for LedgerBitcoinBLE.
//
// Drop into a new iOS app target with the LedgerBitcoinBLE SPM
// dependency wired up. Add NSBluetoothAlwaysUsageDescription to
// Info.plist. Run on a physical iPhone (the Simulator has no
// Bluetooth radio).

import SwiftUI
import LedgerBitcoinBLE

@MainActor
final class LedgerExampleViewModel: ObservableObject {
    private let client = LedgerBitcoinClient()

    @Published var status: String = "Idle"
    @Published var fingerprint: String?
    @Published var xpub: String?
    @Published var signedPSBT: String?

    /// User pastes a base64 PSBT v0 to sign here.
    @Published var unsignedPSBT: String = ""

    /// Mainnet vs testnet toggle.
    @Published var network: LedgerBitcoinNetwork = .testnet

    /// BIP-44 account index used for getExtendedPubkey and signPSBT.
    @Published var account: UInt32 = 0

    func loadFingerprintAndXpub() async {
        await run("Connecting + reading fingerprint and xpub") {
            try await self.client.connect()
            let fp = try await self.client.getMasterFingerprint()
            self.fingerprint = fp.map { String(format: "%02x", $0) }.joined()
            self.xpub = try await self.client.getExtendedPubkey(
                network: self.network,
                account: self.account
            )
        }
    }

    func sign() async {
        guard let fingerprintHex = fingerprint,
              let xpub,
              let fp = Data(hexString: fingerprintHex)
        else {
            status = "Fetch fingerprint and xpub first."
            return
        }
        await run("Sending PSBT to Ledger. Confirm on device.") {
            self.signedPSBT = try await self.client.signPSBT(
                base64: self.unsignedPSBT,
                fingerprint: fp,
                accountXpub: xpub,
                account: self.account,
                network: self.network
            )
        }
    }

    private func run(_ label: String, op: @escaping () async throws -> Void) async {
        status = label
        do {
            try await op()
            status = "Done."
        } catch {
            status = "Failed: \(error.localizedDescription)"
        }
    }
}

struct ContentView: View {
    @StateObject private var vm = LedgerExampleViewModel()

    var body: some View {
        NavigationStack {
            Form {
                Section("Status") { Text(vm.status).font(.footnote) }

                Section("Network") {
                    Picker("Network", selection: $vm.network) {
                        Text("Mainnet").tag(LedgerBitcoinNetwork.mainnet)
                        Text("Testnet").tag(LedgerBitcoinNetwork.testnet)
                    }
                    Stepper("Account: \(vm.account)", value: $vm.account, in: 0...10)
                }

                Section("Device") {
                    Button("Connect + read fingerprint / xpub") {
                        Task { await vm.loadFingerprintAndXpub() }
                    }
                    if let fp = vm.fingerprint {
                        LabeledContent("Fingerprint", value: fp)
                    }
                    if let xpub = vm.xpub {
                        LabeledContent("xpub", value: xpub).font(.caption2)
                    }
                }

                Section("Sign a PSBT") {
                    TextEditor(text: $vm.unsignedPSBT)
                        .frame(minHeight: 100)
                        .font(.caption.monospaced())
                    Button("Sign") { Task { await vm.sign() } }
                        .disabled(vm.unsignedPSBT.isEmpty || vm.fingerprint == nil)
                    if let signed = vm.signedPSBT {
                        Text(signed).font(.caption2.monospaced())
                    }
                }
            }
            .navigationTitle("Ledger Bitcoin BLE")
        }
    }
}

extension Data {
    fileprivate init?(hexString: String) {
        let trimmed = hexString.hasPrefix("0x") ? String(hexString.dropFirst(2)) : hexString
        guard trimmed.count % 2 == 0 else { return nil }
        var data = Data()
        var i = trimmed.startIndex
        while i < trimmed.endIndex {
            let next = trimmed.index(i, offsetBy: 2)
            guard let byte = UInt8(trimmed[i..<next], radix: 16) else { return nil }
            data.append(byte)
            i = next
        }
        self = data
    }
}
