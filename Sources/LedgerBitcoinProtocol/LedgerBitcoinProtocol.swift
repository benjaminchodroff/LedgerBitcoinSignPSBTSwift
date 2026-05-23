// Native Swift implementation of LedgerHQ's app-bitcoin-new
// SIGN_PSBT v2 protocol. Protocol summary:
//
//   1. Convert input PSBT v0 (BIP-174) bytes to PSBT v2 (BIP-370).
//   2. Merkleize the global section + each input + each output map.
//   3. Build a wallet-policy serialization (BIP-84 single-sig today)
//      and hash it to derive the canonical walletId.
//   4. Send SIGN_PSBT APDU with:
//        global_map_commitment(65 typical)
//        || varint(n_inputs) || inputs_root(32)
//        || varint(n_outputs) || outputs_root(32)
//        || wallet_id(32) || wallet_hmac(32)
//   5. Loop on the device's client-command interrupts (SW=0xE000):
//        GET_PREIMAGE(0x40), GET_MERKLE_LEAF_PROOF(0x41),
//        GET_MERKLE_LEAF_INDEX(0x42), GET_MORE_ELEMENTS(0xa0),
//        YIELD(0x10).
//      Reply with CONTINUE APDUs (CLA=0xF8 INS=0x01).
//      YIELD payloads carry per-input partial signatures.
//   6. Final SW=0x9000 ends the flow; the host re-encodes the PSBT
//      back to v0 with the collected partial signatures merged.
//
// Reference implementations consulted:
//   - LedgerHQ/app-bitcoin-new (firmware, src/handler/sign_psbt/)
//   - LedgerHQ/app-bitcoin-new/bitcoin_client_js (JavaScript client)
//   - LedgerHQ/app-bitcoin-new/bitcoin_client (Python client)
//   - LedgerHQ/app-bitcoin-new/doc/{wallet,merkle,protocol}.md

import CryptoKit
import Foundation

/// Protocol-layer namespace. Owns the SIGN_PSBT state machine, PSBT
/// conversion, wallet-policy serialization, and client-command
/// handlers. Pair with any transport (CoreBluetooth, USB-HID, mock)
/// to drive a real Ledger Bitcoin app.
public enum LedgerBitcoinSignPSBT {

    /// Errors emitted by the protocol layer. Transport-level errors
    /// (BLE disconnects, timeouts) are wrapped into `.transport`.
    public enum Error: Swift.Error, LocalizedError {
        case invalidPSBT(String)
        case unsupportedTransaction(String)
        case deviceRejected(UInt16, String)
        case transport(String)
        case protocolError(String)

        public var errorDescription: String? {
            switch self {
            case .invalidPSBT(let m):            return "PSBT couldn't be parsed for Ledger: \(m)"
            case .unsupportedTransaction(let m): return "This transaction shape isn't supported on Ledger yet: \(m)"
            case .deviceRejected(let sw, let m): return "Ledger rejected (0x\(String(sw, radix: 16, uppercase: true))): \(m)"
            case .transport(let m):              return "Ledger transport error: \(m)"
            case .protocolError(let m):          return "Ledger protocol error: \(m)"
            }
        }
    }

    // MARK: -- PSBT v0 → v2 converter (unchanged byte plumbing)

    /// Decode a base64 PSBT v0 (BIP-174) and convert it to v2
    /// (BIP-370) plus the parsed structure the SIGN_PSBT command
    /// needs to merkleize.
    public static func convertV0ToV2(base64: String) throws -> ConvertedPSBT {
        guard let raw = Data(base64Encoded: base64) else {
            throw Error.invalidPSBT("base64 decode failed")
        }
        return try convertV0ToV2(raw: raw)
    }

    /// Parsed PSBT structure produced by v0→v2 conversion. Carries
    /// both the serialized v2 bytes and the per-section key/value
    /// pairs so the SIGN_PSBT command can merkleize each map.
    public struct ConvertedPSBT {
        public let v2Bytes: Data
        public let globalKVs: [(key: Data, value: Data)]
        public let inputKVs: [[(key: Data, value: Data)]]
        public let outputKVs: [[(key: Data, value: Data)]]
        public let txVersion: UInt32
        public let locktime: UInt32
        public let inputs: [TxInput]
        public let outputs: [TxOutput]
    }

    public struct TxInput {
        public let prevTxid: Data
        public let prevVout: UInt32
        public let sequence: UInt32
    }
    public struct TxOutput {
        public let value: UInt64
        public let script: Data
    }

    /// Lower-level entry point taking raw PSBT bytes instead of
    /// base64. Useful when the PSBT comes from a binary source.
    public static func convertV0ToV2(raw: Data) throws -> ConvertedPSBT {
        var reader = ByteReader(raw)
        let magic = try reader.read(5)
        guard magic == Data([0x70, 0x73, 0x62, 0x74, 0xff]) else {
            throw Error.invalidPSBT("missing PSBT magic")
        }

        // Globals
        var globalKVs: [(Data, Data)] = []
        var unsignedTx: Data?
        while true {
            let kl = try reader.readCompactSize()
            if kl == 0 { break }
            let key = try reader.read(Int(kl))
            let vl = try reader.readCompactSize()
            let value = try reader.read(Int(vl))
            if key.first == 0x00 { unsignedTx = value } else { globalKVs.append((key, value)) }
        }
        guard let txBytes = unsignedTx else {
            throw Error.invalidPSBT("v0 PSBT missing global unsigned tx")
        }
        let parsedTx = try parseUnsignedTx(txBytes)

        var inputKVs: [[(Data, Data)]] = []
        for _ in 0..<parsedTx.inputs.count {
            var kvs: [(Data, Data)] = []
            while true {
                let kl = try reader.readCompactSize()
                if kl == 0 { break }
                let key = try reader.read(Int(kl))
                let vl = try reader.readCompactSize()
                let value = try reader.read(Int(vl))
                kvs.append((key, value))
            }
            inputKVs.append(kvs)
        }

        var outputKVs: [[(Data, Data)]] = []
        for _ in 0..<parsedTx.outputs.count {
            var kvs: [(Data, Data)] = []
            while true {
                let kl = try reader.readCompactSize()
                if kl == 0 { break }
                let key = try reader.read(Int(kl))
                let vl = try reader.readCompactSize()
                let value = try reader.read(Int(vl))
                kvs.append((key, value))
            }
            outputKVs.append(kvs)
        }

        // Build v2-augmented per-section keymaps with the fields v0
        // doesn't have but v2 requires.
        var v2Globals = globalKVs
        v2Globals.append((Data([0x02]), uint32LE(parsedTx.version)))
        v2Globals.append((Data([0x03]), uint32LE(parsedTx.locktime)))
        v2Globals.append((Data([0x04]), compactSize(UInt64(parsedTx.inputs.count))))
        v2Globals.append((Data([0x05]), compactSize(UInt64(parsedTx.outputs.count))))
        v2Globals.append((Data([0xfb]), uint32LE(2)))

        var v2Inputs = inputKVs
        for i in 0..<parsedTx.inputs.count {
            v2Inputs[i].append((Data([0x0e]), parsedTx.inputs[i].prevTxid))
            v2Inputs[i].append((Data([0x0f]), uint32LE(parsedTx.inputs[i].prevVout)))
            v2Inputs[i].append((Data([0x10]), uint32LE(parsedTx.inputs[i].sequence)))
        }

        var v2Outputs = outputKVs
        for j in 0..<parsedTx.outputs.count {
            v2Outputs[j].append((Data([0x03]), uint64LE(parsedTx.outputs[j].value)))
            v2Outputs[j].append((Data([0x04]), parsedTx.outputs[j].script))
        }

        // Re-emit v2 byte form
        var out = Data()
        out.append(contentsOf: [0x70, 0x73, 0x62, 0x74, 0xff])
        appendKeymap(&out, kvs: v2Globals)
        for kvs in v2Inputs { appendKeymap(&out, kvs: kvs) }
        for kvs in v2Outputs { appendKeymap(&out, kvs: kvs) }

        return ConvertedPSBT(
            v2Bytes: out,
            globalKVs: v2Globals,
            inputKVs: v2Inputs,
            outputKVs: v2Outputs,
            txVersion: parsedTx.version,
            locktime: parsedTx.locktime,
            inputs: parsedTx.inputs,
            outputs: parsedTx.outputs
        )
    }

    // MARK: -- Merkle primitives
    //
    // Ledger Merkle: leaves are hashed as sha256(0x00 || data), inner
    // nodes as sha256(0x01 || left || right). Split rule: largest
    // power of 2 STRICTLY LESS than n. Left/right NOT sorted —
    // insertion order preserved.

    static func sha256(_ data: Data) -> Data {
        Data(CryptoKit.SHA256.hash(data: data))
    }

    static func leafHash(_ leaf: Data) -> Data {
        var b = Data([0x00])
        b.append(leaf)
        return sha256(b)
    }

    static func nodeHash(_ left: Data, _ right: Data) -> Data {
        var b = Data([0x01])
        b.append(left)
        b.append(right)
        return sha256(b)
    }

    static func merkleRoot(leaves: [Data]) -> Data {
        if leaves.isEmpty { return Data(repeating: 0, count: 32) }
        return merkleRoot(hashes: leaves.map { leafHash($0) })
    }

    static func merkleRoot(hashes: [Data]) -> Data {
        if hashes.count == 0 { return Data(repeating: 0, count: 32) }
        if hashes.count == 1 { return hashes[0] }
        let k = largestPowerOfTwoLessThan(hashes.count)
        let left = merkleRoot(hashes: Array(hashes[0..<k]))
        let right = merkleRoot(hashes: Array(hashes[k..<hashes.count]))
        return nodeHash(left, right)
    }

    /// Path of sibling hashes from LEAF UP TO ROOT for the leaf at
    /// `index`. Ledger's verifier processes the proof bottom-up:
    /// start with the leaf hash, fold in proof[0] (leaf's sibling),
    /// then proof[1] (sibling of the resulting parent), etc., and
    /// the final result should equal the claimed root.
    ///
    /// Our recursive descent naturally produces root-down ordering,
    /// so we reverse before returning.
    static func merkleProof(leaves: [Data], index: Int) -> [Data] {
        var path: [Data] = []
        let hashes = leaves.map { leafHash($0) }
        buildProof(hashes: hashes, index: index, path: &path)
        return path.reversed()
    }

    private static func buildProof(hashes: [Data], index: Int, path: inout [Data]) {
        if hashes.count <= 1 { return }
        let k = largestPowerOfTwoLessThan(hashes.count)
        if index < k {
            let rightRoot = merkleRoot(hashes: Array(hashes[k..<hashes.count]))
            path.append(rightRoot)
            buildProof(hashes: Array(hashes[0..<k]), index: index, path: &path)
        } else {
            let leftRoot = merkleRoot(hashes: Array(hashes[0..<k]))
            path.append(leftRoot)
            buildProof(hashes: Array(hashes[k..<hashes.count]), index: index - k, path: &path)
        }
    }

    private static func largestPowerOfTwoLessThan(_ n: Int) -> Int {
        var k = 1
        while k * 2 < n { k *= 2 }
        return k
    }

    // MARK: -- Merkleized map / vector

    /// A merkleized map per Ledger spec. Keys are sorted lex; the
    /// commitment is varint(n) || keysRoot(32) || valuesRoot(32).
    struct MerkleMap {
        let keys: [Data]
        let values: [Data]
        var commitment: Data {
            var d = compactSize(UInt64(keys.count))
            d.append(merkleRoot(leaves: keys))
            d.append(merkleRoot(leaves: values))
            return d
        }

        init(pairs: [(key: Data, value: Data)]) {
            let sorted = pairs.sorted { Self.lex($0.key, $1.key) }
            self.keys = sorted.map { $0.key }
            self.values = sorted.map { $0.value }
        }

        private static func lex(_ a: Data, _ b: Data) -> Bool {
            let count = Swift.min(a.count, b.count)
            for i in 0..<count {
                let ai = a[a.startIndex + i]
                let bi = b[b.startIndex + i]
                if ai < bi { return true }
                if ai > bi { return false }
            }
            return a.count < b.count
        }
    }

    // MARK: -- Wallet policy
    //
    // BIP84 default policy. The wallet ID is hashed from:
    //   1B(name_length) || name || 1B(template_length) || template ||
    //   keys_merkle_root
    // For default policies, name="" and keys = ["[fingerprint/84'/<coin>'/<account>']xpub..."].
    //
    // Hardened-marker note: descriptors accept both `'` and `h`
    // interchangeably for hardened, but the walletId hash is over
    // an exact byte string. app-bitcoin-new's canonical form uses
    // `'` (apostrophe). Using `h` produces a different hash, the
    // device doesn't recognise the policy as a default, falls into
    // HMAC-verification path, sees zero HMAC, and (on newer
    // firmware) silently hangs rather than returning a clean SW.

    /// Materials for a wallet policy. The device hashes the
    /// serialization to derive the walletId, then later asks for
    /// the preimage of walletId via GET_PREIMAGE, plus the
    /// per-key leaves for keysRoot, plus the preimage of the
    /// template hash that's embedded in the serialization. So we
    /// return everything the preimage store needs to satisfy
    /// those questions.
    public struct WalletPolicyMaterial {
        /// 32-byte canonical walletId, i.e. `sha256(serialization)`.
        public let id: Data
        /// Direct preimage of `id`. The device asks for this with
        /// GET_PREIMAGE at the start of SIGN_PSBT.
        public let serialization: Data
        /// Raw template string bytes. The device asks for this with
        /// GET_PREIMAGE in response to the `sha256(template)` field
        /// embedded in `serialization`.
        public let templateBytes: Data
        /// Each key descriptor string as a Merkle leaf preimage. The
        /// device asks for these via GET_MERKLE_LEAF_PROOF /
        /// GET_PREIMAGE while validating signing keys.
        public let keyOrigins: [Data]
    }

    /// Build the wallet-policy ID + preimage material for a
    /// single-sig BIP84 watch-only wallet. Matches the reference
    /// `WalletPolicy.serialize()` at LedgerHQ/app-bitcoin-new
    /// `bitcoin_client_js/src/lib/policy.ts`:
    ///   u8(version=2)
    ///   varInt(name_length) || name
    ///   varInt(template_length) || sha256(template)
    ///   varInt(keys_count) || keys_merkle_root(32)
    /// walletId = sha256 of the above.
    ///
    /// Note: the template is HASHED before inclusion (32 bytes),
    /// not embedded raw. The template_length varInt still encodes
    /// the ORIGINAL string length (so the device can reconstruct
    /// the canonical form), but only the hash goes into the buf.
    /// Build the canonical BIP-84 single-sig watch-only wallet
    /// policy material (template `wpkh(@0/**)`, one key origin).
    ///
    /// - Parameters:
    ///   - fingerprintHex: 8-char lowercase hex of the master
    ///     pubkey fingerprint (e.g. `f5acc2fd`).
    ///   - accountXpub: BIP-32 extended public key for the account
    ///     (mainnet xpub or testnet tpub).
    ///   - coinType: BIP-44 coin type. 0 for mainnet, 1 for testnet.
    ///   - account: BIP-44 account index (typically 0).
    public static func defaultBIP84WalletPolicy(
        fingerprintHex: String,
        accountXpub: String,
        coinType: UInt32,
        account: UInt32
    ) -> WalletPolicyMaterial {
        let template = "wpkh(@0/**)"
        let templateBytes = Data(template.utf8)
        // Canonical hardened marker is `'` per the reference tests
        // at app-bitcoin-new/bitcoin_client/tests/test_sign_psbt_legacyapp.py:
        //   "[f5acc2fd/84'/1'/0']tpubDCtKf..."
        let keyOrigin = "[\(fingerprintHex)/84'/\(coinType)'/\(account)']\(accountXpub)"
        let keyOriginData = Data(keyOrigin.utf8)
        let keysRoot = merkleRoot(leaves: [keyOriginData])

        var buf = Data()
        buf.append(UInt8(0x02))                                  // version V2
        buf.append(compactSize(UInt64(0)))                       // name varSlice: len=0
        // (empty name bytes)
        buf.append(compactSize(UInt64(templateBytes.count)))     // template_len varint
        buf.append(sha256(templateBytes))                        // sha256 of template (32 B)
        buf.append(compactSize(UInt64(1)))                       // keys_count varint
        buf.append(keysRoot)                                     // keys_merkle_root
        let id = sha256(buf)
        return WalletPolicyMaterial(
            id: id, serialization: buf,
            templateBytes: templateBytes, keyOrigins: [keyOriginData]
        )
    }

    /// Back-compat shim: callers that only need the 32-byte id.
    static func defaultBIP84WalletPolicyId(
        fingerprintHex: String,
        accountXpub: String,
        coinType: UInt32,
        account: UInt32
    ) -> Data {
        return defaultBIP84WalletPolicy(
            fingerprintHex: fingerprintHex,
            accountXpub: accountXpub,
            coinType: coinType,
            account: account
        ).id
    }

    // MARK: -- Merge YIELDed partial sigs back into the v0 PSBT

    /// Merge the device's yielded partial signatures into the
    /// original v0 PSBT base64. Output is a new v0 PSBT base64
    /// with `PSBT_IN_PARTIAL_SIG` entries appended to each signed
    /// input, ready for a finalizer (BDK, libwally, Bitcoin Core,
    /// etc.) to extract the signed transaction.
    public static func injectPartialSigs(intoV0Base64 b64: String, yields: [YieldRecord]) throws -> String {
        guard let raw = Data(base64Encoded: b64) else {
            throw Error.invalidPSBT("base64 decode failed for merge")
        }
        var reader = ByteReader(raw)
        let magic = try reader.read(5)
        guard magic == Data([0x70, 0x73, 0x62, 0x74, 0xff]) else {
            throw Error.invalidPSBT("missing magic in merge")
        }

        var globalKVs: [(Data, Data)] = []
        var unsignedTx: Data?
        while true {
            let kl = try reader.readCompactSize()
            if kl == 0 { break }
            let key = try reader.read(Int(kl))
            let vl = try reader.readCompactSize()
            let value = try reader.read(Int(vl))
            if key.first == 0x00 { unsignedTx = value } else { globalKVs.append((key, value)) }
        }
        guard let txBytes = unsignedTx else {
            throw Error.invalidPSBT("merge: no unsigned tx in globals")
        }
        let parsed = try parseUnsignedTx(txBytes)
        var inputKVs: [[(Data, Data)]] = []
        for _ in 0..<parsed.inputs.count {
            var kvs: [(Data, Data)] = []
            while true {
                let kl = try reader.readCompactSize()
                if kl == 0 { break }
                let key = try reader.read(Int(kl))
                let vl = try reader.readCompactSize()
                let value = try reader.read(Int(vl))
                kvs.append((key, value))
            }
            inputKVs.append(kvs)
        }
        var outputKVs: [[(Data, Data)]] = []
        for _ in 0..<parsed.outputs.count {
            var kvs: [(Data, Data)] = []
            while true {
                let kl = try reader.readCompactSize()
                if kl == 0 { break }
                let key = try reader.read(Int(kl))
                let vl = try reader.readCompactSize()
                let value = try reader.read(Int(vl))
                kvs.append((key, value))
            }
            outputKVs.append(kvs)
        }

        // Inject partial signatures. PSBT_IN_PARTIAL_SIG key is
        // 0x02 || pubkey (33 bytes for compressed). Value is the
        // DER signature + sighash byte. Ledger's YIELD typically
        // already includes the sighash byte.
        for y in yields {
            guard y.inputIndex < inputKVs.count else {
                throw Error.protocolError("YIELD input index \(y.inputIndex) out of range")
            }
            var key = Data([0x02])
            key.append(y.pubkey)
            inputKVs[y.inputIndex].append((key, y.signature))
        }

        // Re-emit v0 with the original unsigned-tx global preserved.
        var out = Data()
        out.append(contentsOf: [0x70, 0x73, 0x62, 0x74, 0xff])
        var newGlobals: [(Data, Data)] = [(Data([0x00]), txBytes)]
        newGlobals.append(contentsOf: globalKVs)
        appendKeymap(&out, kvs: newGlobals)
        for kvs in inputKVs { appendKeymap(&out, kvs: kvs) }
        for kvs in outputKVs { appendKeymap(&out, kvs: kvs) }
        return out.base64EncodedString()
    }

    // MARK: -- byte plumbing

    static func compactSize(_ n: UInt64) -> Data {
        if n < 0xfd { return Data([UInt8(n)]) }
        else if n <= 0xffff {
            var d = Data([0xfd])
            d.append(uint16LE(UInt16(n)))
            return d
        } else if n <= 0xffff_ffff {
            var d = Data([0xfe])
            d.append(uint32LE(UInt32(n)))
            return d
        } else {
            var d = Data([0xff])
            d.append(uint64LE(n))
            return d
        }
    }

    static func uint16LE(_ n: UInt16) -> Data {
        var v = n.littleEndian; return Data(bytes: &v, count: 2)
    }
    static func uint32LE(_ n: UInt32) -> Data {
        var v = n.littleEndian; return Data(bytes: &v, count: 4)
    }
    static func uint64LE(_ n: UInt64) -> Data {
        var v = n.littleEndian; return Data(bytes: &v, count: 8)
    }

    private static func appendKeymap(_ out: inout Data, kvs: [(key: Data, value: Data)]) {
        for (k, v) in kvs {
            out.append(compactSize(UInt64(k.count)))
            out.append(k)
            out.append(compactSize(UInt64(v.count)))
            out.append(v)
        }
        out.append(0x00)
    }

    // MARK: -- Inner unsigned-tx parser (for v0→v2)

    private struct ParsedTx {
        let version: UInt32
        let inputs: [TxInput]
        let outputs: [TxOutput]
        let locktime: UInt32
    }
    private static func parseUnsignedTx(_ raw: Data) throws -> ParsedTx {
        var r = ByteReader(raw)
        let version: UInt32 = try r.readUInt32LE()
        let peek = try r.peek(2)
        if peek == Data([0x00, 0x01]) {
            throw Error.invalidPSBT("v0 unsigned tx has segwit marker (BIP-174 disallows)")
        }
        let inCount = try r.readCompactSize()
        var ins: [TxInput] = []
        for _ in 0..<inCount {
            let txid = try r.read(32)
            let vout: UInt32 = try r.readUInt32LE()
            let scriptLen = try r.readCompactSize()
            _ = try r.read(Int(scriptLen))   // discard scriptSig (empty for unsigned)
            let seq: UInt32 = try r.readUInt32LE()
            ins.append(TxInput(prevTxid: txid, prevVout: vout, sequence: seq))
        }
        let outCount = try r.readCompactSize()
        var outs: [TxOutput] = []
        for _ in 0..<outCount {
            let value: UInt64 = try r.readUInt64LE()
            let scriptLen = try r.readCompactSize()
            let script = try r.read(Int(scriptLen))
            outs.append(TxOutput(value: value, script: script))
        }
        let locktime: UInt32 = try r.readUInt32LE()
        return ParsedTx(version: version, inputs: ins, outputs: outs, locktime: locktime)
    }

    // MARK: -- Sign command preparation

    /// Build the SIGN_PSBT command body AND the in-memory state the
    /// host-side CCMD loop needs to answer the device's questions.
    public struct SignPrep {
        /// APDU command body to send to the device with CLA=0xE1
        /// INS=0x04 P1=0x00 P2=0x01 (protocol version 1).
        public let commandBody: Data
        /// Preimage / Merkle-tree store consulted by `handleCommand`
        /// for the duration of the CCMD loop.
        public let context: PreimageContext
    }

    /// Build the SIGN_PSBT command body and the host-side state the
    /// CCMD loop needs to answer the device's questions.
    ///
    /// - Parameters:
    ///   - psbt: PSBT v0→v2 conversion result.
    ///   - walletPolicy: wallet policy material (canonical id +
    ///     preimages).
    ///   - walletHmac: 32 bytes of zeros for default policies. For
    ///     user-registered policies, the HMAC returned by
    ///     `register_wallet`.
    public static func prepareSignPSBT(
        psbt: ConvertedPSBT,
        walletPolicy: WalletPolicyMaterial,
        walletHmac: Data
    ) -> SignPrep {
        let globalMap = MerkleMap(pairs: psbt.globalKVs)
        let inputMaps = psbt.inputKVs.map { MerkleMap(pairs: $0) }
        let outputMaps = psbt.outputKVs.map { MerkleMap(pairs: $0) }

        // The inputs/outputs "root" is a Merkle root over the leaf
        // hashes of each section's commitment bytes.
        let inputCommitments = inputMaps.map { $0.commitment }
        let outputCommitments = outputMaps.map { $0.commitment }
        let inputsRoot = merkleRoot(leaves: inputCommitments)
        let outputsRoot = merkleRoot(leaves: outputCommitments)

        var body = Data()
        body.append(globalMap.commitment)                  // 65 bytes typically
        body.append(compactSize(UInt64(inputMaps.count)))
        body.append(inputsRoot)                            // 32 bytes
        body.append(compactSize(UInt64(outputMaps.count)))
        body.append(outputsRoot)                           // 32 bytes
        body.append(walletPolicy.id)
        body.append(walletHmac)

        // Populate the preimage / tree store so we can answer CCMDs.
        let ctx = PreimageContext()
        // walletId: direct sha256 of the serialization (NOT a Merkle
        // leaf hash). The device will ask for its preimage when
        // validating the wallet-policy after the global-map walk.
        ctx.preimages[walletPolicy.id] = walletPolicy.serialization
        // Template bytes: their sha256 is embedded in the wallet
        // policy serialization itself, and the device asks for
        // that preimage right after the walletId preimage so it
        // can reconstruct the original template string.
        ctx.preimages[sha256(walletPolicy.templateBytes)] = walletPolicy.templateBytes
        // Each key origin string in the policy becomes a Merkle leaf
        // in the wallet-policy's keys tree. Add them so the device
        // can resolve leaf hashes back to bytes. We register the
        // leaf-prefixed preimage (0x00||keyOrigin) which is what
        // hashes to the leaf hash.
        for keyOrigin in walletPolicy.keyOrigins {
            ctx.addLeafBytes(keyOrigin)
        }
        // And register the keys-root tree so GET_MERKLE_LEAF_PROOF
        // calls for the wallet-policy keys can be answered.
        ctx.trees[merkleRoot(leaves: walletPolicy.keyOrigins)] = walletPolicy.keyOrigins

        ctx.addMap(globalMap)
        for m in inputMaps { ctx.addMap(m) }
        for m in outputMaps { ctx.addMap(m) }
        // Also register the vectors of per-section commitments so
        // the device can ask for a specific input/output by index.
        ctx.addVector(elements: inputCommitments)
        ctx.addVector(elements: outputCommitments)
        return SignPrep(commandBody: body, context: ctx)
    }

    /// In-memory state the CCMD handlers consult: a hash → preimage
    /// map plus root → leaf-list map for proof construction PLUS a
    /// streaming queue for GET_MORE_ELEMENTS chunks.
    ///
    /// The queue holds leftover bytes when a single GET_PREIMAGE or
    /// GET_MERKLE_LEAF_PROOF response doesn't fit in 255 bytes. The
    /// device drains the queue via GET_MORE_ELEMENTS (0xA0) before
    /// sending a different command. All elements in the queue at any
    /// given time have the same byte length (the device asserts
    /// this).
    public final class PreimageContext {
        public init() {}
        var preimages: [Data: Data] = [:]   // SHA256(...) → preimage
        var trees: [Data: [Data]] = [:]     // merkle_root → leaf list
        var queue: [Data] = []              // pending elements for GET_MORE_ELEMENTS

        func addLeafBytes(_ leaf: Data) {
            // The device asks for the preimage of a HASH. For a
            // Merkle leaf hash `sha256(0x00 || data)`, the actual
            // preimage is `0x00 || data`, not just `data`. Store
            // the full preimage so GET_PREIMAGE returns the bytes
            // that ACTUALLY hash to the requested digest.
            var pre = Data([0x00])
            pre.append(leaf)
            preimages[leafHash(leaf)] = pre
        }
        func addMap(_ m: MerkleMap) {
            for k in m.keys { addLeafBytes(k) }
            for v in m.values { addLeafBytes(v) }
            let kroot = merkleRoot(leaves: m.keys)
            let vroot = merkleRoot(leaves: m.values)
            trees[kroot] = m.keys
            trees[vroot] = m.values
        }
        func addVector(elements: [Data]) {
            for e in elements { addLeafBytes(e) }
            trees[merkleRoot(leaves: elements)] = elements
        }
    }

    // MARK: -- CCMD response builder
    //
    // Client command codes (from app-bitcoin-new/src/handler/lib/
    // client_commands.h):
    //   0x10 YIELD                  device emits per-input signature
    //   0x40 GET_PREIMAGE           host returns full preimage of hash
    //   0x41 GET_MERKLE_LEAF_PROOF  host returns leaf hash + path
    //   0x42 GET_MERKLE_LEAF_INDEX  host returns index of leaf in tree
    //   0xa0 GET_MORE_ELEMENTS      host streams more bytes of last response

    /// Returned by `handleCommand`. Tells the caller what to do next.
    public enum CommandResult {
        /// Build a CONTINUE APDU (CLA=0xF8 INS=0x01 P2=0x01) with
        /// this payload and send it back to the device.
        case respond(Data)
        /// Collect this partial signature and reply with an empty
        /// CONTINUE APDU. The device will keep going.
        case yield(YieldRecord)
        /// We received a client-command code we don't understand.
        /// Either firmware newer than this client supports, or a
        /// protocol violation. Abort the loop and surface the error.
        case unsupported(UInt8)
    }

    /// One partial signature yielded by the device. Use
    /// `injectPartialSigs` to merge a `[YieldRecord]` collection
    /// back into the original v0 PSBT.
    public struct YieldRecord {
        /// Index of the PSBT input this signature signs.
        public let inputIndex: Int
        /// Compressed secp256k1 pubkey (33 bytes) that produced
        /// the signature. Available with protocol_version >= 1.
        public let pubkey: Data
        /// DER-encoded ECDSA signature with sighash byte appended
        /// (ECDSA) or 64-byte Schnorr signature with optional
        /// sighash byte (Taproot).
        public let signature: Data

        public init(inputIndex: Int, pubkey: Data, signature: Data) {
            self.inputIndex = inputIndex
            self.pubkey = pubkey
            self.signature = signature
        }
    }

    /// Parse one CCMD response payload (the bytes that came back
    /// with SW=0xE000) and produce the CONTINUE response body.
    public static func handleCommand(_ resp: Data, ctx: PreimageContext) throws -> CommandResult {
        guard let cmd = resp.first else {
            throw Error.protocolError("empty CCMD payload")
        }
        var r = ByteReader(Data(resp.dropFirst()))

        switch cmd {
        case 0x40: // GET_PREIMAGE
            // Layout: 1 byte hash_id (0 = sha256) || 32 byte hash
            _ = try r.read(1)
            let hash = try r.read(32)
            guard let preimage = ctx.preimages[hash] else {
                throw Error.protocolError("no preimage for hash \(hash.hexShort)")
            }
            // Response: varint(total) || u8(chunk_len) || chunk_bytes
            // Per the JS reference: max_payload = 255 - varint.len - 1
            // Leftover bytes get pushed onto the queue as single-byte
            // elements; the device drains them via GET_MORE_ELEMENTS.
            let totalLenVarint = compactSize(UInt64(preimage.count))
            let maxPayload = 255 - totalLenVarint.count - 1
            let chunkLen = Swift.min(maxPayload, preimage.count)
            if chunkLen < preimage.count {
                // Push remaining bytes onto queue one byte at a time
                // (matching the JS reference's behavior).
                ctx.queue.removeAll()
                for i in chunkLen..<preimage.count {
                    ctx.queue.append(preimage.subdata(in: i..<(i + 1)))
                }
            }
            var out = Data()
            out.append(totalLenVarint)
            out.append(UInt8(chunkLen))
            out.append(preimage.prefix(chunkLen))
            return .respond(out)

        case 0x41: // GET_MERKLE_LEAF_PROOF
            // Layout: 32 byte root || varint(tree_size) || varint(leaf_index)
            let root = try r.read(32)
            _ = try r.readCompactSize() // tree_size (we ignore; we already know)
            let index = Int(try r.readCompactSize())
            guard let leaves = ctx.trees[root] else {
                throw Error.protocolError("no tree for root \(root.hexShort)")
            }
            guard index < leaves.count else {
                throw Error.protocolError("leaf index \(index) out of range \(leaves.count)")
            }
            let leafHashBytes = leafHash(leaves[index])
            let path = merkleProof(leaves: leaves, index: index)
            // Per JS reference:
            //   n_response_elements = min((255 - 32 - 1 - 1) / 32, proof.length)
            //                       = min(6, proof.length)
            // Leftover proof elements go to queue as 32-byte chunks.
            let maxInline = (255 - 32 - 1 - 1) / 32
            let nInline = Swift.min(maxInline, path.count)
            if nInline < path.count {
                ctx.queue.removeAll()
                for i in nInline..<path.count {
                    ctx.queue.append(path[i])
                }
            }
            var out = Data()
            out.append(leafHashBytes)                  // 32 B leaf hash
            out.append(UInt8(path.count))              // u8 total proof length
            out.append(UInt8(nInline))                 // u8 chunk length
            for step in path.prefix(nInline) { out.append(step) }
            return .respond(out)

        case 0x42: // GET_MERKLE_LEAF_INDEX
            // Layout: 32 byte root || 32 byte leaf_hash
            let root = try r.read(32)
            let targetLeafHash = try r.read(32)
            guard let leaves = ctx.trees[root] else {
                throw Error.protocolError("no tree for root \(root.hexShort)")
            }
            var foundIndex: Int = 0
            var found: UInt8 = 0
            for (i, leaf) in leaves.enumerated() where leafHash(leaf) == targetLeafHash {
                foundIndex = i
                found = 1
                break
            }
            // Response: 1 byte found_flag || varint(index)
            var out = Data()
            out.append(found)
            out.append(compactSize(UInt64(foundIndex)))
            return .respond(out)

        case 0xa0: // GET_MORE_ELEMENTS
            // Layout: (request body is empty — just the 0xA0 code)
            // Response: u8(n_returned) || u8(element_len) || elements*
            // Per JS reference: max_elements = floor(253 / element_len)
            guard !ctx.queue.isEmpty else {
                throw Error.protocolError("GET_MORE_ELEMENTS with empty queue")
            }
            let elementLen = ctx.queue[0].count
            // Sanity check: all elements should have the same length.
            for element in ctx.queue {
                guard element.count == elementLen else {
                    throw Error.protocolError("GET_MORE_ELEMENTS queue has mixed element lengths")
                }
            }
            let maxElements = elementLen == 0 ? 0 : (253 / elementLen)
            let nReturned = Swift.min(maxElements, ctx.queue.count)
            let returned = Array(ctx.queue.prefix(nReturned))
            ctx.queue.removeFirst(nReturned)
            var out = Data()
            out.append(UInt8(nReturned))
            out.append(UInt8(elementLen))
            for element in returned { out.append(element) }
            return .respond(out)

        case 0x10: // YIELD
            // Layout from app-bitcoin-new src/handler/sign_psbt/sign_input.c
            // yield_signature() with protocol_version >= 1 (we send P2=1):
            //   varint(input_index) ||
            //   u8(augm_pubkey_len) || pubkey [|| tapleaf_hash(32) for tapscript] ||
            //   raw signature bytes (DER + sighash byte for ECDSA;
            //                        64 + optional sighash byte for Schnorr)
            let inputIdx = Int(try r.readCompactSize())
            let augmPubkeyLen = Int(try r.read(1).first ?? 0)
            let pubkey = try r.read(augmPubkeyLen)
            let sig = try r.read(r.data.count - r.offset)
            return .yield(YieldRecord(inputIndex: inputIdx, pubkey: pubkey, signature: sig))

        default:
            return .unsupported(cmd)
        }
    }
}

// MARK: -- byte reader

private struct ByteReader {
    let data: Data
    var offset: Int = 0
    init(_ d: Data) { self.data = d }

    mutating func read(_ n: Int) throws -> Data {
        guard offset + n <= data.count else {
            throw LedgerBitcoinSignPSBT.Error.invalidPSBT("truncated at offset \(offset), wanted \(n) bytes, have \(data.count - offset)")
        }
        let slice = data[data.startIndex + offset ..< data.startIndex + offset + n]
        offset += n
        return Data(slice)
    }
    mutating func peek(_ n: Int) throws -> Data {
        guard offset + n <= data.count else { return Data() }
        return Data(data[data.startIndex + offset ..< data.startIndex + offset + n])
    }
    mutating func readCompactSize() throws -> UInt64 {
        let first = try read(1).first!
        switch first {
        case 0x00..<0xfd: return UInt64(first)
        case 0xfd:        return UInt64(try readUInt16LE())
        case 0xfe:        return UInt64(try readUInt32LE())
        case 0xff:        return try readUInt64LE()
        default:          throw LedgerBitcoinSignPSBT.Error.invalidPSBT("impossible varint")
        }
    }
    mutating func readUInt16LE() throws -> UInt16 {
        let d = try read(2)
        return d.withUnsafeBytes { $0.load(as: UInt16.self).littleEndian }
    }
    mutating func readUInt32LE() throws -> UInt32 {
        let d = try read(4)
        return d.withUnsafeBytes { $0.load(as: UInt32.self).littleEndian }
    }
    mutating func readUInt64LE() throws -> UInt64 {
        let d = try read(8)
        return d.withUnsafeBytes { $0.load(as: UInt64.self).littleEndian }
    }
}

private extension Data {
    var hexShort: String { prefix(8).map { String(format: "%02x", $0) }.joined() + "…" }
}
