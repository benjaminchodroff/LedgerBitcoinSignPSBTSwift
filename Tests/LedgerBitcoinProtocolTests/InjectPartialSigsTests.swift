import XCTest
@testable import LedgerBitcoinProtocol

/// Tests for the YIELD-merge step. We construct a minimal v0 PSBT
/// in-memory, manufacture a synthetic YIELD with a fake-but-valid
/// (pubkey, signature) pair, and verify the merge appends a
/// PSBT_IN_PARTIAL_SIG entry.
///
/// Building a fully valid signing-ready PSBT requires real BIP-32
/// derivation paths and a witness UTXO; we deliberately stay
/// minimal here and let the SIGN_PSBT integration test (the macOS
/// CLI example) exercise the realistic shape.
final class InjectPartialSigsTests: XCTestCase {

    /// A hand-crafted minimal v0 PSBT base64:
    ///   - magic 70 73 62 74 ff
    ///   - 1 global KV: 0x00 (unsigned tx) → 30-byte fake tx with 1 in 1 out
    ///   - global terminator 0x00
    ///   - 1 input map: just terminator 0x00
    ///   - 1 output map: just terminator 0x00
    /// The "unsigned tx" parses as 1-input 1-output Bitcoin tx.
    private static let minimalPSBT: String = {
        var d = Data([0x70, 0x73, 0x62, 0x74, 0xff])  // magic
        // global KV: key = 0x00 (unsigned tx)
        d.append(UInt8(0x01))  // key length
        d.append(UInt8(0x00))  // key bytes
        // value: tx
        // version (4 LE)
        var tx = Data([0x02, 0x00, 0x00, 0x00])
        // input count varint
        tx.append(UInt8(0x01))
        // prev txid (32 zero bytes)
        tx.append(Data(repeating: 0, count: 32))
        // prev vout (4 LE)
        tx.append(Data([0x00, 0x00, 0x00, 0x00]))
        // scriptSig length (empty)
        tx.append(UInt8(0x00))
        // sequence (4 LE)
        tx.append(Data([0xff, 0xff, 0xff, 0xfd]))
        // output count varint
        tx.append(UInt8(0x01))
        // amount (8 LE) = 1000
        tx.append(Data([0xe8, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]))
        // scriptPubKey length + bytes (p2wpkh-shaped: 22 bytes)
        tx.append(UInt8(0x16))
        tx.append(Data(repeating: 0x00, count: 22))
        // locktime
        tx.append(Data([0x00, 0x00, 0x00, 0x00]))
        d.append(UInt8(tx.count))  // value length varint (tx is small)
        d.append(tx)
        // global terminator
        d.append(UInt8(0x00))
        // input map terminator
        d.append(UInt8(0x00))
        // output map terminator
        d.append(UInt8(0x00))
        return d.base64EncodedString()
    }()

    func testEmptyYieldsListReturnsValidPSBT() throws {
        let result = try LedgerBitcoinSignPSBT.injectPartialSigs(
            intoV0Base64: Self.minimalPSBT,
            yields: []
        )
        let bytes = Data(base64Encoded: result)
        XCTAssertNotNil(bytes)
        XCTAssertEqual(bytes?.prefix(5), Data([0x70, 0x73, 0x62, 0x74, 0xff]))
    }

    func testSingleYieldGetsMergedIntoInputMap() throws {
        // Synthetic 33-byte compressed pubkey and ~71-byte DER sig.
        var pubkey = Data([0x02])
        pubkey.append(Data(repeating: 0xab, count: 32))
        var sig = Data([0x30, 0x44])
        sig.append(Data(repeating: 0xcd, count: 68))
        sig.append(UInt8(0x01))  // sighash byte

        let yield = LedgerBitcoinSignPSBT.YieldRecord(
            inputIndex: 0,
            pubkey: pubkey,
            signature: sig
        )
        let merged = try LedgerBitcoinSignPSBT.injectPartialSigs(
            intoV0Base64: Self.minimalPSBT,
            yields: [yield]
        )
        let bytes = Data(base64Encoded: merged)!
        // The merged PSBT must contain the PSBT_IN_PARTIAL_SIG key
        // (0x02 || pubkey). Search the entire byte stream.
        var partialSigKey = Data([UInt8(pubkey.count + 1)])
        partialSigKey.append(UInt8(0x02))
        partialSigKey.append(pubkey)
        // partialSigKey now: [keyLen, 0x02, ...pubkey].
        XCTAssertTrue(bytes.range(of: partialSigKey) != nil,
                      "expected PSBT_IN_PARTIAL_SIG entry for the pubkey")
    }

    func testInvalidBase64Throws() {
        XCTAssertThrowsError(try LedgerBitcoinSignPSBT.injectPartialSigs(
            intoV0Base64: "not-base64-!@#",
            yields: []
        )) { err in
            guard case LedgerBitcoinSignPSBT.Error.invalidPSBT = err else {
                XCTFail("expected invalidPSBT, got \(err)")
                return
            }
        }
    }

    func testMissingMagicThrows() {
        let bogus = Data([0x00, 0x01, 0x02, 0x03, 0x04, 0x05]).base64EncodedString()
        XCTAssertThrowsError(try LedgerBitcoinSignPSBT.injectPartialSigs(
            intoV0Base64: bogus,
            yields: []
        )) { err in
            guard case LedgerBitcoinSignPSBT.Error.invalidPSBT = err else {
                XCTFail("expected invalidPSBT, got \(err)")
                return
            }
        }
    }
}
