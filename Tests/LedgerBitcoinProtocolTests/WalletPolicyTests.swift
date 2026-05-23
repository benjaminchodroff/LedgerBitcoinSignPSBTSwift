import CryptoKit
import XCTest
@testable import LedgerBitcoinProtocol

/// Tests for the default BIP-84 wallet-policy serialization.
///
/// Fixtures use the LedgerHQ reference test fingerprint and tpub
/// from `app-bitcoin-new/bitcoin_client/tests/`. These are public,
/// derived from a published BIP-39 test mnemonic.
final class WalletPolicyTests: XCTestCase {

    /// Reference fingerprint from LedgerHQ test corpus. Derived
    /// from the published test seed.
    static let referenceFingerprint = "f5acc2fd"

    /// Reference tpub from LedgerHQ test corpus for path
    /// m/84'/1'/0' (BIP-84 testnet account 0).
    static let referenceTpub =
        "tpubDCtKfsNyRhULjZ9XMS4VKKtVcPdVDi8MKUbcSD9MJDyjRu1A2N" +
        "D5MiipozyyspBT9bg8upEp7a8EAgFxNxXn1d7QkdbL52Ty5jiSLcxPt1P"

    /// Canonical default template for BIP-84 single-sig.
    static let defaultBIP84Template = "wpkh(@0/**)"

    func testWalletPolicySerializationLayout() throws {
        let mat = LedgerBitcoinSignPSBT.defaultBIP84WalletPolicy(
            fingerprintHex: Self.referenceFingerprint,
            accountXpub: Self.referenceTpub,
            coinType: 1,
            account: 0
        )

        // Expected wire layout per LedgerHQ/app-bitcoin-new/doc/wallet.md:
        //   u8(version=2)                = 0x02     (1 byte)
        //   varint(name_len=0)           = 0x00     (1 byte)
        //   varint(template_len=11)      = 0x0b     (1 byte)
        //   sha256(template)                       (32 bytes)
        //   varint(keys_count=1)         = 0x01     (1 byte)
        //   keys_merkle_root                       (32 bytes)
        // Total: 1+1+1+32+1+32 = 68 bytes.
        XCTAssertEqual(mat.serialization.count, 68)
        XCTAssertEqual(mat.serialization[0], 0x02)
        XCTAssertEqual(mat.serialization[1], 0x00)
        XCTAssertEqual(mat.serialization[2], 0x0b)
        // Bytes 3..35 must be sha256(template).
        let templateHash = Data(SHA256.hash(data: Data(Self.defaultBIP84Template.utf8)))
        XCTAssertEqual(mat.serialization.subdata(in: 3..<35), templateHash)
        // Byte 35 is keys_count varint.
        XCTAssertEqual(mat.serialization[35], 0x01)
    }

    func testWalletPolicyIdIsSha256OfSerialization() {
        let mat = LedgerBitcoinSignPSBT.defaultBIP84WalletPolicy(
            fingerprintHex: Self.referenceFingerprint,
            accountXpub: Self.referenceTpub,
            coinType: 1,
            account: 0
        )
        let expected = Data(SHA256.hash(data: mat.serialization))
        XCTAssertEqual(mat.id, expected)
        XCTAssertEqual(mat.id.count, 32)
    }

    func testKeyOriginUsesApostropheHardenedMarker() {
        // app-bitcoin-new's canonical form is `'` (apostrophe), not
        // `h`. The walletId hash is over the literal bytes, so a
        // mismatched marker silently breaks default-policy
        // detection on-device.
        let mat = LedgerBitcoinSignPSBT.defaultBIP84WalletPolicy(
            fingerprintHex: Self.referenceFingerprint,
            accountXpub: Self.referenceTpub,
            coinType: 1,
            account: 0
        )
        let keyOriginStr = String(decoding: mat.keyOrigins[0], as: UTF8.self)
        let expected = "[\(Self.referenceFingerprint)/84'/1'/0']\(Self.referenceTpub)"
        XCTAssertEqual(keyOriginStr, expected)
        // Belt-and-suspenders: ensure NO `h` hardened markers.
        XCTAssertFalse(keyOriginStr.contains("84h"))
        XCTAssertFalse(keyOriginStr.contains("1h"))
        XCTAssertFalse(keyOriginStr.contains("0h"))
    }

    func testReproducibility() {
        // Same inputs → same outputs (no nonces, no random state).
        let a = LedgerBitcoinSignPSBT.defaultBIP84WalletPolicy(
            fingerprintHex: Self.referenceFingerprint,
            accountXpub: Self.referenceTpub,
            coinType: 1,
            account: 0
        )
        let b = LedgerBitcoinSignPSBT.defaultBIP84WalletPolicy(
            fingerprintHex: Self.referenceFingerprint,
            accountXpub: Self.referenceTpub,
            coinType: 1,
            account: 0
        )
        XCTAssertEqual(a.id, b.id)
        XCTAssertEqual(a.serialization, b.serialization)
        XCTAssertEqual(a.keyOrigins, b.keyOrigins)
    }

    func testMainnetVsTestnetDiffer() {
        // Different coin type → different key origin → different
        // serialization → different walletId.
        let testnet = LedgerBitcoinSignPSBT.defaultBIP84WalletPolicy(
            fingerprintHex: Self.referenceFingerprint,
            accountXpub: Self.referenceTpub,
            coinType: 1,
            account: 0
        )
        let mainnet = LedgerBitcoinSignPSBT.defaultBIP84WalletPolicy(
            fingerprintHex: Self.referenceFingerprint,
            accountXpub: Self.referenceTpub,
            coinType: 0,
            account: 0
        )
        XCTAssertNotEqual(testnet.id, mainnet.id)
    }

    func testTemplateBytesMatchCanonical() {
        let mat = LedgerBitcoinSignPSBT.defaultBIP84WalletPolicy(
            fingerprintHex: Self.referenceFingerprint,
            accountXpub: Self.referenceTpub,
            coinType: 1,
            account: 0
        )
        XCTAssertEqual(String(decoding: mat.templateBytes, as: UTF8.self), "wpkh(@0/**)")
    }
}
