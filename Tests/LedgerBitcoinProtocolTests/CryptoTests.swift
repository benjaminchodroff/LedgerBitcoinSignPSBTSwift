import XCTest
@testable import LedgerBitcoinProtocol

/// Tests for the small set of bytewise primitives the protocol
/// relies on: compactSize / varint encoding, little-endian
/// integers. Bug here = silent on-device protocol drift.
final class CryptoTests: XCTestCase {

    func testCompactSizeSingleByte() {
        // Values < 0xfd use a single byte.
        XCTAssertEqual(LedgerBitcoinSignPSBT.compactSize(0), Data([0x00]))
        XCTAssertEqual(LedgerBitcoinSignPSBT.compactSize(1), Data([0x01]))
        XCTAssertEqual(LedgerBitcoinSignPSBT.compactSize(0xfc), Data([0xfc]))
    }

    func testCompactSizeTwoBytes() {
        // 0xfd marker + uint16 LE for 0xfd..0xffff.
        XCTAssertEqual(LedgerBitcoinSignPSBT.compactSize(0xfd), Data([0xfd, 0xfd, 0x00]))
        XCTAssertEqual(LedgerBitcoinSignPSBT.compactSize(0xffff), Data([0xfd, 0xff, 0xff]))
    }

    func testCompactSizeFourBytes() {
        // 0xfe marker + uint32 LE for 0x10000..0xffffffff.
        XCTAssertEqual(
            LedgerBitcoinSignPSBT.compactSize(0x10000),
            Data([0xfe, 0x00, 0x00, 0x01, 0x00])
        )
        XCTAssertEqual(
            LedgerBitcoinSignPSBT.compactSize(0xffff_ffff),
            Data([0xfe, 0xff, 0xff, 0xff, 0xff])
        )
    }

    func testCompactSizeEightBytes() {
        // 0xff marker + uint64 LE for values > 0xffffffff.
        let encoded = LedgerBitcoinSignPSBT.compactSize(0x1_0000_0000)
        XCTAssertEqual(encoded[0], 0xff)
        XCTAssertEqual(encoded.count, 9)
    }

    func testUInt32LE() {
        XCTAssertEqual(LedgerBitcoinSignPSBT.uint32LE(0), Data([0x00, 0x00, 0x00, 0x00]))
        XCTAssertEqual(LedgerBitcoinSignPSBT.uint32LE(1), Data([0x01, 0x00, 0x00, 0x00]))
        XCTAssertEqual(LedgerBitcoinSignPSBT.uint32LE(0xdeadbeef), Data([0xef, 0xbe, 0xad, 0xde]))
    }

    func testUInt64LE() {
        XCTAssertEqual(
            LedgerBitcoinSignPSBT.uint64LE(0x0807_0605_0403_0201),
            Data([0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08])
        )
    }
}
