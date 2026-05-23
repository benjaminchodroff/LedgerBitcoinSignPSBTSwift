import CryptoKit
import XCTest
@testable import LedgerBitcoinProtocol

/// Tests for the Merkle-tree primitives. The Ledger Bitcoin app
/// uses RFC-6962-style domain separation:
///   leaf hash  = sha256(0x00 || data)
///   node hash  = sha256(0x01 || left || right)
/// and splits at the largest power of two strictly less than n
/// (see app-bitcoin-new/doc/merkle.md).
final class MerkleTests: XCTestCase {

    private func sha256(_ bytes: Data) -> Data {
        Data(SHA256.hash(data: bytes))
    }

    func testEmptyTreeIsAllZeros() {
        let root = LedgerBitcoinSignPSBT.merkleRoot(leaves: [])
        XCTAssertEqual(root.count, 32)
        XCTAssertTrue(root.allSatisfy { $0 == 0 })
    }

    func testSingleLeafRootEqualsLeafHash() {
        let leaf = Data("alice".utf8)
        let root = LedgerBitcoinSignPSBT.merkleRoot(leaves: [leaf])
        // Expected: sha256(0x00 || "alice")
        var preimage = Data([0x00])
        preimage.append(leaf)
        let expected = sha256(preimage)
        XCTAssertEqual(root, expected)
    }

    func testTwoLeafRootIsNodeHash() {
        let a = Data("alice".utf8)
        let b = Data("bob".utf8)
        let root = LedgerBitcoinSignPSBT.merkleRoot(leaves: [a, b])

        var leafA = Data([0x00]); leafA.append(a)
        var leafB = Data([0x00]); leafB.append(b)
        let ha = sha256(leafA)
        let hb = sha256(leafB)
        var node = Data([0x01]); node.append(ha); node.append(hb)
        XCTAssertEqual(root, sha256(node))
    }

    func testInsertionOrderMatters() {
        let a = Data("alice".utf8)
        let b = Data("bob".utf8)
        XCTAssertNotEqual(
            LedgerBitcoinSignPSBT.merkleRoot(leaves: [a, b]),
            LedgerBitcoinSignPSBT.merkleRoot(leaves: [b, a])
        )
    }

    func testThreeLeafSplit() {
        // For n=3, the largest power of 2 less than n is 2. Left
        // subtree has 2 leaves, right has 1.
        let leaves: [Data] = ["a", "b", "c"].map { Data($0.utf8) }
        let root = LedgerBitcoinSignPSBT.merkleRoot(leaves: leaves)

        var l0 = Data([0x00]); l0.append(leaves[0])
        var l1 = Data([0x00]); l1.append(leaves[1])
        var l2 = Data([0x00]); l2.append(leaves[2])
        let h0 = sha256(l0)
        let h1 = sha256(l1)
        let h2 = sha256(l2)
        var leftPair = Data([0x01]); leftPair.append(h0); leftPair.append(h1)
        let leftRoot = sha256(leftPair)
        var rootPair = Data([0x01]); rootPair.append(leftRoot); rootPair.append(h2)
        XCTAssertEqual(root, sha256(rootPair))
    }

    func testFourLeafSplit() {
        // For n=4, largest power of 2 less than n is 2. Both
        // subtrees have 2 leaves.
        let leaves: [Data] = ["a", "b", "c", "d"].map { Data($0.utf8) }
        let root = LedgerBitcoinSignPSBT.merkleRoot(leaves: leaves)
        XCTAssertEqual(root.count, 32)
        // Same data but with a 5th leaf must differ.
        var more = leaves
        more.append(Data("e".utf8))
        XCTAssertNotEqual(root, LedgerBitcoinSignPSBT.merkleRoot(leaves: more))
    }

    func testProofForSingleLeaf() {
        let leaves = [Data("only".utf8)]
        let proof = LedgerBitcoinSignPSBT.merkleProof(leaves: leaves, index: 0)
        // A 1-leaf tree's leaf hash IS the root, so the proof is empty.
        XCTAssertEqual(proof.count, 0)
    }

    func testProofForTwoLeavesIsOtherLeafHash() {
        let leaves = [Data("a".utf8), Data("b".utf8)]
        let proof0 = LedgerBitcoinSignPSBT.merkleProof(leaves: leaves, index: 0)
        let proof1 = LedgerBitcoinSignPSBT.merkleProof(leaves: leaves, index: 1)
        // Each proof is a single 32-byte sibling hash.
        XCTAssertEqual(proof0.count, 1)
        XCTAssertEqual(proof1.count, 1)
        // The leaf-0 proof contains leaf-1's hash and vice versa.
        var lb = Data([0x00]); lb.append(leaves[1])
        XCTAssertEqual(proof0[0], sha256(lb))
        var la = Data([0x00]); la.append(leaves[0])
        XCTAssertEqual(proof1[0], sha256(la))
    }
}
