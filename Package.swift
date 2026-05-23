// swift-tools-version: 5.10
import PackageDescription

let package = Package(
    name: "LedgerBitcoinSignPSBTSwift",
    platforms: [
        .iOS(.v17),
        .macOS(.v14),
    ],
    products: [
        // Pure protocol logic. No platform dependencies. Use this
        // directly if you supply your own transport (USB HID, a
        // WebSocket relay, mocking, etc.).
        .library(
            name: "LedgerBitcoinProtocol",
            targets: ["LedgerBitcoinProtocol"]
        ),
        // High-level BLE client. Imports LedgerBitcoinProtocol and
        // provides a CoreBluetooth-backed transport for iOS and macOS.
        .library(
            name: "LedgerBitcoinBLE",
            targets: ["LedgerBitcoinBLE"]
        ),
    ],
    targets: [
        .target(
            name: "LedgerBitcoinProtocol",
            dependencies: []
        ),
        .target(
            name: "LedgerBitcoinBLE",
            dependencies: ["LedgerBitcoinProtocol"]
        ),
        .testTarget(
            name: "LedgerBitcoinProtocolTests",
            dependencies: ["LedgerBitcoinProtocol"]
        ),
    ]
)
