// swift-tools-version: 5.10
import PackageDescription

let package = Package(
    name: "ledger-bitcoin-cli",
    platforms: [.macOS(.v14)],
    dependencies: [
        // Local-path reference to the SDK in the parent directory.
        // Replace with a versioned tag once the SDK is published.
        .package(path: "../.."),
    ],
    targets: [
        .executableTarget(
            name: "ledger-bitcoin-cli",
            dependencies: [
                .product(name: "LedgerBitcoinBLE", package: "LedgerBitcoinSignPSBTSwift"),
            ],
            path: "Sources/ledger-bitcoin-cli"
        ),
    ]
)
