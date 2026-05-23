# iOS example

A minimal SwiftUI iOS app that demonstrates the three public API
calls: `connect()`, `getMasterFingerprint()`, and `signPSBT(...)`.

This directory contains the source for a single SwiftUI view. To
build it into a runnable iOS app:

1. Open Xcode → File → New → Project → iOS App.
2. Product Name: `LedgerBitcoinExample`.
3. Interface: SwiftUI. Lifecycle: SwiftUI App. Minimum
   Deployment: iOS 17.
4. In the new project, File → Add Package Dependencies →
   Add Local… → select the parent `LedgerBitcoinSignPSBTSwift/`
   directory.
5. Link `LedgerBitcoinBLE` against the app target.
6. Replace `ContentView.swift` with the contents of
   [`ContentView.swift`](ContentView.swift) in this directory.
7. Open `Info.plist` and add `NSBluetoothAlwaysUsageDescription`
   with a user-facing string like *"Pair with your Ledger Nano X
   to sign Bitcoin transactions."*.
8. Run on a physical iPhone (the Simulator has no real Bluetooth
   radio). Pair the Ledger Nano X via Settings → Bluetooth first.

The view is deliberately bare. Plug it into your real wallet's
send-flow once you've confirmed it works against a Ledger.

## Required Info.plist key

iOS will silently deny CoreBluetooth access without this. You'll
see a `bluetoothUnavailable` error from `connect()`.

```xml
<key>NSBluetoothAlwaysUsageDescription</key>
<string>Pair with your Ledger Nano X to sign Bitcoin transactions.</string>
```

## What this example does NOT cover

- **Receive flow / address derivation** — you'd call
  `getExtendedPubkey(network:account:)` and then derive child
  addresses with whatever Bitcoin library you ship (BDK, libwally,
  etc.). The SDK only handles the Ledger-side derivation.
- **PSBT construction** — input selection, fee estimation, change
  addresses. Use BDK or another wallet library to BUILD the
  unsigned PSBT; this SDK only handles the Ledger interaction to
  SIGN it.
- **Finalisation + broadcast** — after `signPSBT` returns, you
  still need to finalise the PSBT and broadcast the resulting
  transaction. Again, BDK or libwally do that.
