# LedgerBitcoinSignPSBTSwift

> **Status: research / proof-of-concept.** Not maintained. Not
> versioned. No support promised. Use at your own risk, or, more
> usefully, use as a starting point for your own work.

A native Swift implementation of the **Ledger Bitcoin app v2
SIGN_PSBT protocol** over Bluetooth Low Energy. To the best of
my knowledge, the first such implementation outside of LedgerHQ's
own JavaScript and Python reference clients.

Built end-to-end in a single sprint to answer the question
*"can it actually be done in pure Swift over CoreBluetooth?"*
The answer is **yes** — and the code below was demonstrated
signing a real Bitcoin transaction on a Ledger Nano X from both
iOS and macOS.

Despite that, I'm not turning this into a maintained SDK. Read
the [Why archived](#why-archived) section for the honest reasoning.

If you found this and it saves you a few weeks of staring at
`bitcoin_client_js`, that's the point.

## Why archived

Maintaining a serious Ledger Bitcoin client means tracking:

- Every new Bitcoin app firmware release (currently single-tested,
  v2 BIP-84 native SegWit only).
- Taproot input signing, multisig, registered (non-default) wallet
  policies, sign-message, message + key proof of ownership.
- Schnorr / tapscript paths, sighash variants, change detection
  edge cases.
- A parallel Kotlin port for Android, with identical wire format,
  identical Merkle tree edge cases, identical test corpus. Diverge
  once and you ship two subtly different bugs.

I started building this for a single iOS wallet and quickly hit
the realization that the right architecture is not "two
hand-rolled native ports" but "one underlying library with thin
language bindings." Probably Rust, probably starting from
LedgerHQ's reference and adding BLE.

Rather than half-finish the Swift SDK and stall the Kotlin one,
I'm shipping this as research. If you're a brave soul who wants
to take it further, knock yourself out. Or steal the parts that
matter (the protocol_version 1 fix, the Battery Service
heartbeat, the corrected wallet-policy serialization with
sha256(template), the YIELD parser) and apply them in your own
client.

## What works

Verified end-to-end against a real Ledger Nano X (firmware 2.1+,
Bitcoin app v2.x):

- **PSBT v0 → v2 conversion** for single-sig BIP-84 inputs.
- **Default BIP-84 single-sig wallet policy** serialization
  matching the canonical LedgerHQ format (including the
  apostrophe-hardened key origin marker and the sha256(template)
  field that newer firmware silently hangs on if you get wrong).
- **Full client-command loop:** GET_PREIMAGE, GET_MERKLE_LEAF_PROOF,
  GET_MERKLE_LEAF_INDEX, GET_MORE_ELEMENTS, YIELD.
- **Merkleized maps** with RFC-6962-style domain separation and
  the largest-power-of-2-less-than-n split rule.
- **protocol_version 1** SIGN_PSBT (so YIELD payloads include the
  signing pubkey, no host-side BIP-32 derivation needed).
- **BLE keep-alive heartbeat** via the standard Battery Service.
  Extends the user-confirmation window on macOS from ~3 seconds
  to ~17 seconds. iOS gets ~5 seconds at the same settings,
  presumably for OS-level reasons I never tracked down.
- **Signed PSBT v0 output** with PSBT_IN_PARTIAL_SIG entries
  merged in, ready to be finalized by any BIP-174 finalizer.
- **iOS 17+ and macOS 14+** in a single cross-platform
  CoreBluetooth client.

## What does NOT work / was never attempted

- **Taproot input signing.** Schnorr signatures, tapscript paths.
  The YIELD parser knows about `augm_pubkey_len + tapleaf_hash`
  in theory; it's untested in practice.
- **Multisig.** Single-sig BIP-84 only.
- **User-registered (non-default) wallet policies.** The protocol
  layer takes a `walletHmac` parameter so the API is ready, but
  no `register_wallet` APDU is implemented.
- **sign_message** APDU.
- **Address display + confirmation** APDUs.
- **App version sniffing**, **legacy v1 protocol**, **older Bitcoin
  apps**, **Nano S / Stax / Flex** (only Nano X was tested).
- **Robustness:** zero fuzzing of malformed PSBTs, no exhaustive
  pubkey / signature length handling, BLE error recovery is
  defensive but not exhaustive.
- **iOS confirmation window:** 5 seconds is too tight for a real
  product. The Ledger's BLE supervision timing on iOS appears
  shorter than on macOS at the same heartbeat interval. Needs
  investigation.

## Install

If you really want to use this as-is:

```swift
// Package.swift
dependencies: [
    .package(
        url: "https://github.com/benjaminchodroff/LedgerBitcoinSignPSBTSwift.git",
        branch: "main"
    ),
]
```

No tags, no semver. Pin to a specific commit if you want stability.

## Usage

```swift
import LedgerBitcoinBLE

let client = LedgerBitcoinClient()
try await client.connect()
defer { Task { await client.disconnect() } }

let fingerprint = try await client.getMasterFingerprint()
let xpub = try await client.getExtendedPubkey(
    network: .mainnet,
    account: 0
)

let signed = try await client.signPSBT(
    base64: unsignedPSBT,
    fingerprint: fingerprint,
    accountXpub: xpub,
    account: 0,
    network: .mainnet
)
```

Result is a base64 PSBT v0 with `PSBT_IN_PARTIAL_SIG` entries
merged in. Feed it to a finalizer (BDK, libwally, Bitcoin Core)
to extract the signed transaction.

### iOS prerequisites

Add to `Info.plist`:

```xml
<key>NSBluetoothAlwaysUsageDescription</key>
<string>Pair with your Ledger Nano X to sign Bitcoin transactions.</string>
```

Pair the Ledger via Settings → Bluetooth before running the app.
The library does NOT initiate OS-level pairing; it reuses
whatever pairing iOS already has.

### macOS prerequisites

System Settings → Bluetooth → pair Ledger Nano X first. If the
device gets into a wedged "discovered but never connects" state,
Forget + re-pair via System Settings clears it.

## Architecture

```
┌─────────────────────────────┐
│      Your application       │
└──────────────┬──────────────┘
               │
       ┌───────▼───────┐
       │ LedgerBitcoin │  high-level: connect, signPSBT,
       │     BLE       │  getMasterFingerprint, getExtendedPubkey
       └───────┬───────┘
               │   ┌────────────────────────────┐
               ├───▶  CoreBluetooth transport   │
               │   │  + BLE keep-alive heartbeat │
               │   └────────────────────────────┘
               │
       ┌───────▼─────────┐
       │ LedgerBitcoin   │  pure protocol: PSBT v0↔v2,
       │   Protocol      │  Merkle tree, wallet policy,
       └─────────────────┘  CCMD handlers, YIELD merge
```

`LedgerBitcoinProtocol` has zero platform dependencies and is
testable without a device. If you want to talk to a Ledger over
USB HID, a WebSocket relay, or a mock for unit tests, you can
reuse the protocol module and supply your own transport.

`LedgerBitcoinBLE` is the reference CoreBluetooth transport,
covering iOS and macOS in a single source file. It includes a
keep-alive heartbeat (periodic reads of the standard Battery
Service) that extends the user-confirmation window.

## How the protocol works

The Ledger Bitcoin app's `SIGN_PSBT` command (CLA=0xE1 INS=0x04)
is interruptible. The device drives a multi-round client-command
dance asking the host for:

| Code  | Command                  | Host responds with                       |
|-------|--------------------------|------------------------------------------|
| 0x40  | GET_PREIMAGE             | preimage bytes for a hash                |
| 0x41  | GET_MERKLE_LEAF_PROOF    | leaf hash + sibling path up to a root    |
| 0x42  | GET_MERKLE_LEAF_INDEX    | leaf index within a tree                 |
| 0xa0  | GET_MORE_ELEMENTS        | next chunk of the previous response      |
| 0x10  | YIELD                    | (device sends partial signature; host collects) |

A complete signing session involves 150-250 rounds depending on
input count, output count, and BIP-32 derivation depth. The host
keeps a preimage and Merkle-tree store keyed on the values the
device knows it'll ask for, computed up-front from the
Merkleized PSBT and wallet policy.

After the user confirms on the device, the firmware computes the
signature(s) and emits them via `YIELD` payloads. The host
collects them and merges them back into the original v0 PSBT as
`PSBT_IN_PARTIAL_SIG` entries.

References:
- [`app-bitcoin-new`](https://github.com/LedgerHQ/app-bitcoin-new)
  (firmware)
- [`doc/wallet.md`](https://github.com/LedgerHQ/app-bitcoin-new/blob/master/doc/wallet.md)
- [`doc/merkle.md`](https://github.com/LedgerHQ/app-bitcoin-new/blob/master/doc/merkle.md)
- [`doc/protocol.md`](https://github.com/LedgerHQ/app-bitcoin-new/blob/master/doc/protocol.md)
- BIP-174 (PSBT v0), BIP-370 (PSBT v2), BIP-84 (native SegWit
  derivation)

## Things I learned that are NOT in the LedgerHQ docs

A short list, since these cost me significant time:

- **protocol_version is in P2 of the SIGN_PSBT APDU**, not the
  command body. Default 0 omits the pubkey from YIELD payloads,
  which made the YIELD parser fail in subtle ways until I
  realized.
- **The wallet-policy serialization hashes the template**, it
  doesn't embed it raw. The bytes are
  `u8(version) || varInt(name_len) || name || varInt(template_len) || sha256(template) || varInt(keys_count) || keys_merkle_root`.
  Newer firmware silently hangs if the walletId is wrong rather
  than returning a clean SW.
- **The canonical hardened marker is `'` (apostrophe), not `h`**.
  Descriptors accept both syntactically, but the walletId hash
  is over the literal bytes. Pick the wrong one and default
  policies stop being recognized.
- **Ledger Nano X BLE chunks at ~153 bytes** even though
  CoreBluetooth reports `maximumWriteValueLength` of 512.
  Single oversized writes silently fail.
- **BLE supervision timeout fires at ~600-800ms of LL silence**
  on the Ledger. The standard Battery Service is on a separate
  GATT service from the APDU pipe and is the safest keep-alive
  target. `readRSSI` (which is what I tried first) crashes the
  Bitcoin app back to the home screen.
- **Stale macOS BLE pairings hang `central.connect()`** silently.
  No `didConnect`, no `didFailToConnect`. Forget + re-pair via
  System Settings is the fix.

## Examples

- [`Examples/macos-cli/`](Examples/macos-cli/) — CLI that signs
  a PSBT against a real Ledger over BLE. Build with
  `swift build` from inside the directory. Useful as an
  integration test and as a reference for how to wire
  `LedgerBitcoinBLE` into a non-UI context.
- [`Examples/ios-example/`](Examples/ios-example/) — minimal
  SwiftUI view showing connect / fingerprint / sign. Drop into a
  new iOS app target.

## Testing

```sh
swift test
```

Unit tests cover:
- BIP-174 PSBT v0 parsing and v0→v2 conversion.
- Default BIP-84 wallet-policy serialization layout and
  walletId.
- Merkle tree construction with RFC-6962 domain separation,
  including the "largest power of 2 less than n" split rule.
- `compactSize` varint encoding across all length classes.
- YIELD → PSBT merge with synthetic signatures.

Tests use fingerprint `f5acc2fd` and the published LedgerHQ
reference tpub. Both are public, derived from a published BIP-39
test mnemonic. No personal data is committed to this repo.

## License

MIT. See [LICENSE](LICENSE).

## Acknowledgements

This is a Swift port of the protocol exposed by
[`LedgerHQ/app-bitcoin-new`](https://github.com/LedgerHQ/app-bitcoin-new).
The JavaScript reference client
([`bitcoin_client_js`](https://github.com/LedgerHQ/app-bitcoin-new/tree/master/bitcoin_client_js))
and the Python reference client
([`bitcoin_client`](https://github.com/LedgerHQ/app-bitcoin-new/tree/master/bitcoin_client))
were essential references. The firmware source under
`src/handler/sign_psbt/` settled several ambiguities the docs
left open, including the `protocol_version` field that controls
whether `YIELD` payloads carry the signing pubkey.

If you take this somewhere interesting, drop me a note. No
guarantees on response time, but I'm curious.
