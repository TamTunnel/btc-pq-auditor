# web-checker (Phase 2)

Static **Vite + React + TypeScript** single-address & offline paste checker powered directly by `pq-core` via [`crates/pq-wasm`](../../crates/pq-wasm) (`wasm-bindgen`).

## Supported Modes

1. **Public Esplora (`mempool.space/api`)** — Single-address lookup with explicit IP/address privacy disclosure (`xpub`/descriptors are blocked before any network request).
2. **Custom Esplora URL** — Connect to a user-controlled HTTPS/CORS-enabled Esplora node.
3. **Offline Paste Mode** — Zero-network browser-local inspection of pasted Bitcoin addresses, raw `scriptPubKey` hex, or `AuditSnapshot` / UTXO JSON.

## Local Build

```bash
# Prerequisites: rustup target add wasm32-unknown-unknown && wasm-pack
# On macOS (Apple ar cannot archive wasm32 objects for secp256k1-sys):
#   brew install llvm
#   export CC_wasm32_unknown_unknown=/opt/homebrew/opt/llvm/bin/clang
#   export AR_wasm32_unknown_unknown=/opt/homebrew/opt/llvm/bin/llvm-ar

npm install
npm run build:wasm
npm run build
```
