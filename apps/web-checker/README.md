# web-checker (Phase 2)

Static **Vite + React + TypeScript + Tailwind CSS** single-address & offline paste checker powered by `pq-core` compiled to WebAssembly (`wasm-pack`).

Planned modes:
1. **Public Esplora (`mempool.space/api`)** — Single-address lookup with explicit IP/address privacy warning (explicitly rejects `xpub`/descriptors).
2. **Custom Esplora URL** — Connect to a user-controlled HTTPS/CORS-enabled Esplora node.
3. **Offline Paste Mode** — Zero-network browser-local inspection of pasted Bitcoin addresses, raw `scriptPubKey` hex, or `AuditSnapshot` JSON.
