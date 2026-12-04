# Architecture: `btc-pq-auditor`

## 1. Crate Dependency Graph (Strict 5-Crate Workspace)

```text
          ┌────────────────┐
          │    pq-cli      │  (CLI flags, stdin, file IO)
          └───────┬────────┘
                  │
     ┌────────────┼────────────┐
     ▼            ▼            ▼
┌─────────┐ ┌───────────┐ ┌──────────┐
│pq-chain │ │pq-planner │ │pq-report │
└────┬────┘ └─────┬─────┘ └────┬─────┘
     │            │            │
     └────────────┼────────────┘
                  ▼
          ┌────────────────┐
          │    pq-core     │  (Pure zero-IO domain engine; compiles to WASM)
          └────────────────┘
                  ▲
                  │
          ┌───────┴────────┐
          │    pq-wasm     │  (Thin wasm-bindgen wrapper)
          └───────┬────────┘
                  ▲
                  │ (wasm-pack)
          ┌───────┴────────┐
          │  web-checker   │  (Static Vite + React + Tailwind SPA)
          └────────────────┘
```

### Design Rules
1. **`pq-core` is 100% IO-free:** No networking, no filesystem access, no SQLite, no system clock assumptions. It depends only on `bitcoin` (`0.32`), `miniscript` (`13.x`), `serde`, `serde_json`, and `thiserror`. This enables both deterministic unit testing and direct compilation to `wasm32-unknown-unknown` for `apps/web-checker`.
2. **No `bdk_wallet`:** Auditing multi-descriptor portfolios, arbitrary single addresses, and offline JSON snapshots is cleaner and stateless using `bitcoin` + `miniscript` + thin chain adapters in `pq-chain`.
3. **Canonical `AuditSnapshot` Contract:** `pq-chain` produces a serializable `AuditSnapshot` containing UTXOs, per-scriptPubKey historical spend counts, mempool spend flags, and optional BIP 329 labels. `pq-core`, `pq-planner`, `pq-report`, and `web-checker` Offline Mode all consume this identical schema.

---

## 2. Node Indexing Reality (`pq-chain`)
Detecting historical address reuse requires knowing whether an address with a currently unspent UTXO was *previously spent from*:
* **Electrum & Esplora:** Provide native per-scripthash transaction history (`blockchain.scripthash.get_history` / `/address/:addr/txs`), making reuse detection fast and stateless.
* **Bitcoin Core RPC:** `scantxoutset` inspects only the active UTXO set and **cannot** report historical spends. For Core RPC, `pq-chain` must rely on either a watch-only descriptor wallet (`rescanblockchain`) or BIP 157/158 compact block filters (`-blockfilterindex=1`), never pretending `scantxoutset` alone proves an address was never reused.

---

## 3. Reporting Without Heavy PDF Toolchains (`pq-report`)
For v1, `pq-report` avoids embedding `typst` or heavy native PDF/font dependencies. It emits:
1. **JSON** (`AuditSummary` + per-UTXO classifications + Crisis Fee Simulation matrix)
2. **Tax-Lot CSV** (proof-of-self-transfer audit log mapping input outpoints to destination descriptors)
3. **Self-Contained Print-Ready HTML** (inline CSS `@media print`, zero external network requests, exportable to PDF via any browser or headless print dialog)
