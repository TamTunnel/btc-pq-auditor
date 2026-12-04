# Project Scope & Execution Plan: Quantum-Exposure Bitcoin UTXO Auditor & Migration Planner

**License:** Apache License 2.0 (`Apache-2.0`)
**Architecture:** Open-Core, Local-First, Zero-Custody Monorepo (5 Rust Crates + Static WASM Web Checker)
**Core Security Invariant:** The software **MUST NEVER** request, store, transmit, or handle private keys, seed phrases, or mnemonics. All wallet operations are strictly read-only (`xpub`, output descriptors, public addresses, BIP 329 labels, or offline UTXO snapshots) and output unsigned **BIP 174 PSBTs** for external/offline signing.

---

## 1. Executive Summary & Honest Framing

Build a zero-trust, vendor-agnostic Bitcoin cryptographic hygiene auditor, crisis fee simulator, and unsigned PSBT migration planner.

**Protocol Reality Check:**
* Bitcoin mainnet does **not yet** have an activated post-quantum signature soft fork. Draft **BIP 360 (`P2MR` — Pay-to-Merkle-Root)** removes Taproot's quantum-vulnerable key-path spend as a structural stepping stone, but does not activate post-quantum signatures by itself.
* Therefore, migrating exposed coins today moves them from **Long-Range Exposure** (public key permanently visible on-chain) to **Short-Range Exposure** (public key hidden behind a cryptographic hash until spend, e.g., fresh unspent `P2WPKH` or `P2WSH`).
* Moving out of Taproot (`P2TR`) to `P2WPKH` trades Taproot efficiency/privacy for hash protection. This trade-off must be surfaced clearly to users rather than claiming instant post-quantum immunity.

### Core Principles
1. **Zero Custody / Zero Liability:** No private key handling, no signing logic, no key derivation of private material.
2. **Local-First Privacy:** Full wallet audits run locally against the user's own Electrum, Esplora, or Bitcoin Core node—or completely offline via JSON snapshots.
3. **Interoperability Over Reinvention:** Rather than rebuilding a desktop wallet or centralized multisig server, integrate with existing signing ecosystems (Sparrow, Coldcard, Passport, Keystone, Liana) using standard **BIP 174 PSBTs** and **BIP 329 Wallet Labels**.

---

## 2. Repository Structure & Licensing

Strictly scoped to **5 Rust crates** and **1 static Vite + React + WASM web app** (`apps/desktop-ui`, `crates/pq-treasury`, and centralized `deploy/` Postgres/Axum servers are permanently excluded):

```text
btc-pq-auditor/
├── LICENSE                     # Apache 2.0 License
├── README.md                   # Layman problem statement, USG/Big Tech warnings, quickstart
├── SCOPE.md                    # This specification document
├── Cargo.toml                  # Rust workspace root (5 crates)
├── .github/
│   └── workflows/
│       └── ci.yml              # cargo test, cargo fmt --check, cargo clippy
├── crates/
│   ├── pq-core/                # Pure zero-IO library (WASM-ready): classifier, descriptors, vByte/crisis math, BIP 329
│   ├── pq-wasm/                # Thin wasm-bindgen wrapper over pq-core for apps/web-checker
│   ├── pq-chain/               # Stateless chain adapters: Electrum, Esplora, Bitcoin Core RPC, Offline JSON
│   ├── pq-planner/             # Privacy cluster isolation, fee-throttled batching, unsigned BIP 174 PSBT builder
│   ├── pq-report/              # Deterministic exporters: JSON, Tax-Lot CSV, self-contained print-ready HTML
│   └── pq-cli/                 # Local-first CLI binary
├── apps/
│   └── web-checker/            # Static Vite + React + WASM single-address & offline paste checker
└── docs/
    ├── THREAT_MODEL.md         # Long-range vs short-range vectors, BIP 32 xpub risks, zero-trust invariants
    └── ARCHITECTURE.md         # Crate boundaries, AuditSnapshot JSON contract, WASM build pipeline
```

**SPDX Rule:** Include `// SPDX-License-Identifier: Apache-2.0` in code source files (`.rs`, `.ts`, `.tsx`, `.js`) only—never in `.json` or config files where comments are invalid syntax.

---

## 3. Domain Logic: Quantum Exposure Classification Rules

`pq-core` must deterministically classify every UTXO using **both** script type and spend/mempool history:

| Risk Tier | Script / Condition | Attack Vector | Technical Explanation |
| :--- | :--- | :--- | :--- |
| **CRITICAL** | `P2PK` | Long-Range (`scriptPubKey`) | Raw 33/65-byte public key is permanently embedded directly in the locking script. |
| **CRITICAL** | Bare `P2MS` | Long-Range (`scriptPubKey`) | Raw public keys are embedded directly in the bare multisig locking script. |
| **CRITICAL** | **All** `P2TR` (Key-Path *and* Script-Path / NUMS) | Long-Range (`scriptPubKey`) | Witness program (`OP_1 <32-byte-Q>`) directly encodes a tweaked x-only public key $Q$ on-chain. Even with a NUMS internal key, solving $\text{dlog}(Q)$ via Shor's algorithm allows key-path spending. |
| **HIGH** | Reused `P2PKH`, `P2WPKH`, `P2SH`, `P2WSH`, `P2SH-P2WPKH`, `P2SH-P2WSH` | Long-Range (Historical Spend) | Address was previously spent from (`spend_count > 0`), permanently exposing the public key(s) in an earlier transaction's `scriptSig` or witness. |
| **HIGH** | Any unspent hashed script with an **unconfirmed mempool spend** | Active Short-Range | Spending transaction is currently sitting in the mempool, actively exposing the public key right now. |
| **MEDIUM** | Fresh, unspent `P2SH` / `P2WSH` / `P2SH-P2WSH` (Multisig / Complex Scripts) | Short-Range Only (Elevated Coordination Friction) | Cryptographically hidden behind `HASH160`/`SHA256` until spend, but requires multi-party/script coordination during an urgent migration. |
| **LOW** | Fresh, unspent `P2PKH`, `P2WPKH`, `P2SH-P2WPKH` | Short-Range Only | Public key is hidden behind `HASH160` (`RIPEMD160(SHA256(pk))`); only exposed in the mempool during the brief spend window. |
| **NONE** (`ANCHOR_ANYONE_CAN_SPEND`) | `P2A` (`OP_1 <0x4e73>`, Bitcoin Core v28+) | No Key Exposure | Anyone-can-spend ephemeral anchor for CPFP fee bumping; contains no cryptographic public key. |
| **NONE** (`NON_SPENDABLE`) | `OP_RETURN` | Unspendable | Provably unspendable data carrier output; no spendable funds or key exposure. |
| **UNKNOWN** (`UNKNOWN_WITNESS`) | Witness `v2+` (excluding `P2A`) or malformed known witness lengths | Unknown / Future Soft Fork | Unrecognized witness program (e.g., future BIP 360 `bc1z` / v2 outputs); surface explicitly without guessing safety. |
| **UNKNOWN** (`UNKNOWN`) | Non-standard scripts | Unknown | Unrecognized script pattern; flag for manual inspection. |

### Additional Threat Model Rules (`THREAT_MODEL.md`)
* **BIP 32 `xpub` Unhardened Escalation:** If an `xpub`/`ypub`/`zpub` is leaked or stored on a watch-only server and *any* unhardened child private key is recovered (via Shor's algorithm on a spent/exposed sibling), the parent private key—and **every unspent unhardened address** in that account—is compromised. `pq-core` must detect unhardened derivation paths and emit an explicit warning.

---

## 4. Phased Implementation Plan

### Phase 1: Pure Core & Local CLI (`pq-core`, `pq-chain`, `pq-planner`, `pq-report`, `pq-cli`)
* **Tech Stack:** Rust (`bitcoin 0.32`, `miniscript 13.x`, `serde`, `thiserror`, `clap`, `electrum-client` / `bitcoincore-rpc`). Avoid `bdk_wallet` to prevent fighting single-wallet SQLite two-keychain assumptions.
* **`pq-core` (Zero-IO, WASM-Ready):**
  * Script & address classifier implementing the complete Section 3 matrix (`ANCHOR_ANYONE_CAN_SPEND`, `NON_SPENDABLE`, `UNKNOWN_WITNESS`, `P2PK`, `P2MS`, `P2TR`, `P2PKH`, `P2WPKH`, `P2SH`, `P2WSH`, `P2SH-P2WPKH`, `P2SH-P2WSH`).
  * Output descriptor parser (BIP 380–386) + SLIP-132 normalization + unhardened derivation risk detector.
  * Deterministic vByte / fee estimator, economic dust filter (`effective_value < 0`), and **Crisis Fee & Blockspace Simulator** across configurable `sat/vB` tiers.
  * **BIP 329 Wallet Labels** (`.jsonl`) parser/exporter for preserving user coin-control clusters.
* **`pq-chain` (Stateless Read-Only Adapters):**
  * Electrum (`electrs` / `Fulcrum` / `ElectrumX`) and Esplora adapters (native address spend-history queries).
  * Bitcoin Core RPC adapter: explicitly document and handle the `scantxoutset` limitation (cannot detect historical address reuse without watch-only wallet `rescanblockchain` or `-blockfilterindex=1`).
  * `--offline-utxo-json` mode consuming the canonical `AuditSnapshot` JSON schema for air-gapped audits.
* **`pq-planner` (Coin Control & Unsigned PSBT Builder):**
  * Privacy cluster isolation using BIP 329 labels and optional ancestor co-spend metadata (never merge separate privacy clusters unless explicitly overridden).
  * Fee-throttled staged scheduler (`Batch 1..N`, `CRITICAL` first, explicit fee cap).
  * Valid unsigned **BIP 174 PSBT** generator with mandatory checks: economic spendability, no dust outputs, and **enforced non-Taproot fresh change output**.
* **`pq-report` (Stateless Exporters — No `typst`/PDF Crates in v1):**
  * Machine-readable JSON audit reports.
  * Tax-lot / proof-of-self-transfer CSV logs (linking input outpoints to internal destination descriptors).
  * Self-contained, print-ready HTML reports (saveable as PDF from any browser) with zero external CDN assets.
* **`pq-cli`:**
  * Clean terminal summary + JSON/CSV/HTML export + Crisis Fee Simulator + unsigned PSBT output.

### Phase 2: Static WASM Web Checker (`apps/web-checker`)
* **Tech Stack:** **Vite + React + TypeScript + Tailwind CSS**, importing `pq-core` compiled to **WASM** (`wasm-pack`) as the single source of truth.
* **Three Input / Lookup Modes:**
  1. **Public Esplora (`mempool.space/api`):** Single-address lookup only (explicitly rejects `xpub`/descriptors) with a prominent privacy notice explaining that querying a public API reveals IP + address to that server.
  2. **Custom Esplora URL:** Allows pointing at a user-controlled HTTPS/CORS-enabled Esplora instance.
  3. **Offline Paste Mode:** Zero-network mode where users paste a raw Bitcoin address, raw `scriptPubKey` hex, or `AuditSnapshot` JSON to inspect classification and migration vBytes entirely inside local browser WASM.

---

## 5. Verification & CI Standards
* **Offline Deterministic CI (`.github/workflows/ci.yml`):** Run `cargo test --workspace --locked`, `cargo fmt --all -- --check`, and `cargo clippy --workspace --all-targets -- -D warnings` on every push/PR.
* **Test Isolation:** Unit tests in `pq-core` must cover 100% of script classes, spend states, descriptor hints, crisis simulations, and BIP 329 edge cases using deterministic fixtures with zero network calls. Regtest `bitcoind` tests must be marked `#[ignore]`.
