# btc-pq-auditor — Quantum-Exposure Bitcoin UTXO Auditor & Migration Planner

> **Zero-Custody • Local-First • Apache 2.0**
>
> This software **never** requests, stores, transmits, or handles private keys, seed phrases, or mnemonics. Every operation is strictly read-only (`xpub`, output descriptors, public addresses, or offline UTXO snapshots) and outputs standard unsigned **BIP 174 PSBTs** for air-gapped or hardware-wallet signing.

---

## Why This Matters (In Plain English)

Imagine your bank vault uses a lock that today's burglars cannot pick—**as long as nobody has ever seen a photo of your physical key**.

Bitcoin works on a similar principle. Every Bitcoin coin (UTXO) sits behind a mathematical lock based on elliptic-curve cryptography (`secp256k1`). Depending on *how* you hold your Bitcoin, you may have already published a "photo" of your public key on Bitcoin's permanent, public ledger:

* **Hidden Keys ("Short-Range" Risk):** On fresh, never-spent SegWit (`bc1q...` / `P2WPKH`) or Legacy (`1...` / `P2PKH`) addresses, the blockchain only shows a **scrambled fingerprint (hash)** of your public key. Nobody sees the actual public key until the brief ~10-minute window when you finally spend the coin.
* **Exposed Keys ("Long-Range" Risk):** On ancient `P2PK` coins, **any address you have ever spent from and reused**, and modern **Taproot (`bc1p...` / `P2TR`)** addresses, the **raw or tweaked public key is sitting out in the open on the blockchain forever**.

Today, reversing a public key to steal the private key is mathematically impossible on classical computers. **A sufficiently powerful quantum computer running Shor's algorithm changes that equation.** When that day arrives, coins with *already-exposed* public keys can be quietly cracked offline and drained first—with zero warning.

And unlike an encrypted chat app or banking website that your tech provider can silently upgrade overnight, **Bitcoin has no central administrator**. Every individual and institution must inspect their own coins, understand which ones are exposed, and plan how to move them safely without wrecking their privacy or getting priced out during a network fee spike.

---

## Why Now? U.S. Government & Big Tech Warnings

The transition away from classical elliptic-curve cryptography (ECDSA/Schnorr—the exact family Bitcoin relies on) is no longer an academic "maybe someday" conversation. Both U.S. national security agencies and the world's largest technology companies have issued explicit deadlines and public warnings:

### U.S. Government Mandates & Advisories
* **White House NSM-10 & NSA CNSA 2.0:** Under National Security Memorandum 10 and the NSA's Commercial National Security Algorithm Suite 2.0 (`CNSA 2.0`), post-quantum algorithms become mandatory for new U.S. National Security System acquisitions starting **January 1, 2027**, non-compliant legacy equipment must be phased out by **December 31, 2030**, and full enforcement across existing systems completes by **2031–2035**.
* **NIST IR 8547 (*Transition to Post-Quantum Cryptography Standards*):** NIST's formal transition roadmap **deprecates** classical quantum-vulnerable public-key algorithms (including ECDSA and RSA) **after 2030**, sets **2030–2031** compliance deadlines for federal high-value assets, and **disallows** classical public-key algorithms **after 2035**.
* **December 2026 NSA Advisory:** The U.S. National Security Agency issued an urgent advisory following responsible disclosures from frontier AI labs regarding newly discovered weaknesses impacting certain classical cryptographic assumptions—reinforcing federal guidance to accelerate migration to post-quantum standards rather than waiting for a crisis.

### Big Tech Statements & Actions
* **December 2026 Joint Big Tech Statement:** Following the December 2026 NSA advisory, eight major technology competitors—**Amazon, Anthropic, Apple, Cloudflare, Google, Microsoft, OpenAI, and Oracle**—took the rare step of releasing a joint public statement:
  > *"We strongly support the guidance issued by the U.S. government urging organizations to move to the algorithms in the National Institute of Standards and Technology (NIST) Post-Quantum Cryptography (PQC) standards and to accelerate the migration as soon as possible. We are working to support organizations and governments in implementing this change across the internet."*
* **Google Quantum AI (*Willow* & Elliptic-Curve Estimates):** Google's quantum hardware milestones (including its *Willow* architecture) and published research by Google Quantum AI have warned that breaking 256-bit elliptic-curve keys (`ECDLP-256`) could eventually require dramatically fewer physical qubits than older estimates assumed.
* **Apple (`PQ3`):** Apple began rolling out its post-quantum **PQ3** protocol in iMessage in 2024 and expanded post-quantum protections across device networking to defend against *"harvest now, decrypt later"* attacks.
* **IBM & Microsoft:** Both IBM (Enterprise Quantum-Safe roadmap) and Microsoft (Quantum Safe program) are actively migrating cloud and enterprise infrastructure to NIST FIPS 203/204/205 post-quantum standards.

---

## Honest Expectations: What This Tool Does Today vs. Tomorrow

Bitcoin itself does **not yet** have an activated post-quantum signature soft fork on mainnet (proposals such as **BIP 360 / P2MR — Pay-to-Merkle-Root** are in Draft status as a structural stepping stone that removes Taproot's exposed key-path spend).

Because true post-quantum signatures are not live on Bitcoin mainnet today, **`btc-pq-auditor` focuses on what you can and should do right now:**
1. **Audit Your Long-Range Exposure:** Identify exactly how much BTC sits in `P2PK`, bare multisig (`P2MS`), `P2TR` (Taproot—both key-path and script-path), or **reused addresses** where public keys are permanently on-chain.
2. **Catch Hidden Operational Risks:** Flag **BIP 32 `xpub` unhardened-derivation exposure** (where leaking an `xpub` + solving *one* spent child key compromises unspent siblings) and unconfirmed mempool spends.
3. **Simulate Migration Fees & Blockspace Crashes:** Model what migrating your UTXOs would cost at `10`, `50`, `200`, or `500 sat/vB`—and identify dust UTXOs that would become economically unspendable during a fee spike.
4. **Generate Clean, Privacy-Preserving Unsigned PSBTs:** Downgrade Long-Range exposure (`CRITICAL`/`HIGH`) to Short-Range hash protection (`P2WPKH`/`P2WSH`) without merging unrelated **BIP 329** privacy clusters, ready to sign in Sparrow, Coldcard, Passport, or Keystone.

*(Note: Moving funds out of Taproot `P2TR` into `P2WPKH` trades away Taproot fee efficiency and script privacy in exchange for hiding your public key behind a hash until spent. `btc-pq-auditor` surfaces this trade-off explicitly so you decide.)*

---

## Architecture Overview

The project is a lean, zero-custody workspace strictly scoped to **5 Rust crates + 1 static WASM web tool**:

```text
btc-pq-auditor/
├── Cargo.toml                  # Rust workspace (5 crates)
├── crates/
│   ├── pq-core/                # Pure zero-IO domain engine (WASM-ready): classifier, descriptors, vByte math, BIP 329
│   ├── pq-chain/               # Stateless read-only chain adapters: Electrum, Esplora, Core RPC, Offline JSON
│   ├── pq-planner/             # Privacy cluster isolation, fee-throttled batching, unsigned BIP 174 PSBT builder
│   ├── pq-report/              # Deterministic exporters: JSON, Tax-Lot CSV, self-contained print-ready HTML
│   └── pq-cli/                 # Local-first CLI binary
├── apps/
│   └── web-checker/            # Static Vite + React + WASM single-address & offline paste checker
└── docs/
    ├── THREAT_MODEL.md         # Quantum exposure vectors, BIP 32 xpub risks, and zero-custody invariants
    └── ARCHITECTURE.md         # Crate boundaries, data contracts, and WASM reuse
```

---

## Live Web Checker (No Install Required)

Use the browser-based single-address & offline-JSON inspector powered directly by `pq-core` compiled to WebAssembly:

- **Live URL:** https://tamtunnel.github.io/btc-pq-auditor/
- **Supported modes:**
  1. **Public Esplora (`mempool.space/api`)** — explicit privacy notice before any lookup.
  2. **Custom Self-Hosted Esplora** — point to your own HTTPS/CORS-enabled Esplora node.
  3. **100% Offline Paste Mode** — paste a raw address, `scriptPubKey` hex, or `AuditSnapshot` JSON with zero network calls.

For full-wallet `xpub` / descriptor audits, Electrum/Esplora scanning, and unsigned BIP 174 PSBT generation, use the local `pq-cli` binary below.

---

## Download Prebuilt CLI Binaries

Prebuilt `pq-cli` binaries and `SHA256SUMS.txt` checksums are published on the [GitHub Releases](https://github.com/TamTunnel/btc-pq-auditor/releases) page for every `v*` tag:

| Platform | Target Triple | Archive |
| --- | --- | --- |
| Linux (`x86_64`) | `x86_64-unknown-linux-gnu` | `pq-cli-<version>-x86_64-unknown-linux-gnu.tar.gz` |
| macOS (Apple Silicon) | `aarch64-apple-darwin` | `pq-cli-<version>-aarch64-apple-darwin.tar.gz` |
| macOS (Intel) | `x86_64-apple-darwin` | `pq-cli-<version>-x86_64-apple-darwin.tar.gz` |
| Windows (`x86_64`) | `x86_64-pc-windows-msvc` | `pq-cli-<version>-x86_64-pc-windows-msvc.zip` |

Verify the checksum before running:

```bash
# macOS / Linux
sha256sum -c SHA256SUMS.txt --ignore-missing   # Linux
shasum -a 256 -c SHA256SUMS.txt --ignore-missing  # macOS (or compare against `shasum -a 256 pq-cli-*.tar.gz`)

# Extract & run
tar -xzf pq-cli-<version>-<target>.tar.gz
./pq-cli --help
```

### Quick CLI Usage
```bash
# 1. Offline single address / scriptPubKey check
pq-cli check --target bc1p5d7rjq7g6rdk2yhzks9smlaqtedr4dekq08ge8ztwac72sfr9rusxg3297

# 2. Local Electrum or Esplora audit with BIP 329 labels
pq-cli audit --electrum ssl://electrum.example:50002 --descriptor "wpkh(xpub.../<0;1>/*)" --bip329-labels labels.jsonl

# 3. Generate privacy-isolated unsigned PSBTs (.psbt + .psbt.b64)
pq-cli plan --offline-snapshot snapshot.json --dest-descriptor "wpkh(zpub...)" --fee-rate 12 --out-dir ./migration-plan

# 4. Export JSON, Tax-Lot CSV, and print-ready HTML report
pq-cli report --offline-snapshot snapshot.json --dest-descriptor "wpkh(zpub...)" --format all --out-dir ./audit-report
```

---

## Reproducible Build & Verification

### Prerequisites
* Rust toolchain (`rustc` / `cargo` 1.80+ recommended; tested on `1.97.1`)

### Build & Test
```bash
# Run deterministic unit tests across the workspace (zero network calls)
cargo test --workspace --locked

# Format and lint checks
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings

# Build release binaries
cargo build --release --workspace

# Check WASM compilation (requires: rustup target add wasm32-unknown-unknown)
cargo check -p pq-core -p pq-wasm --target wasm32-unknown-unknown
```

*(Note: On macOS, linking `secp256k1-sys` into a `.wasm` binary via `wasm-pack` requires Homebrew LLVM's archiver/compiler (`CC_wasm32_unknown_unknown=/opt/homebrew/opt/llvm/bin/clang AR_wasm32_unknown_unknown=/opt/homebrew/opt/llvm/bin/llvm-ar`), as Apple's `ar` does not index `wasm32` objects. Live Regtest integration tests requiring `bitcoind` are gated behind `#[ignore]` so `cargo test --workspace` stays 100% deterministic and offline.)*

---

## Security Model
* **No private keys, ever:** The codebase contains no key generation, seed mnemonic parsing, or signing routines.
* **No telemetry or tracking:** `pq-core` performs zero network or filesystem I/O.
* **Reproducible & Auditable:** Licensed under **Apache License 2.0** (`LICENSE`). See [SCOPE.md](SCOPE.md), [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md), and [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).
