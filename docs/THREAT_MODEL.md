# Threat Model: `btc-pq-auditor`

## 1. Scope & Zero-Custody Invariant
`btc-pq-auditor` is a **read-only** cryptographic exposure auditor and unsigned transaction planner.
* **Never touches private material:** No private keys (`xprv`, WIF), seed phrases, or BIP 39 mnemonics are ever accepted, stored, derived, or transmitted.
* **Offline-capable core:** `pq-core` has zero network or filesystem dependencies.

---

## 2. Quantum Attack Vectors on Bitcoin

### A. Long-Range Attacks (Exposed Public Keys on Chain)
Once a cryptographically relevant quantum computer (CRQC) capable of running Shor's algorithm on `secp256k1` exists, any public key permanently recorded on the Bitcoin blockchain can be solved offline without interacting with the network:
1. **Direct `scriptPubKey` Exposure (`CRITICAL`):**
   * **`P2PK`:** Raw uncompressed (65-byte) or compressed (33-byte) public key is directly in the locking script.
   * **Bare `P2MS`:** Raw public keys are directly in the bare multisig locking script.
   * **`P2TR` (Taproot):** Every `P2TR` output encodes a 32-byte tweaked x-only public key $Q = P + H_{\text{TapTweak}}(P \parallel m)G$ in `OP_1 <Q>`. **Important:** Even script-path-only `P2TR` outputs created with a provably unspendable NUMS internal key $P$ are vulnerable—an attacker solving $\text{dlog}(Q)$ can forge a valid key-path Schnorr signature directly for $Q$.
2. **Historical Spend Exposure / Address Reuse (`HIGH`):**
   * **`P2PKH`, `P2WPKH`, `P2SH`, `P2WSH`, `P2SH-P2WPKH`, `P2SH-P2WSH`:** While unspent outputs hide public keys behind `HASH160` or `SHA256`, **spending** from an address reveals its public key(s) (and full redeem/witness script for `P2SH`/`P2WSH`) in the transaction's `scriptSig` or `witness`. Any funds subsequently received at—or left at—that reused address are permanently Long-Range exposed.

### B. Short-Range Attacks (Mempool Window)
* **Fresh, Unspent Hashed Outputs (`LOW` / `MEDIUM`):** For unspent `P2PKH`, `P2WPKH`, `P2SH-P2WPKH`, `P2SH`, `P2WSH`, and `P2SH-P2WSH`, only the hash is on-chain. The public key is exposed only when the owner broadcasts a spending transaction to the mempool, leaving an attacker a narrow window (roughly block confirmation time) to derive the key and broadcast a competing higher-fee transaction.
* **Active Mempool Exposure (`HIGH`):** If an unspent UTXO's address already has an unconfirmed outgoing spend in the mempool, its public key is actively exposed *now*.

### C. BIP 32 `xpub` Unhardened Derivation Risk
In BIP 32 unhardened derivation (`m/84'/0'/0'/0/i`), child private keys are offset from the parent private key by a tweak derived from the **public** extended key (`xpub`):
$$k_{\text{child}} = k_{\text{parent}} + \text{tweak}(\text{xpub}, i)$$
If an attacker obtains an account's `xpub` (for example, via a compromised watch-only server, tax tool, or auditor) **and** breaks *any single* exposed unhardened child public key $K_i$ via Shor's algorithm to recover $k_{\text{child}}$, the attacker can immediately compute $k_{\text{parent}} = k_{\text{child}} - \text{tweak}(\text{xpub}, i)$ and drain **all** unspent unhardened addresses under that `xpub`—even fresh `LOW`-risk `P2WPKH` UTXOs.
* **Mitigation:** Keep `xpub`s strictly local, avoid unhardened exposure where possible, and flag unhardened descriptors when auditing.

---

## 3. Operational & Privacy Threats During Migration
* **Common-Input-Ownership Heuristic (CIOH):** Naive consolidation merges unrelated UTXOs into one PSBT, permanently linking distinct identities on-chain. `pq-planner` isolates clusters using **BIP 329 labels**.
* **Change-Address Regression:** Migrating a `CRITICAL`/`HIGH` UTXO while routing change back to a `P2TR` or reused address defeats the migration. `pq-planner` enforces fresh non-Taproot hashed change descriptors.
* **Public API Leakage (`web-checker`):** Querying `mempool.space/api` leaks the user's IP and queried address to a third party. `web-checker` warns users explicitly and provides a zero-network **Offline Paste Mode**.
