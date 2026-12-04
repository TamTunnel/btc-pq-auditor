// SPDX-License-Identifier: Apache-2.0

//! Core domain types and errors for `pq-core`.

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Deterministic quantum-exposure risk tier for a Bitcoin UTXO.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RiskTier {
    /// No cryptographic key exposure (`P2A` anyone-can-spend anchor or `OP_RETURN`).
    None,
    /// Short-range exposure only on a fresh single-sig hashed script (`P2PKH`, `P2WPKH`, `P2SH-P2WPKH`).
    Low,
    /// Short-range exposure only, with elevated multi-party/script coordination friction (`P2SH`, `P2WSH`, `P2SH-P2WSH`).
    Medium,
    /// Long-range exposure from historical address reuse, or active exposure in the mempool.
    High,
    /// Long-range exposure directly embedded in the UTXO `scriptPubKey` (`P2PK`, bare `P2MS`, all `P2TR`).
    Critical,
    /// Unrecognized script or future witness version (`v2+` excluding `P2A`).
    Unknown,
}

/// Specific cryptographic exposure mechanism for a classified output.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ExposureVector {
    /// Raw or tweaked public key is permanently exposed in the UTXO `scriptPubKey`.
    LongRangeScriptPubKey,
    /// Public key(s) permanently exposed on-chain via an earlier spending transaction.
    LongRangeHistoricalSpend,
    /// Unspent hashed script currently has an unconfirmed spend in the mempool.
    ActiveMempoolSpend,
    /// Public key hidden behind a cryptographic hash until spend (mempool window only).
    ShortRangeOnly,
    /// Ephemeral anyone-can-spend anchor (`P2A`); no public key involved.
    AnyoneCanSpend,
    /// Provably unspendable data output (`OP_RETURN`).
    NonSpendable,
    /// Unknown script semantics; cannot assert safety.
    Unknown,
}

/// Bitcoin locking script classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ScriptClass {
    /// Legacy Pay-to-Public-Key (`<pk> OP_CHECKSIG`).
    #[serde(rename = "P2PK")]
    P2pk,
    /// Bare Multisig (`OP_M <pk1..pkN> OP_N OP_CHECKMULTISIG`).
    #[serde(rename = "P2MS")]
    P2ms,
    /// Pay-to-Taproot (`OP_1 <32-byte-tweaked-xonly-pk>`), covering both key-path and script-path.
    #[serde(rename = "P2TR")]
    P2tr,
    /// Pay-to-Public-Key-Hash (`1...`).
    #[serde(rename = "P2PKH")]
    P2pkh,
    /// Native SegWit v0 Pay-to-Witness-Public-Key-Hash (`bc1q...`, 20-byte program).
    #[serde(rename = "P2WPKH")]
    P2wpkh,
    /// Generic Pay-to-Script-Hash (`3...`) when inner redeemScript is unknown.
    #[serde(rename = "P2SH")]
    P2sh,
    /// Nested SegWit `P2SH-P2WPKH` identified via descriptor or redeemScript hint.
    #[serde(rename = "P2SH_P2WPKH")]
    P2shP2wpkh,
    /// Nested SegWit `P2SH-P2WSH` identified via descriptor or redeemScript hint.
    #[serde(rename = "P2SH_P2WSH")]
    P2shP2wsh,
    /// Native SegWit v0 Pay-to-Witness-Script-Hash (`bc1q...`, 32-byte program).
    #[serde(rename = "P2WSH")]
    P2wsh,
    /// Pay-to-Anchor (`OP_1 <0x4e73>`, Bitcoin Core v28+ ephemeral CPFP anchor).
    #[serde(rename = "ANCHOR_ANYONE_CAN_SPEND")]
    AnchorAnyoneCanSpend,
    /// Unspendable `OP_RETURN` data carrier output.
    #[serde(rename = "NON_SPENDABLE")]
    NonSpendable,
    /// Witness version `v2+` (excluding `P2A`) or non-standard witness program length.
    #[serde(rename = "UNKNOWN_WITNESS")]
    UnknownWitness {
        /// Witness version number (`0..=16`).
        version: u8,
    },
    /// Any other unrecognized non-standard locking script.
    #[serde(rename = "UNKNOWN")]
    Unknown,
}

/// Historical and mempool spend telemetry for an output's locking script / address.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddressSpendHistory {
    /// Number of confirmed spending transactions observed from this script/address.
    pub confirmed_spend_count: u64,
    /// True if an unconfirmed spending transaction from this script/address is currently in the mempool.
    pub has_unconfirmed_spend: bool,
}

/// Optional script context from a wallet descriptor or redeemScript when classifying `P2SH` / `P2WSH`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum DescriptorHint {
    /// `sh(wpkh(...))` nested single-sig SegWit.
    NestedWpkh,
    /// `sh(wsh(...))` nested SegWit script/multisig.
    NestedWsh,
    /// Multi-party or complex script (`wsh(...)`, `sh(multi(...))`, etc.).
    MultisigOrScript,
}

/// Full deterministic quantum-exposure assessment for a single script/UTXO.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UtxoAssessment {
    /// Identified script type.
    pub script_class: ScriptClass,
    /// Assigned quantum-exposure risk tier.
    pub risk_tier: RiskTier,
    /// Underlying cryptographic exposure vector.
    pub exposure_vector: ExposureVector,
    /// True if a public key is permanently visible on-chain (Long-Range Shor target).
    pub is_long_range_exposed: bool,
    /// True if this output can be included as a spendable input in migration plans.
    pub is_migratable: bool,
    /// Concise human-readable explanation of the classification.
    pub explanation: String,
}

/// Errors produced by `pq-core` pure domain operations.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum PqCoreError {
    /// Zero-custody invariant violated: input appears to contain private key material.
    #[error("security policy violation: private key material ({kind}) is strictly rejected")]
    PrivateKeyRejected {
        /// Kind of private key prefix detected (e.g., `xprv`, `zprv`, `WIF`).
        kind: &'static str,
    },
    /// Invalid Bitcoin address or scriptPubKey hex.
    #[error("invalid address or script hex: {0}")]
    InvalidTarget(String),
    /// Invalid output descriptor.
    #[error("invalid output descriptor: {0}")]
    InvalidDescriptor(String),
    /// Invalid BIP 329 JSONL record.
    #[error("invalid BIP 329 record on line {line}: {reason}")]
    InvalidBip329 {
        /// 1-based line number.
        line: usize,
        /// Parse failure details.
        reason: String,
    },
}

/// Reject any input string containing common private extended key prefixes (`xprv`, `yprv`, `zprv`, etc.).
pub(crate) fn ensure_no_private_material(input: &str) -> Result<(), PqCoreError> {
    let lower = input.to_ascii_lowercase();
    for prefix in ["xprv", "yprv", "zprv", "tprv", "uprv", "vprv"] {
        if lower.contains(prefix) {
            return Err(PqCoreError::PrivateKeyRejected { kind: prefix });
        }
    }
    // Check standalone WIF-like strings (51-52 base58 chars starting with 5, K, L, 9, c)
    let trimmed = input.trim();
    if (trimmed.len() == 51 || trimmed.len() == 52)
        && !trimmed.contains(' ')
        && matches!(
            trimmed.as_bytes().first(),
            Some(b'5' | b'K' | b'L' | b'9' | b'c')
        )
        && trimmed.chars().all(|c| c.is_ascii_alphanumeric())
    {
        return Err(PqCoreError::PrivateKeyRejected { kind: "WIF" });
    }
    Ok(())
}
