// SPDX-License-Identifier: Apache-2.0

//! Stateless read-only chain adapters for `btc-pq-auditor`.
//!
//! Supported backends:
//! 1. [`EsploraBackend`] — Esplora HTTP/HTTPS REST API (public or self-hosted).
//! 2. [`ElectrumBackend`] — Electrum TCP/TLS (`tcp://` / `ssl://`) via `electrum-client`.
//! 3. [`OfflineSnapshotBackend`] — Air-gapped `AuditSnapshot` JSON files.
//!
//! # Bitcoin Core RPC Note
//! Standard Bitcoin Core RPC (`scantxoutset`) inspects only the currently unspent
//! UTXO set and **cannot** determine whether an address was previously spent from
//! (historical address reuse). See [`explain_bitcoin_core_rescan_requirement`].

pub mod electrum;
pub mod esplora;

use std::str::FromStr;

use bitcoin::address::NetworkUnchecked;
use bitcoin::{Address, Network, ScriptBuf};
use pq_core::{
    analyze_descriptor, derive_definite_descriptor, derive_watch_only_address,
    normalize_to_descriptors, parse_bip329_jsonl, AuditSnapshot, DescriptorAnalysis,
    DescriptorHint, PqCoreError, UtxoRecord,
};
use thiserror::Error;

pub use electrum::ElectrumBackend;
pub use esplora::EsploraBackend;

/// Options controlling read-only descriptor & address scanning.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanOptions {
    /// Bitcoin network (`bitcoin`, `testnet`, `signet`, `regtest`).
    pub network: Network,
    /// Consecutive unused addresses before stopping BIP 44 gap-limit scan.
    pub gap_limit: u32,
    /// Whether to scan internal/change branches (`<0;1>/*`) when present.
    pub include_change: bool,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            network: Network::Bitcoin,
            gap_limit: 20,
            include_change: true,
        }
    }
}

/// Errors returned by read-only chain adapters.
#[derive(Debug, Error)]
pub enum ChainError {
    /// Domain/validation error from `pq-core` (including rejected private keys).
    #[error(transparent)]
    Core(#[from] PqCoreError),

    /// Failed to parse an offline `AuditSnapshot` JSON payload.
    #[error("invalid audit snapshot JSON: {0}")]
    InvalidSnapshotJson(#[from] serde_json::Error),

    /// Invalid Bitcoin address input.
    #[error("invalid Bitcoin address '{address}': {reason}")]
    InvalidAddress {
        /// Input address string.
        address: String,
        /// Underlying parse error.
        reason: String,
    },

    /// Esplora HTTP transport or API error.
    #[error("esplora error ({url}): {reason}")]
    Esplora {
        /// Queried endpoint URL.
        url: String,
        /// Error details.
        reason: String,
    },

    /// Electrum TCP/TLS transport or protocol error.
    #[error("electrum error: {0}")]
    Electrum(String),

    /// Bitcoin Core RPC requires watch-only wallet rescan or `-blockfilterindex=1`.
    #[error(
        "Bitcoin Core RPC direct UTXO scanning via scantxoutset is unsupported because it cannot detect historical address reuse. {0}"
    )]
    BitcoinCoreRescanRequired(String),
}

/// Unified read-only blockchain data source trait.
pub trait ChainBackend {
    /// Short identifier for diagnostics and logging.
    fn backend_name(&self) -> &'static str;

    /// Scan an extended public key (`xpub`/`ypub`/`zpub`) or output descriptor
    /// into a deterministic [`AuditSnapshot`].
    fn scan_descriptor(
        &self,
        descriptor_or_xpub: &str,
        opts: &ScanOptions,
    ) -> Result<AuditSnapshot, ChainError>;

    /// Scan a single Bitcoin address into an [`AuditSnapshot`].
    fn scan_address(&self, address: &str, network: Network) -> Result<AuditSnapshot, ChainError>;
}

/// Offline JSON snapshot backend (air-gapped, zero network calls).
#[derive(Debug, Default, Clone)]
pub struct OfflineSnapshotBackend;

impl OfflineSnapshotBackend {
    /// Parse an [`AuditSnapshot`] JSON string and optionally merge BIP 329 `.jsonl` labels.
    pub fn load_with_labels(
        snapshot_json: &str,
        bip329_jsonl: Option<&str>,
    ) -> Result<AuditSnapshot, ChainError> {
        let mut snapshot = load_offline_snapshot(snapshot_json)?;
        if let Some(jsonl) = bip329_jsonl {
            let extra = parse_bip329_jsonl(jsonl)?;
            snapshot.labels.extend(extra);
        }
        Ok(snapshot)
    }
}

/// Parse an offline [`AuditSnapshot`] JSON document without making network calls.
pub fn load_offline_snapshot(json_str: &str) -> Result<AuditSnapshot, ChainError> {
    Ok(serde_json::from_str(json_str)?)
}

/// Merge BIP 329 `.jsonl` records into an existing [`AuditSnapshot`].
pub fn merge_bip329_labels(
    snapshot: &mut AuditSnapshot,
    bip329_jsonl: &str,
) -> Result<(), ChainError> {
    let extra = parse_bip329_jsonl(bip329_jsonl)?;
    snapshot.labels.extend(extra);
    Ok(())
}

/// Canonical guidance explaining why `bitcoind` `scantxoutset` is insufficient for reuse audits.
pub fn explain_bitcoin_core_rescan_requirement() -> ChainError {
    ChainError::BitcoinCoreRescanRequired(
        "To audit with Bitcoin Core, either (1) import watch-only descriptors (`importdescriptors`) into a non-private-key Core wallet and run `rescanblockchain` (requires unpruned blocks back to wallet birth height), (2) use `-blockfilterindex=1` (BIP 157/158), or (3) run `electrs` / `Fulcrum` / Esplora on top of your Core node and pass `--electrum` or `--esplora`."
            .to_string(),
    )
}

/// Helper used by backends to expand a descriptor/xpub into `(single_descriptors, analyses)`
/// while rejecting private key material upfront.
pub(crate) fn prepare_descriptor_branches(
    descriptor_or_xpub: &str,
    include_change: bool,
) -> Result<(Vec<String>, Vec<DescriptorAnalysis>), ChainError> {
    let mut singles = normalize_to_descriptors(descriptor_or_xpub)?;
    if !include_change && singles.len() > 1 {
        singles.truncate(1);
    }
    let mut analyses = Vec::with_capacity(singles.len());
    for desc in &singles {
        analyses.push(analyze_descriptor(desc)?);
    }
    Ok((singles, analyses))
}

pub(crate) fn parse_checked_address(
    address_str: &str,
    network: Network,
) -> Result<Address, ChainError> {
    let unchecked = Address::<NetworkUnchecked>::from_str(address_str.trim()).map_err(|e| {
        ChainError::InvalidAddress {
            address: address_str.to_string(),
            reason: e.to_string(),
        }
    })?;
    unchecked
        .require_network(network)
        .map_err(|e| ChainError::InvalidAddress {
            address: address_str.to_string(),
            reason: e.to_string(),
        })
}

pub(crate) fn network_name(network: Network) -> &'static str {
    match network {
        Network::Bitcoin => "bitcoin",
        Network::Testnet => "testnet",
        Network::Testnet4 => "testnet4",
        Network::Signet => "signet",
        Network::Regtest => "regtest",
    }
}

/// Helper for iterating gap-limited script derivation on any query closure.
pub(crate) fn scan_descriptor_with<F>(
    descriptor_or_xpub: &str,
    opts: &ScanOptions,
    mut query_script: F,
) -> Result<AuditSnapshot, ChainError>
where
    F: FnMut(
        &ScriptBuf,
        Option<&str>,
        Option<DescriptorHint>,
    ) -> Result<(bool, Vec<UtxoRecord>), ChainError>,
{
    let (branches, analyses) =
        prepare_descriptor_branches(descriptor_or_xpub, opts.include_change)?;

    let mut all_utxos = Vec::new();
    let mut warnings = Vec::new();
    for a in &analyses {
        for w in &a.warnings {
            if !warnings.contains(w) {
                warnings.push(w.clone());
            }
        }
    }

    for (branch_idx, branch_desc) in branches.iter().enumerate() {
        let hint = analyses.get(branch_idx).and_then(|a| a.script_hint);
        let mut gap = 0u32;
        let mut index = 0u32;
        let has_wildcard = branch_desc.contains('*');

        loop {
            let (spk, addr_opt) = derive_watch_only_address(branch_desc, index, opts.network)?;
            let definite_desc = derive_definite_descriptor(branch_desc, index)?;
            let (had_activity, mut utxos) = query_script(&spk, addr_opt.as_deref(), hint)?;
            for u in &mut utxos {
                if u.descriptor.is_none() {
                    u.descriptor = Some(definite_desc.clone());
                }
            }
            all_utxos.append(&mut utxos);

            if !has_wildcard {
                break;
            }
            if had_activity {
                gap = 0;
            } else {
                gap += 1;
                if gap >= opts.gap_limit.max(1) {
                    break;
                }
            }
            index = index.saturating_add(1);
        }
    }

    Ok(AuditSnapshot {
        network: network_name(opts.network).to_string(),
        utxos: all_utxos,
        labels: Vec::new(),
        descriptor_warnings: warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loads_empty_offline_snapshot() {
        let raw = r#"{"network":"bitcoin","utxos":[],"labels":[],"descriptor_warnings":[]}"#;
        let snap = load_offline_snapshot(raw).expect("valid snapshot");
        assert!(snap.utxos.is_empty());
    }

    #[test]
    fn merges_bip329_labels_into_offline_snapshot() {
        let raw = r#"{"network":"bitcoin","utxos":[],"labels":[],"descriptor_warnings":[]}"#;
        let labels = r#"{"type":"output","ref":"tx1:0","label":"cold-vault"}"#;
        let snap = OfflineSnapshotBackend::load_with_labels(raw, Some(labels)).unwrap();
        assert_eq!(snap.labels.len(), 1);
        assert_eq!(snap.labels[0].label.as_deref(), Some("cold-vault"));
    }

    #[test]
    fn explains_bitcoin_core_rescan_requirement() {
        let err = explain_bitcoin_core_rescan_requirement();
        let msg = err.to_string();
        assert!(msg.contains("scantxoutset"));
        assert!(msg.contains("rescanblockchain"));
    }
}
