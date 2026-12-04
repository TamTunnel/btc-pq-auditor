// SPDX-License-Identifier: Apache-2.0

//! Stateless read-only chain adapters for `btc-pq-auditor`.
//!
//! Phase 1 implements offline `AuditSnapshot` JSON loading; Electrum, Esplora,
//! and Bitcoin Core RPC adapters connect here in subsequent milestones.

use pq_core::AuditSnapshot;
use thiserror::Error;

/// Errors returned by read-only chain snapshot loaders.
#[derive(Debug, Error)]
pub enum ChainError {
    /// Failed to parse an offline `AuditSnapshot` JSON payload.
    #[error("invalid audit snapshot JSON: {0}")]
    InvalidSnapshotJson(#[from] serde_json::Error),
}

/// Parse an offline [`AuditSnapshot`] JSON document without making network calls.
pub fn load_offline_snapshot(json_str: &str) -> Result<AuditSnapshot, ChainError> {
    Ok(serde_json::from_str(json_str)?)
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
}
