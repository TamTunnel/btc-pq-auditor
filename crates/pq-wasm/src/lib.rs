// SPDX-License-Identifier: Apache-2.0

//! Thin WebAssembly (`wasm-bindgen`) bridge over `pq-core` for `apps/web-checker`.
//!
//! All classification, descriptor/xpub rejection, vByte estimation, and crisis
//! fee calculations execute inside `pq-core` with zero duplicated logic in TypeScript.

use pq_core::fees::estimated_input_vbytes;
use pq_core::{
    audit_snapshot, classify_input_str, estimate_migration_vbytes, simulate_crisis_fees,
    AddressSpendHistory, AuditSnapshot, AuditSummary, CrisisSimulation, MigrationCostEstimate,
    ScriptClass, UtxoAssessment, UtxoRecord,
};
use serde::Serialize;
use wasm_bindgen::prelude::*;

const DEFAULT_FEE_TIERS: [u64; 5] = [1, 10, 50, 200, 500];

/// Result returned to `web-checker` for a single address or `scriptPubKey` check.
#[derive(Debug, Serialize)]
pub struct SingleTargetCheckResult {
    /// Deterministic exposure assessment from `pq-core`.
    pub assessment: UtxoAssessment,
    /// Conservative input weight (vBytes) for this script class.
    pub input_vbytes: u64,
    /// Estimated single-input migration footprints across standard fee tiers (1, 10, 50, 200, 500 sat/vB).
    pub migration_estimates: Vec<MigrationCostEstimate>,
}

/// Result returned to `web-checker` for Offline JSON audit mode.
#[derive(Debug, Serialize)]
pub struct OfflineAuditResult {
    /// Aggregated UTXO exposure summary.
    pub summary: AuditSummary,
    /// Multi-tier crisis fee & blockspace simulation.
    pub crisis_simulation: CrisisSimulation,
}

/// Validate that a single-address lookup input does not contain private keys,
/// extended public keys (`xpub`/`ypub`/`zpub`), or output descriptors.
pub fn validate_single_address_only(input: &str) -> Result<String, String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err("Enter a Bitcoin address or scriptPubKey hex.".to_string());
    }

    let lower = trimmed.to_ascii_lowercase();
    for prefix in [
        "xprv", "yprv", "zprv", "tprv", "uprv", "vprv", "xpub", "ypub", "zpub", "tpub", "upub",
        "vpub",
    ] {
        if lower.contains(prefix) {
            return Err(format!(
                "Security warning: extended keys ({prefix}) must NEVER be pasted into a web tool. Use the local-first pq-cli for full-wallet audits."
            ));
        }
    }

    for desc_fn in [
        "wpkh(",
        "wsh(",
        "pkh(",
        "sh(",
        "tr(",
        "pk(",
        "multi(",
        "sortedmulti(",
    ] {
        if lower.contains(desc_fn) {
            return Err(
                "Security warning: output descriptors must NEVER be pasted into a web tool. Use the local-first pq-cli for descriptor audits."
                    .to_string(),
            );
        }
    }

    Ok(trimmed.to_string())
}

fn parse_dest_script(dest_script: &str) -> Result<ScriptClass, String> {
    match dest_script.trim().to_ascii_lowercase().as_str() {
        "" | "p2wpkh" => Ok(ScriptClass::P2wpkh),
        "p2wsh" => Ok(ScriptClass::P2wsh),
        other => Err(format!(
            "Unsupported destination script '{other}' (supported: p2wpkh, p2wsh)"
        )),
    }
}

/// Core implementation for [`assess_single_target`] testable on native targets.
pub fn assess_single_target_impl(
    target: &str,
    value_sat: u64,
    confirmed_spend_count: u64,
    has_unconfirmed_spend: bool,
    dest_script: &str,
    enforce_single_address_only: bool,
) -> Result<String, String> {
    let cleaned = if enforce_single_address_only {
        validate_single_address_only(target)?
    } else {
        target.trim().to_string()
    };

    let dest_class = parse_dest_script(dest_script)?;
    let history = AddressSpendHistory {
        confirmed_spend_count,
        has_unconfirmed_spend,
    };
    let assessment = classify_input_str(&cleaned, &history, None).map_err(|e| e.to_string())?;
    let input_vbytes = estimated_input_vbytes(assessment.script_class);

    // When balance/value is unknown (e.g., 0 in raw address paste), still compute vBytes using 1 BTC reference
    // only for sizing, or pass exact value_sat when > 0 so dust filtering is accurate.
    let eval_value = if value_sat > 0 {
        value_sat
    } else {
        100_000_000
    };
    let inputs = [(assessment.script_class, eval_value)];
    let migration_estimates = if assessment.is_migratable {
        DEFAULT_FEE_TIERS
            .iter()
            .map(|&rate| estimate_migration_vbytes(&inputs, dest_class, 1, rate))
            .collect()
    } else {
        Vec::new()
    };

    let payload = SingleTargetCheckResult {
        assessment,
        input_vbytes,
        migration_estimates,
    };
    serde_json::to_string(&payload).map_err(|e| e.to_string())
}

/// Core implementation for [`audit_offline_json`] testable on native targets.
pub fn audit_offline_json_impl(raw_json: &str, dest_script: &str) -> Result<String, String> {
    let dest_class = parse_dest_script(dest_script)?;
    let trimmed = raw_json.trim();
    if trimmed.is_empty() {
        return Err("Paste an AuditSnapshot JSON, UTXO array, or single UTXO JSON.".to_string());
    }

    let snapshot: AuditSnapshot = if let Ok(snap) = serde_json::from_str::<AuditSnapshot>(trimmed) {
        snap
    } else if let Ok(utxos) = serde_json::from_str::<Vec<UtxoRecord>>(trimmed) {
        AuditSnapshot {
            network: "bitcoin".to_string(),
            utxos,
            labels: Vec::new(),
            descriptor_warnings: Vec::new(),
        }
    } else if let Ok(utxo) = serde_json::from_str::<UtxoRecord>(trimmed) {
        AuditSnapshot {
            network: "bitcoin".to_string(),
            utxos: vec![utxo],
            labels: Vec::new(),
            descriptor_warnings: Vec::new(),
        }
    } else {
        return Err(
            "Invalid JSON. Expected AuditSnapshot {\"network\", \"utxos\": [...]}, UtxoRecord, or UtxoRecord[]."
                .to_string(),
        );
    };

    let summary = audit_snapshot(&snapshot);
    let crisis_simulation = simulate_crisis_fees(&summary, dest_class, &DEFAULT_FEE_TIERS);
    let result = OfflineAuditResult {
        summary,
        crisis_simulation,
    };
    serde_json::to_string(&result).map_err(|e| e.to_string())
}

/// Validate that an input string is not an `xpub`, descriptor, or private key.
#[wasm_bindgen]
pub fn validate_single_address_input(input: &str) -> Result<String, JsValue> {
    validate_single_address_only(input).map_err(|e| JsValue::from_str(&e))
}

/// Classify a single Bitcoin address or hex `scriptPubKey` via `pq-core`.
#[wasm_bindgen]
pub fn assess_single_target(
    target: &str,
    value_sat: u64,
    confirmed_spend_count: u64,
    has_unconfirmed_spend: bool,
    dest_script: &str,
    enforce_single_address_only: bool,
) -> Result<String, JsValue> {
    assess_single_target_impl(
        target,
        value_sat,
        confirmed_spend_count,
        has_unconfirmed_spend,
        dest_script,
        enforce_single_address_only,
    )
    .map_err(|e| JsValue::from_str(&e))
}

/// Audit pasted `AuditSnapshot` or UTXO JSON completely offline in WASM.
#[wasm_bindgen]
pub fn audit_offline_json(raw_json: &str, dest_script: &str) -> Result<String, JsValue> {
    audit_offline_json_impl(raw_json, dest_script).map_err(|e| JsValue::from_str(&e))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_xpub_and_descriptors_in_web_mode() {
        let err = validate_single_address_only(
            "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8",
        )
        .unwrap_err();
        assert!(err.contains("xpub"));

        let desc_err = validate_single_address_only("wpkh(02abcdef/0/*)").unwrap_err();
        assert!(desc_err.contains("descriptors"));
    }

    #[test]
    fn assesses_taproot_and_offline_json() {
        let json = assess_single_target_impl(
            "bc1p5d7rjq7g6rdk2yhzks9smlaqtedr4dekq08ge8ztwac72sfr9rusxg3297",
            250_000,
            0,
            false,
            "p2wpkh",
            true,
        )
        .unwrap();
        assert!(json.contains("\"P2TR\""));
        assert!(json.contains("\"CRITICAL\""));

        let snap_json = r#"{
            "network": "bitcoin",
            "utxos": [
                {"outpoint": "a:0", "value_sat": 100000, "script_pubkey_hex": "51024e73"}
            ]
        }"#;
        let out = audit_offline_json_impl(snap_json, "p2wpkh").unwrap();
        assert!(out.contains("ANCHOR_ANYONE_CAN_SPEND"));
    }
}
