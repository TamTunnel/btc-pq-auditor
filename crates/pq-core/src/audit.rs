// SPDX-License-Identifier: Apache-2.0

//! Canonical `AuditSnapshot` input contract and aggregated `AuditSummary` engine.

use std::collections::{BTreeMap, HashMap};

use serde::{Deserialize, Serialize};

use crate::bip329::{Bip329Record, Bip329Type};
use crate::classifier::{classify_input_str, classify_script_hex};
use crate::types::{AddressSpendHistory, DescriptorHint, RiskTier, ScriptClass, UtxoAssessment};

/// Single UTXO entry inside an [`AuditSnapshot`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UtxoRecord {
    /// Outpoint in `txid:vout` format.
    pub outpoint: String,
    /// Value in satoshis.
    pub value_sat: u64,
    /// Hex-encoded `scriptPubKey`.
    pub script_pubkey_hex: String,
    /// Optional human-readable address string.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    /// Optional descriptor hint when known (`NestedWpkh`, `NestedWsh`, `MultisigOrScript`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub descriptor_hint: Option<DescriptorHint>,
    /// Optional definite output descriptor for this UTXO (no wildcards), used to populate
    /// BIP 174 PSBT `redeem_script`, `witness_script`, and `bip32_derivation` metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub descriptor: Option<String>,
    /// Spend & mempool history for this locking script/address.
    #[serde(default)]
    pub spend_history: AddressSpendHistory,
    /// Optional explicit label override (if not supplied via BIP 329 records).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

/// Canonical JSON contract shared across `pq-chain`, `pq-core`, `pq-planner`, `pq-report`, and `web-checker`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditSnapshot {
    /// Network name (`bitcoin`, `testnet`, `signet`, `regtest`).
    pub network: String,
    /// Unspent outputs to audit.
    #[serde(default)]
    pub utxos: Vec<UtxoRecord>,
    /// Optional BIP 329 labels associated with outputs/addresses.
    #[serde(default)]
    pub labels: Vec<Bip329Record>,
    /// Optional descriptor-level warnings (e.g., BIP 32 unhardened `xpub` derivation).
    #[serde(default)]
    pub descriptor_warnings: Vec<String>,
}

/// Assessed UTXO paired with its outpoint, value, and resolved privacy label.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssessedUtxo {
    /// Outpoint (`txid:vout`).
    pub outpoint: String,
    /// Value in satoshis.
    pub value_sat: u64,
    /// Optional address string.
    pub address: Option<String>,
    /// Optional definite output descriptor propagated from [`UtxoRecord`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub descriptor: Option<String>,
    /// Resolved privacy cluster label (from UTXO or BIP 329 `output`/`addr` match).
    pub privacy_label: Option<String>,
    /// Classification result.
    pub assessment: UtxoAssessment,
}

/// Per-tier aggregate totals.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TierSummary {
    /// Number of UTXOs in this tier.
    pub utxo_count: usize,
    /// Total satoshis in this tier.
    pub total_sat: u64,
}

/// Complete deterministic audit output for an [`AuditSnapshot`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditSummary {
    /// Network audited.
    pub network: String,
    /// Total UTXOs inspected.
    pub total_utxos: usize,
    /// Total satoshis across all inspected UTXOs.
    pub total_sat: u64,
    /// Total satoshis with Long-Range on-chain public key exposure (`CRITICAL` + historical-reuse `HIGH`).
    pub long_range_exposed_sat: u64,
    /// Totals grouped by [`RiskTier`].
    pub by_tier: BTreeMap<String, TierSummary>,
    /// Totals grouped by [`ScriptClass`].
    pub by_script_class: BTreeMap<String, TierSummary>,
    /// Descriptor-level warnings propagated from the snapshot.
    pub descriptor_warnings: Vec<String>,
    /// Assessed per-UTXO records.
    pub utxos: Vec<AssessedUtxo>,
}

/// Audit every UTXO in an [`AuditSnapshot`] deterministically with zero network calls.
pub fn audit_snapshot(snapshot: &AuditSnapshot) -> AuditSummary {
    let mut output_labels: HashMap<&str, &str> = HashMap::new();
    let mut addr_labels: HashMap<&str, &str> = HashMap::new();
    for rec in &snapshot.labels {
        if let Some(label) = rec.label.as_deref() {
            match rec.record_type {
                Bip329Type::Output => {
                    output_labels.insert(rec.reference.as_str(), label);
                }
                Bip329Type::Addr => {
                    addr_labels.insert(rec.reference.as_str(), label);
                }
                _ => {}
            }
        }
    }

    let mut by_tier: BTreeMap<String, TierSummary> = BTreeMap::new();
    let mut by_script_class: BTreeMap<String, TierSummary> = BTreeMap::new();
    let mut assessed_utxos = Vec::with_capacity(snapshot.utxos.len());
    let mut total_sat = 0u64;
    let mut long_range_exposed_sat = 0u64;

    for utxo in &snapshot.utxos {
        let assessment = classify_script_hex(
            &utxo.script_pubkey_hex,
            &utxo.spend_history,
            utxo.descriptor_hint,
        )
        .or_else(|_| {
            utxo.address
                .as_deref()
                .map(|a| classify_input_str(a, &utxo.spend_history, utxo.descriptor_hint))
                .unwrap_or_else(|| {
                    Ok(UtxoAssessment {
                        script_class: ScriptClass::Unknown,
                        risk_tier: RiskTier::Unknown,
                        exposure_vector: crate::types::ExposureVector::Unknown,
                        is_long_range_exposed: false,
                        is_migratable: false,
                        explanation: "Unparseable scriptPubKey hex and no valid fallback address."
                            .to_string(),
                    })
                })
        })
        .unwrap_or_else(|_| UtxoAssessment {
            script_class: ScriptClass::Unknown,
            risk_tier: RiskTier::Unknown,
            exposure_vector: crate::types::ExposureVector::Unknown,
            is_long_range_exposed: false,
            is_migratable: false,
            explanation: "Rejected target input.".to_string(),
        });

        total_sat = total_sat.saturating_add(utxo.value_sat);
        if assessment.is_long_range_exposed {
            long_range_exposed_sat = long_range_exposed_sat.saturating_add(utxo.value_sat);
        }

        let tier_key = format!("{:?}", assessment.risk_tier).to_uppercase();
        let tier_entry = by_tier.entry(tier_key).or_default();
        tier_entry.utxo_count += 1;
        tier_entry.total_sat = tier_entry.total_sat.saturating_add(utxo.value_sat);

        let class_key = serde_json::to_value(assessment.script_class)
            .ok()
            .and_then(|v| v.as_str().map(str::to_owned))
            .unwrap_or_else(|| format!("{:?}", assessment.script_class));
        let class_entry = by_script_class.entry(class_key).or_default();
        class_entry.utxo_count += 1;
        class_entry.total_sat = class_entry.total_sat.saturating_add(utxo.value_sat);

        let privacy_label = utxo
            .label
            .clone()
            .or_else(|| {
                output_labels
                    .get(utxo.outpoint.as_str())
                    .map(|s| (*s).to_string())
            })
            .or_else(|| {
                utxo.address
                    .as_deref()
                    .and_then(|a| addr_labels.get(a).map(|s| (*s).to_string()))
            });

        assessed_utxos.push(AssessedUtxo {
            outpoint: utxo.outpoint.clone(),
            value_sat: utxo.value_sat,
            address: utxo.address.clone(),
            descriptor: utxo.descriptor.clone(),
            privacy_label,
            assessment,
        });
    }

    AuditSummary {
        network: snapshot.network.clone(),
        total_utxos: assessed_utxos.len(),
        total_sat,
        long_range_exposed_sat,
        by_tier,
        by_script_class,
        descriptor_warnings: snapshot.descriptor_warnings.clone(),
        utxos: assessed_utxos,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fees::simulate_crisis_fees;

    #[test]
    fn audits_mixed_snapshot_and_simulates_crisis_fees() {
        let snapshot = AuditSnapshot {
            network: "bitcoin".to_string(),
            utxos: vec![
                // P2TR (CRITICAL)
                UtxoRecord {
                    outpoint: "tx1:0".to_string(),
                    value_sat: 500_000,
                    script_pubkey_hex:
                        "5120a398a6f7f98d0db24a4288a9024c68617a368a4d5c9f1f565656565656565656"
                            .to_string(),
                    address: None,
                    descriptor_hint: None,
                    descriptor: None,
                    spend_history: AddressSpendHistory::default(),
                    label: None,
                },
                // Reused P2WPKH (HIGH)
                UtxoRecord {
                    outpoint: "tx2:1".to_string(),
                    value_sat: 300_000,
                    script_pubkey_hex: "0014751e76e8199196d454941c45d1b3a323f1433bd6".to_string(),
                    address: Some("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4".to_string()),
                    descriptor_hint: None,
                    descriptor: None,
                    spend_history: AddressSpendHistory {
                        confirmed_spend_count: 1,
                        has_unconfirmed_spend: false,
                    },
                    label: None,
                },
                // Fresh P2WPKH (LOW)
                UtxoRecord {
                    outpoint: "tx3:0".to_string(),
                    value_sat: 200_000,
                    script_pubkey_hex: "0014751e76e8199196d454941c45d1b3a323f1433bd6".to_string(),
                    address: None,
                    descriptor_hint: None,
                    descriptor: None,
                    spend_history: AddressSpendHistory::default(),
                    label: None,
                },
                // P2A Anchor (NONE)
                UtxoRecord {
                    outpoint: "tx4:0".to_string(),
                    value_sat: 0,
                    script_pubkey_hex: "51024e73".to_string(),
                    address: None,
                    descriptor_hint: None,
                    descriptor: None,
                    spend_history: AddressSpendHistory::default(),
                    label: None,
                },
            ],
            labels: vec![Bip329Record {
                record_type: Bip329Type::Output,
                reference: "tx1:0".to_string(),
                label: Some("vault-taproot".to_string()),
                origin: None,
                spendable: Some(true),
            }],
            descriptor_warnings: vec![],
        };

        let summary = audit_snapshot(&snapshot);
        assert_eq!(summary.total_utxos, 4);
        assert_eq!(summary.total_sat, 1_000_000);
        assert_eq!(summary.long_range_exposed_sat, 800_000);
        assert_eq!(
            summary.utxos[0].privacy_label.as_deref(),
            Some("vault-taproot")
        );

        let sim = simulate_crisis_fees(&summary, ScriptClass::P2wpkh, &[10, 500]);
        assert_eq!(sim.total_exposed_utxos, 2);
        assert_eq!(sim.total_exposed_sat, 800_000);
        assert_eq!(sim.scenarios.len(), 2);
        assert!(sim.scenarios[1].total_fee_sat > sim.scenarios[0].total_fee_sat);
    }
}
