// SPDX-License-Identifier: Apache-2.0

//! Deterministic transaction vByte estimation, economic dust filtering,
//! and Crisis Fee & Blockspace Simulation.

use serde::{Deserialize, Serialize};

use crate::audit::AuditSummary;
use crate::types::{RiskTier, ScriptClass};

/// Standard Bitcoin block weight budget expressed in virtual bytes (1,000,000 vB = 4 MWU).
pub const BLOCK_VBYTES: f64 = 1_000_000.0;

/// Estimated migration transaction footprint and fee at a given fee rate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationCostEstimate {
    /// Total estimated virtual bytes of the migration transaction(s).
    pub total_vbytes: u64,
    /// Target fee rate in sat/vB.
    pub fee_rate_sat_vb: u64,
    /// Total fee in satoshis.
    pub total_fee_sat: u64,
    /// Number of UTXOs economically spendable at `fee_rate_sat_vb`.
    pub economical_utxo_count: usize,
    /// Number of UTXOs whose value is less than or equal to their marginal spend cost.
    pub uneconomical_utxo_count: usize,
    /// Total satoshis stranded in uneconomical dust UTXOs at this fee rate.
    pub uneconomical_value_sat: u64,
}

/// One fee-rate scenario in a [`CrisisSimulation`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CrisisFeePoint {
    /// Simulated fee rate in sat/vB.
    pub fee_rate_sat_vb: u64,
    /// Total migration vBytes for all economical migratable Long-Range UTXOs.
    pub total_vbytes: u64,
    /// Total fee cost in satoshis.
    pub total_fee_sat: u64,
    /// Percentage of total migratable Long-Range value consumed by fees.
    pub fee_pct_of_exposed_value: f64,
    /// Fraction of a full Bitcoin block (1,000,000 vB) required.
    pub blocks_required: f64,
    /// Count of exposed UTXOs rendered economically unspendable at this fee rate.
    pub stranded_dust_utxos: usize,
    /// Value (satoshis) stranded in uneconomical UTXOs at this fee rate.
    pub stranded_dust_sat: u64,
}

/// Multi-tier Crisis Fee & Blockspace Simulation across exposed UTXOs.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CrisisSimulation {
    /// Target destination script class used for output sizing.
    pub destination_script: ScriptClass,
    /// Total exposed (`CRITICAL` + `HIGH`) migratable satoshis evaluated.
    pub total_exposed_sat: u64,
    /// Total exposed (`CRITICAL` + `HIGH`) migratable UTXO count.
    pub total_exposed_utxos: usize,
    /// Scenario points ordered by `fee_rate_sat_vb`.
    pub scenarios: Vec<CrisisFeePoint>,
}

/// Conservative worst-case input weight in vBytes for a given [`ScriptClass`].
pub fn estimated_input_vbytes(script_class: ScriptClass) -> u64 {
    match script_class {
        ScriptClass::P2pk => 114,
        ScriptClass::P2pkh => 148,
        // Conservative 2-of-3 bare multisig estimate when exact M-of-N is unknown.
        ScriptClass::P2ms => 220,
        // Key-path Taproot spend (~57.5 vB).
        ScriptClass::P2tr => 58,
        ScriptClass::P2wpkh => 68,
        ScriptClass::P2shP2wpkh => 91,
        // Conservative 2-of-3 multisig estimates for P2SH / P2WSH / P2SH-P2WSH.
        ScriptClass::P2sh => 297,
        ScriptClass::P2wsh => 105,
        ScriptClass::P2shP2wsh => 139,
        ScriptClass::AnchorAnyoneCanSpend => 42,
        ScriptClass::NonSpendable | ScriptClass::UnknownWitness { .. } | ScriptClass::Unknown => 0,
    }
}

/// Output size in vBytes for a given destination [`ScriptClass`].
pub fn estimated_output_vbytes(script_class: ScriptClass) -> u64 {
    match script_class {
        ScriptClass::P2wpkh => 31,
        ScriptClass::P2wsh | ScriptClass::P2tr => 43,
        ScriptClass::P2pkh => 34,
        ScriptClass::P2sh | ScriptClass::P2shP2wpkh | ScriptClass::P2shP2wsh => 32,
        _ => 34,
    }
}

/// Estimate migration vBytes and fees for an arbitrary slice of `(ScriptClass, value_sat)` inputs
/// swept into `output_count` outputs of `destination_script` at `fee_rate_sat_vb`.
pub fn estimate_migration_vbytes(
    inputs: &[(ScriptClass, u64)],
    destination_script: ScriptClass,
    output_count: usize,
    fee_rate_sat_vb: u64,
) -> MigrationCostEstimate {
    let mut input_vbytes_sum: u64 = 0;
    let mut economical_utxo_count = 0usize;
    let mut uneconomical_utxo_count = 0usize;
    let mut uneconomical_value_sat = 0u64;

    for &(class, value_sat) in inputs {
        let in_vb = estimated_input_vbytes(class);
        if in_vb == 0 {
            continue;
        }
        let marginal_cost = in_vb.saturating_mul(fee_rate_sat_vb);
        if value_sat <= marginal_cost {
            uneconomical_utxo_count += 1;
            uneconomical_value_sat = uneconomical_value_sat.saturating_add(value_sat);
        } else {
            economical_utxo_count += 1;
            input_vbytes_sum = input_vbytes_sum.saturating_add(in_vb);
        }
    }

    if economical_utxo_count == 0 {
        return MigrationCostEstimate {
            total_vbytes: 0,
            fee_rate_sat_vb,
            total_fee_sat: 0,
            economical_utxo_count: 0,
            uneconomical_utxo_count,
            uneconomical_value_sat,
        };
    }

    // 11 vB covers non-segwit header + segwit marker/flag overhead conservatively.
    let overhead_vbytes = 11u64;
    let outputs_vbytes =
        estimated_output_vbytes(destination_script).saturating_mul(output_count.max(1) as u64);
    let total_vbytes = overhead_vbytes
        .saturating_add(input_vbytes_sum)
        .saturating_add(outputs_vbytes);
    let total_fee_sat = total_vbytes.saturating_mul(fee_rate_sat_vb);

    MigrationCostEstimate {
        total_vbytes,
        fee_rate_sat_vb,
        total_fee_sat,
        economical_utxo_count,
        uneconomical_utxo_count,
        uneconomical_value_sat,
    }
}

/// Simulate migration costs across multiple fee tiers for all `CRITICAL` and `HIGH` UTXOs
/// in an [`AuditSummary`].
pub fn simulate_crisis_fees(
    summary: &AuditSummary,
    destination_script: ScriptClass,
    fee_rates_sat_vb: &[u64],
) -> CrisisSimulation {
    let exposed: Vec<(ScriptClass, u64)> = summary
        .utxos
        .iter()
        .filter(|u| {
            u.assessment.is_migratable
                && matches!(u.assessment.risk_tier, RiskTier::Critical | RiskTier::High)
        })
        .map(|u| (u.assessment.script_class, u.value_sat))
        .collect();

    let total_exposed_sat: u64 = exposed.iter().map(|(_, v)| *v).sum();
    let total_exposed_utxos = exposed.len();

    let scenarios = fee_rates_sat_vb
        .iter()
        .map(|&rate| {
            let est = estimate_migration_vbytes(&exposed, destination_script, 1, rate);
            let fee_pct = if total_exposed_sat > 0 {
                (est.total_fee_sat as f64 / total_exposed_sat as f64) * 100.0
            } else {
                0.0
            };
            CrisisFeePoint {
                fee_rate_sat_vb: rate,
                total_vbytes: est.total_vbytes,
                total_fee_sat: est.total_fee_sat,
                fee_pct_of_exposed_value: (fee_pct * 100.0).round() / 100.0,
                blocks_required: (est.total_vbytes as f64 / BLOCK_VBYTES * 10_000.0).round()
                    / 10_000.0,
                stranded_dust_utxos: est.uneconomical_utxo_count,
                stranded_dust_sat: est.uneconomical_value_sat,
            }
        })
        .collect();

    CrisisSimulation {
        destination_script,
        total_exposed_sat,
        total_exposed_utxos,
        scenarios,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filters_economically_unspendable_dust() {
        // 1 P2PKH input (148 vB * 100 sat/vB = 14,800 sat cost) with only 5,000 sat value -> dust!
        // 1 P2TR input (58 vB * 100 sat/vB = 5,800 sat cost) with 100,000 sat value -> economical!
        let inputs = vec![(ScriptClass::P2pkh, 5_000), (ScriptClass::P2tr, 100_000)];
        let est = estimate_migration_vbytes(&inputs, ScriptClass::P2wpkh, 1, 100);
        assert_eq!(est.economical_utxo_count, 1);
        assert_eq!(est.uneconomical_utxo_count, 1);
        assert_eq!(est.uneconomical_value_sat, 5_000);
        // 11 overhead + 58 input + 31 output = 100 vB -> 10,000 sat fee
        assert_eq!(est.total_vbytes, 100);
        assert_eq!(est.total_fee_sat, 10_000);
    }
}
