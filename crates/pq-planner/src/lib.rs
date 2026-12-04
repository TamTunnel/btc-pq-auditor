// SPDX-License-Identifier: Apache-2.0

//! Privacy-preserving UTXO clustering, economic dust filtering, change-output hygiene,
//! and deterministic unsigned BIP 174 PSBT migration planning.

use std::collections::BTreeMap;
use std::str::FromStr;

use bitcoin::absolute::LockTime;
use bitcoin::hex::FromHex;
use bitcoin::psbt::Psbt;
use bitcoin::transaction::Version;
use bitcoin::{Amount, Network, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Witness};
use miniscript::descriptor::{DefiniteDescriptorKey, Descriptor, DescriptorPublicKey};
use miniscript::psbt::{PsbtInputExt, PsbtOutputExt};
use pq_core::audit::AssessedUtxo;
use pq_core::fees::{estimated_input_vbytes, estimated_output_vbytes};
use pq_core::{
    analyze_descriptor, check_destination_safety, classify_script, derive_watch_only_address,
    normalize_to_descriptors, AddressSpendHistory, AuditSummary, PqCoreError, RiskTier,
    ScriptClass,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Default SegWit dust floor in satoshis.
pub const DEFAULT_DUST_THRESHOLD_SAT: u64 = 546;

/// Default maximum allowed fee rate safety cap in sat/vB.
pub const DEFAULT_MAX_FEE_RATE_SAT_VB: u64 = 500;

/// Configuration for building a staged migration plan.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MigrationPlanConfig {
    /// Target Bitcoin network for human-readable address formatting in plan summaries.
    pub network: Network,
    /// Minimum [`RiskTier`] to include in migration batches (default: [`RiskTier::High`]).
    pub min_risk: RiskTier,
    /// Destination descriptor or extended public key (`wpkh(...)`, `wsh(...)`, `zpub...`, etc.).
    /// Taproot (`tr(...)`) and bare `pk(...)` destinations are rejected.
    pub destination_descriptor: String,
    /// Optional explicit non-Taproot change descriptor (if omitted and destination is multipath,
    /// the internal `<1>/*` branch is used and validated).
    pub change_descriptor: Option<String>,
    /// Target fee rate in sat/vB.
    pub fee_rate_sat_vb: u64,
    /// Explicit maximum fee rate cap in sat/vB.
    pub max_fee_rate_sat_vb: u64,
    /// Optional explicit per-transaction maximum fee cap in satoshis.
    pub max_fee_sat: Option<u64>,
    /// Maximum number of inputs per migration PSBT batch.
    pub max_inputs_per_tx: usize,
    /// Minimum spendable output value in satoshis (dust floor).
    pub dust_threshold_sat: u64,
    /// When false (default), distinct BIP 329 privacy clusters and distinct unlabeled addresses
    /// are NEVER merged into the same transaction.
    pub allow_merge_clusters: bool,
    /// Starting derivation index for fresh destination addresses.
    pub start_dest_index: u32,
}

impl MigrationPlanConfig {
    /// Construct a safe default migration configuration targeting `destination_descriptor`.
    pub fn new(destination_descriptor: impl Into<String>, fee_rate_sat_vb: u64) -> Self {
        Self {
            network: Network::Bitcoin,
            min_risk: RiskTier::High,
            destination_descriptor: destination_descriptor.into(),
            change_descriptor: None,
            fee_rate_sat_vb,
            max_fee_rate_sat_vb: DEFAULT_MAX_FEE_RATE_SAT_VB,
            max_fee_sat: None,
            max_inputs_per_tx: 100,
            dust_threshold_sat: DEFAULT_DUST_THRESHOLD_SAT,
            allow_merge_clusters: false,
            start_dest_index: 0,
        }
    }
}

/// Reason a UTXO was excluded from migration PSBTs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkippedUtxo {
    /// Outpoint (`txid:vout`).
    pub outpoint: String,
    /// Value in satoshis.
    pub value_sat: u64,
    /// Privacy cluster identifier.
    pub cluster: String,
    /// Human-readable exclusion reason.
    pub reason: String,
}

/// Summary of one planned input inside a migration batch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlannedInput {
    /// Outpoint (`txid:vout`).
    pub outpoint: String,
    /// Input value in satoshis.
    pub value_sat: u64,
    /// Input script classification.
    pub script_class: ScriptClass,
    /// Input risk tier.
    pub risk_tier: RiskTier,
    /// Source privacy label if present.
    pub privacy_label: Option<String>,
}

/// A single unsigned BIP 174 PSBT batch in the migration plan.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlannedBatch {
    /// 1-based batch index (ordered highest risk first).
    pub batch_id: usize,
    /// Isolated privacy cluster key this batch belongs to.
    pub cluster: String,
    /// Highest risk tier among inputs in this batch.
    pub highest_risk_tier: RiskTier,
    /// Inputs consumed by this batch.
    pub inputs: Vec<PlannedInput>,
    /// Total input value in satoshis.
    pub total_input_sat: u64,
    /// Destination output value in satoshis.
    pub destination_output_sat: u64,
    /// Optional change output value in satoshis (when partial/split migration is used).
    pub change_output_sat: Option<u64>,
    /// Destination scriptPubKey hex.
    pub destination_script_hex: String,
    /// Destination address string (if representable on `network`).
    pub destination_address: Option<String>,
    /// Optional change address string (guaranteed non-Taproot).
    pub change_address: Option<String>,
    /// Estimated virtual bytes.
    pub estimated_vbytes: u64,
    /// Fee paid by this batch in satoshis.
    pub fee_sat: u64,
    /// Effective fee rate in sat/vB.
    pub fee_rate_sat_vb: u64,
    /// Unsigned transaction ID (`txid`) for audit/tax-lot continuity tracking.
    pub unsigned_txid: String,
    /// BIP 174 PSBT encoded as Base64.
    pub psbt_base64: String,
    /// Raw BIP 174 binary `.psbt` bytes (not included in JSON summary).
    #[serde(skip)]
    pub psbt_bytes: Vec<u8>,
}

/// Complete migration plan containing staged unsigned PSBTs and skipped UTXOs.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MigrationPlan {
    /// Canonical destination descriptor used.
    pub destination_descriptor: String,
    /// Validated non-Taproot change descriptor (when configured/derived).
    pub change_descriptor: Option<String>,
    /// Target fee rate in sat/vB.
    pub fee_rate_sat_vb: u64,
    /// Whether unrelated privacy clusters were allowed to merge (`false` by default).
    pub allow_merge_clusters: bool,
    /// Ordered migration batches (`Batch 1..N`).
    pub batches: Vec<PlannedBatch>,
    /// UTXOs excluded due to economic dust or below-dust batch totals.
    pub skipped_utxos: Vec<SkippedUtxo>,
    /// Total satoshis scheduled for migration across all batches.
    pub total_migrating_sat: u64,
    /// Total fees across all batches in satoshis.
    pub total_fee_sat: u64,
}

/// Errors returned during migration planning or PSBT sanity validation.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum PlannerError {
    /// Core domain validation error (including rejected private keys).
    #[error(transparent)]
    Core(#[from] PqCoreError),

    /// Unsafe destination or change descriptor (e.g., Taproot `tr(...)` or bare `pk(...)`).
    #[error("unsafe {role} descriptor: {reason}")]
    UnsafeDescriptor {
        /// Either `"destination"` or `"change"`.
        role: &'static str,
        /// Explanation.
        reason: String,
    },

    /// Fee rate exceeded safety cap.
    #[error("fee rate {fee_rate} sat/vB exceeds max_fee_rate_sat_vb cap ({cap} sat/vB)")]
    FeeRateExceedsCap {
        /// Requested fee rate.
        fee_rate: u64,
        /// Configured cap.
        cap: u64,
    },

    /// Transaction fee exceeded `max_fee_sat` cap.
    #[error("batch {batch_id} fee {fee_sat} sat exceeds max_fee_sat cap ({cap_sat} sat)")]
    FeeExceedsCap {
        /// Batch number.
        batch_id: usize,
        /// Calculated fee.
        fee_sat: u64,
        /// Configured cap.
        cap_sat: u64,
    },

    /// Change output was required but no valid non-Taproot change descriptor was provided.
    #[error("change output required ({change_sat} sat) but no change descriptor is available")]
    MissingChangeDescriptor {
        /// Change amount in satoshis.
        change_sat: u64,
    },

    /// Malformed outpoint or script hex inside an audited UTXO.
    #[error("invalid UTXO data for '{outpoint}': {reason}")]
    InvalidUtxoData {
        /// Outpoint string.
        outpoint: String,
        /// Error details.
        reason: String,
    },

    /// PSBT failed post-build sanity validation.
    #[error("PSBT sanity check failed: {0}")]
    SanityCheckFailed(String),
}

fn validate_safe_target_descriptor(
    desc_str: &str,
    role: &'static str,
) -> Result<(String, Option<String>), PlannerError> {
    let branches = normalize_to_descriptors(desc_str)?;
    let external = branches
        .first()
        .cloned()
        .ok_or_else(|| PlannerError::UnsafeDescriptor {
            role,
            reason: "descriptor expanded to zero branches".to_string(),
        })?;
    let safety = check_destination_safety(&external)?;
    if !safety.is_short_range_safe {
        return Err(PlannerError::UnsafeDescriptor {
            role,
            reason: safety.warnings.join("; "),
        });
    }
    let internal = if branches.len() > 1 {
        let ch = branches[1].clone();
        let ch_safety = check_destination_safety(&ch)?;
        if !ch_safety.is_short_range_safe {
            return Err(PlannerError::UnsafeDescriptor {
                role: "change",
                reason: ch_safety.warnings.join("; "),
            });
        }
        Some(ch)
    } else {
        None
    };
    Ok((external, internal))
}

fn cluster_key_for_utxo(utxo: &AssessedUtxo, allow_merge_clusters: bool) -> String {
    if allow_merge_clusters {
        return "merged-override".to_string();
    }
    if let Some(label) = utxo
        .privacy_label
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return format!("label:{label}");
    }
    if let Some(addr) = utxo
        .address
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return format!("addr:{addr}");
    }
    format!("utxo:{}", utxo.outpoint)
}

fn destination_script_class(script: &ScriptBuf) -> ScriptClass {
    classify_script(script, &AddressSpendHistory::default(), None).script_class
}

/// Build a deterministic, privacy-preserving migration plan containing unsigned BIP 174 PSBTs.
pub fn build_migration_plan(
    summary: &AuditSummary,
    raw_utxos: &BTreeMap<String, String>,
    config: &MigrationPlanConfig,
) -> Result<MigrationPlan, PlannerError> {
    if config.fee_rate_sat_vb > config.max_fee_rate_sat_vb {
        return Err(PlannerError::FeeRateExceedsCap {
            fee_rate: config.fee_rate_sat_vb,
            cap: config.max_fee_rate_sat_vb,
        });
    }

    let (dest_external, derived_internal) =
        validate_safe_target_descriptor(&config.destination_descriptor, "destination")?;
    let validated_change = match config.change_descriptor.as_deref() {
        Some(ch) => Some(validate_safe_target_descriptor(ch, "change")?.0),
        None => derived_internal,
    };

    // Group migratable UTXOs matching `min_risk` into isolated privacy clusters.
    let mut clusters: BTreeMap<String, Vec<&AssessedUtxo>> = BTreeMap::new();
    for utxo in &summary.utxos {
        if utxo.assessment.is_migratable && utxo.assessment.risk_tier >= config.min_risk {
            let key = cluster_key_for_utxo(utxo, config.allow_merge_clusters);
            clusters.entry(key).or_default().push(utxo);
        }
    }

    // Order clusters highest risk first, then largest value, then deterministic cluster name.
    let mut ordered_clusters: Vec<(String, Vec<&AssessedUtxo>)> = clusters.into_iter().collect();
    ordered_clusters.sort_by(|(ka, va), (kb, vb)| {
        let max_ra = va
            .iter()
            .map(|u| u.assessment.risk_tier)
            .max()
            .unwrap_or(RiskTier::None);
        let max_rb = vb
            .iter()
            .map(|u| u.assessment.risk_tier)
            .max()
            .unwrap_or(RiskTier::None);
        let sum_a: u64 = va.iter().map(|u| u.value_sat).sum();
        let sum_b: u64 = vb.iter().map(|u| u.value_sat).sum();
        max_rb
            .cmp(&max_ra)
            .then_with(|| sum_b.cmp(&sum_a))
            .then_with(|| ka.cmp(kb))
    });

    let mut batches = Vec::new();
    let mut skipped_utxos = Vec::new();
    let mut dest_index = config.start_dest_index;
    let max_inputs = config.max_inputs_per_tx.max(1);

    for (cluster_name, mut utxos) in ordered_clusters {
        utxos.sort_by(|a, b| {
            b.assessment
                .risk_tier
                .cmp(&a.assessment.risk_tier)
                .then_with(|| b.value_sat.cmp(&a.value_sat))
                .then_with(|| a.outpoint.cmp(&b.outpoint))
        });

        let mut economical = Vec::new();
        for u in utxos {
            let marginal_fee = estimated_input_vbytes(u.assessment.script_class)
                .saturating_mul(config.fee_rate_sat_vb);
            if u.value_sat <= marginal_fee {
                skipped_utxos.push(SkippedUtxo {
                    outpoint: u.outpoint.clone(),
                    value_sat: u.value_sat,
                    cluster: cluster_name.clone(),
                    reason: format!(
                        "economically unspendable at {} sat/vB (value {} sat <= marginal input fee {} sat)",
                        config.fee_rate_sat_vb, u.value_sat, marginal_fee
                    ),
                });
            } else {
                economical.push(u);
            }
        }

        for chunk in economical.chunks(max_inputs) {
            let (dest_spk, dest_addr) =
                derive_watch_only_address(&dest_external, dest_index, config.network)?;
            let dest_class = destination_script_class(&dest_spk);

            let input_vbytes_sum: u64 = chunk
                .iter()
                .map(|u| estimated_input_vbytes(u.assessment.script_class))
                .sum();
            let estimated_vbytes = 11u64
                .saturating_add(input_vbytes_sum)
                .saturating_add(estimated_output_vbytes(dest_class));
            let fee_sat = estimated_vbytes.saturating_mul(config.fee_rate_sat_vb);
            let total_input_sat: u64 = chunk.iter().map(|u| u.value_sat).sum();

            if let Some(cap) = config.max_fee_sat {
                if fee_sat > cap {
                    return Err(PlannerError::FeeExceedsCap {
                        batch_id: batches.len() + 1,
                        fee_sat,
                        cap_sat: cap,
                    });
                }
            }

            let output_sat = total_input_sat.saturating_sub(fee_sat);
            if output_sat < config.dust_threshold_sat {
                for u in chunk {
                    skipped_utxos.push(SkippedUtxo {
                        outpoint: u.outpoint.clone(),
                        value_sat: u.value_sat,
                        cluster: cluster_name.clone(),
                        reason: format!(
                            "batch output after {} sat fee ({} sat) is below dust floor {} sat",
                            fee_sat, output_sat, config.dust_threshold_sat
                        ),
                    });
                }
                continue;
            }

            let outputs = [PsbtOutputTarget {
                script_pubkey: dest_spk.clone(),
                value_sat: output_sat,
                descriptor: Some((dest_external.as_str(), dest_index)),
            }];
            let psbt = build_unsigned_psbt(
                chunk,
                raw_utxos,
                &outputs,
                config.dust_threshold_sat,
                config.max_fee_sat,
            )?;

            let unsigned_txid = psbt.unsigned_tx.compute_txid().to_string();
            let psbt_bytes = psbt.serialize();
            let psbt_base64 = psbt.to_string();
            let batch_id = batches.len() + 1;
            let highest_risk_tier = chunk
                .iter()
                .map(|u| u.assessment.risk_tier)
                .max()
                .unwrap_or(RiskTier::None);

            batches.push(PlannedBatch {
                batch_id,
                cluster: cluster_name.clone(),
                highest_risk_tier,
                inputs: chunk
                    .iter()
                    .map(|u| PlannedInput {
                        outpoint: u.outpoint.clone(),
                        value_sat: u.value_sat,
                        script_class: u.assessment.script_class,
                        risk_tier: u.assessment.risk_tier,
                        privacy_label: u.privacy_label.clone(),
                    })
                    .collect(),
                total_input_sat,
                destination_output_sat: output_sat,
                change_output_sat: None,
                destination_script_hex: bitcoin::hex::DisplayHex::to_lower_hex_string(
                    dest_spk.as_bytes(),
                ),
                destination_address: dest_addr,
                change_address: None,
                estimated_vbytes,
                fee_sat,
                fee_rate_sat_vb: config.fee_rate_sat_vb,
                unsigned_txid,
                psbt_base64,
                psbt_bytes,
            });

            dest_index = dest_index.saturating_add(1);
        }
    }

    let total_migrating_sat = batches.iter().map(|b| b.destination_output_sat).sum();
    let total_fee_sat = batches.iter().map(|b| b.fee_sat).sum();

    Ok(MigrationPlan {
        destination_descriptor: dest_external,
        change_descriptor: validated_change,
        fee_rate_sat_vb: config.fee_rate_sat_vb,
        allow_merge_clusters: config.allow_merge_clusters,
        batches,
        skipped_utxos,
        total_migrating_sat,
        total_fee_sat,
    })
}

/// Parameters for [`build_unsigned_psbt_with_change`].
#[derive(Debug, Clone)]
pub struct ChangePsbtRequest<'a> {
    /// Destination locking script (guaranteed non-Taproot/non-bare-pubkey).
    pub dest_spk: ScriptBuf,
    /// Amount sent to `dest_spk` in satoshis.
    pub send_amount_sat: u64,
    /// Optional explicit non-Taproot change descriptor.
    pub change_descriptor: Option<&'a str>,
    /// Derivation index to use for the change output.
    pub change_index: u32,
    /// Bitcoin network for descriptor address derivation.
    pub network: Network,
    /// Transaction fee in satoshis.
    pub fee_sat: u64,
    /// Dust threshold in satoshis.
    pub dust_threshold_sat: u64,
    /// Optional maximum fee cap in satoshis.
    pub max_fee_sat: Option<u64>,
}

/// Build an unsigned BIP 174 [`Psbt`] with explicit destination and optional change outputs,
/// enforcing change-output hygiene (no Taproot/bare-pubkey outputs) and dust/fee sanity checks.
pub fn build_unsigned_psbt_with_change(
    inputs: &[&AssessedUtxo],
    raw_scripts: &BTreeMap<String, String>,
    req: &ChangePsbtRequest<'_>,
) -> Result<Psbt, PlannerError> {
    let dest_assessment = classify_script(&req.dest_spk, &AddressSpendHistory::default(), None);
    if matches!(
        dest_assessment.script_class,
        ScriptClass::P2tr | ScriptClass::P2pk | ScriptClass::P2ms
    ) {
        return Err(PlannerError::UnsafeDescriptor {
            role: "destination",
            reason: format!(
                "destination script {:?} has Long-Range exposure",
                dest_assessment.script_class
            ),
        });
    }

    let total_in: u64 = inputs.iter().map(|u| u.value_sat).sum();
    let remainder = total_in
        .checked_sub(req.send_amount_sat)
        .and_then(|v| v.checked_sub(req.fee_sat))
        .ok_or_else(|| {
            PlannerError::SanityCheckFailed(format!(
                "insufficient input funds ({total_in} sat) for send ({} sat) + fee ({} sat)",
                req.send_amount_sat, req.fee_sat
            ))
        })?;

    let mut safe_change_branch: Option<(ScriptBuf, String)> = None;
    if remainder >= req.dust_threshold_sat {
        let ch_desc = req
            .change_descriptor
            .ok_or(PlannerError::MissingChangeDescriptor {
                change_sat: remainder,
            })?;
        let (safe_ch_desc, _) = validate_safe_target_descriptor(ch_desc, "change")?;
        let (ch_spk, _) = derive_watch_only_address(&safe_ch_desc, req.change_index, req.network)?;
        safe_change_branch = Some((ch_spk, safe_ch_desc));
    }

    let mut outputs: Vec<PsbtOutputTarget<'_>> = vec![PsbtOutputTarget {
        script_pubkey: req.dest_spk.clone(),
        value_sat: req.send_amount_sat,
        descriptor: None,
    }];
    if let Some((ref ch_spk, ref ch_desc)) = safe_change_branch {
        outputs.push(PsbtOutputTarget {
            script_pubkey: ch_spk.clone(),
            value_sat: remainder,
            descriptor: Some((ch_desc.as_str(), req.change_index)),
        });
    }

    build_unsigned_psbt(
        inputs,
        raw_scripts,
        &outputs,
        req.dust_threshold_sat,
        req.max_fee_sat,
    )
}

struct PsbtOutputTarget<'a> {
    script_pubkey: ScriptBuf,
    value_sat: u64,
    descriptor: Option<(&'a str, u32)>,
}

fn parse_definite_descriptor(
    desc_str: &str,
    index: Option<u32>,
) -> Result<Descriptor<DefiniteDescriptorKey>, String> {
    analyze_descriptor(desc_str).map_err(|e| e.to_string())?;
    let desc = Descriptor::<DescriptorPublicKey>::from_str(desc_str.trim())
        .map_err(|e| format!("invalid descriptor: {e}"))?;
    if desc.is_multipath() {
        return Err(
            "multipath descriptor must be normalized into a single branch first".to_string(),
        );
    }
    let effective_index = match (desc.has_wildcard(), index) {
        (true, None) => {
            return Err(
                "UTXO descriptor contains wildcard '*' without a concrete index".to_string(),
            );
        }
        (true, Some(i)) => i,
        (false, _) => 0,
    };
    desc.at_derivation_index(effective_index)
        .map_err(|e| format!("failed to derive definite descriptor: {e}"))
}

/// Attach `redeem_script`, `witness_script`, and `bip32_derivation` metadata to a PSBT output
/// from a validated non-Taproot descriptor and child derivation `index`.
pub fn attach_output_descriptor(
    psbt: &mut Psbt,
    output_index: usize,
    descriptor: &str,
    index: u32,
) -> Result<(), PlannerError> {
    let (safe_desc, _) = validate_safe_target_descriptor(descriptor, "destination")?;
    let definite = parse_definite_descriptor(&safe_desc, Some(index)).map_err(|reason| {
        PlannerError::UnsafeDescriptor {
            role: "destination",
            reason,
        }
    })?;
    let txout = psbt.unsigned_tx.output.get(output_index).ok_or_else(|| {
        PlannerError::SanityCheckFailed(format!("output index {output_index} out of bounds"))
    })?;
    let psbt_out = psbt.outputs.get_mut(output_index).ok_or_else(|| {
        PlannerError::SanityCheckFailed(format!("PSBT output index {output_index} out of bounds"))
    })?;
    let derived = psbt_out
        .update_with_descriptor_unchecked(&definite)
        .map_err(|e| PlannerError::SanityCheckFailed(e.to_string()))?;
    if derived.script_pubkey() != txout.script_pubkey {
        return Err(PlannerError::SanityCheckFailed(format!(
            "output {output_index} descriptor scriptPubKey does not match transaction output"
        )));
    }
    Ok(())
}

fn build_unsigned_psbt(
    inputs: &[&AssessedUtxo],
    raw_scripts: &BTreeMap<String, String>,
    outputs: &[PsbtOutputTarget<'_>],
    dust_threshold_sat: u64,
    max_fee_sat: Option<u64>,
) -> Result<Psbt, PlannerError> {
    let mut tx_ins = Vec::with_capacity(inputs.len());
    let mut witness_utxos = Vec::with_capacity(inputs.len());

    for u in inputs {
        let outpoint =
            OutPoint::from_str(&u.outpoint).map_err(|e| PlannerError::InvalidUtxoData {
                outpoint: u.outpoint.clone(),
                reason: format!("invalid outpoint: {e}"),
            })?;
        let spk_hex =
            raw_scripts
                .get(&u.outpoint)
                .ok_or_else(|| PlannerError::InvalidUtxoData {
                    outpoint: u.outpoint.clone(),
                    reason: "missing scriptPubKey hex for outpoint".to_string(),
                })?;
        let spk_bytes =
            Vec::<u8>::from_hex(spk_hex.trim().trim_start_matches("0x")).map_err(|e| {
                PlannerError::InvalidUtxoData {
                    outpoint: u.outpoint.clone(),
                    reason: format!("invalid scriptPubKey hex: {e}"),
                }
            })?;

        tx_ins.push(TxIn {
            previous_output: outpoint,
            script_sig: ScriptBuf::new(),
            sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
            witness: Witness::default(),
        });
        witness_utxos.push(TxOut {
            value: Amount::from_sat(u.value_sat),
            script_pubkey: ScriptBuf::from_bytes(spk_bytes),
        });
    }

    let tx_outs: Vec<TxOut> = outputs
        .iter()
        .map(|target| TxOut {
            value: Amount::from_sat(target.value_sat),
            script_pubkey: target.script_pubkey.clone(),
        })
        .collect();

    let unsigned_tx = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: tx_ins,
        output: tx_outs,
    };

    let mut psbt = Psbt::from_unsigned_tx(unsigned_tx)
        .map_err(|e| PlannerError::SanityCheckFailed(e.to_string()))?;
    for (idx, (u, wutxo)) in inputs.iter().zip(witness_utxos).enumerate() {
        let expected_spk = wutxo.script_pubkey.clone();
        psbt.inputs[idx].witness_utxo = Some(wutxo);

        if let Some(desc_str) = u.descriptor.as_deref() {
            let definite = parse_definite_descriptor(desc_str, None).map_err(|reason| {
                PlannerError::InvalidUtxoData {
                    outpoint: u.outpoint.clone(),
                    reason,
                }
            })?;
            let derived = psbt.inputs[idx]
                .update_with_descriptor_unchecked(&definite)
                .map_err(|e| PlannerError::InvalidUtxoData {
                    outpoint: u.outpoint.clone(),
                    reason: e.to_string(),
                })?;
            if derived.script_pubkey() != expected_spk {
                return Err(PlannerError::InvalidUtxoData {
                    outpoint: u.outpoint.clone(),
                    reason: "UTXO descriptor scriptPubKey does not match UTXO scriptPubKey"
                        .to_string(),
                });
            }
        }
    }

    for (out_idx, target) in outputs.iter().enumerate() {
        if let Some((desc_str, child_idx)) = target.descriptor {
            let definite =
                parse_definite_descriptor(desc_str, Some(child_idx)).map_err(|reason| {
                    PlannerError::SanityCheckFailed(format!(
                        "invalid output {out_idx} descriptor: {reason}"
                    ))
                })?;
            let derived = psbt.outputs[out_idx]
                .update_with_descriptor_unchecked(&definite)
                .map_err(|e| PlannerError::SanityCheckFailed(e.to_string()))?;
            if derived.script_pubkey() != psbt.unsigned_tx.output[out_idx].script_pubkey {
                return Err(PlannerError::SanityCheckFailed(format!(
                    "output {out_idx} descriptor scriptPubKey mismatch"
                )));
            }
        }
    }

    validate_psbt_sanity(&psbt, dust_threshold_sat, max_fee_sat)?;
    Ok(psbt)
}

/// Validate strict security and safety invariants on a generated unsigned BIP 174 [`Psbt`].
pub fn validate_psbt_sanity(
    psbt: &Psbt,
    dust_threshold_sat: u64,
    max_fee_sat: Option<u64>,
) -> Result<(), PlannerError> {
    if psbt.inputs.is_empty() || psbt.unsigned_tx.output.is_empty() {
        return Err(PlannerError::SanityCheckFailed(
            "PSBT must contain at least one input and one output".to_string(),
        ));
    }

    let mut total_in: u64 = 0;
    for (idx, input) in psbt.inputs.iter().enumerate() {
        if input.final_script_sig.is_some()
            || input.final_script_witness.is_some()
            || !input.partial_sigs.is_empty()
            || input.tap_key_sig.is_some()
        {
            return Err(PlannerError::SanityCheckFailed(format!(
                "input {idx} contains signature data; zero-custody PSBTs must be strictly unsigned"
            )));
        }
        let wutxo = input.witness_utxo.as_ref().ok_or_else(|| {
            PlannerError::SanityCheckFailed(format!("input {idx} missing witness_utxo"))
        })?;
        if let Some(rs) = &input.redeem_script {
            if !wutxo.script_pubkey.is_p2sh() || rs.to_p2sh() != wutxo.script_pubkey {
                return Err(PlannerError::SanityCheckFailed(format!(
                    "input {idx} redeem_script does not match P2SH scriptPubKey"
                )));
            }
            if let Some(ws) = &input.witness_script {
                if !rs.is_p2wsh() || ws.to_p2wsh() != *rs {
                    return Err(PlannerError::SanityCheckFailed(format!(
                        "input {idx} witness_script does not match nested P2SH-P2WSH redeem_script"
                    )));
                }
            }
        } else if let Some(ws) = &input.witness_script {
            if !wutxo.script_pubkey.is_p2wsh() || ws.to_p2wsh() != wutxo.script_pubkey {
                return Err(PlannerError::SanityCheckFailed(format!(
                    "input {idx} witness_script does not match P2WSH scriptPubKey"
                )));
            }
        }
        total_in = total_in.saturating_add(wutxo.value.to_sat());
    }

    let mut total_out: u64 = 0;
    for (idx, out) in psbt.unsigned_tx.output.iter().enumerate() {
        let val = out.value.to_sat();
        if val < dust_threshold_sat {
            return Err(PlannerError::SanityCheckFailed(format!(
                "output {idx} value ({val} sat) is below dust floor ({dust_threshold_sat} sat)"
            )));
        }
        let assessment = classify_script(&out.script_pubkey, &AddressSpendHistory::default(), None);
        if matches!(
            assessment.script_class,
            ScriptClass::P2tr
                | ScriptClass::P2pk
                | ScriptClass::P2ms
                | ScriptClass::NonSpendable
                | ScriptClass::AnchorAnyoneCanSpend
        ) {
            return Err(PlannerError::SanityCheckFailed(format!(
                "output {idx} uses disallowed script class {:?}",
                assessment.script_class
            )));
        }
        total_out = total_out.saturating_add(val);
    }

    if total_out >= total_in {
        return Err(PlannerError::SanityCheckFailed(
            "PSBT fee is zero or negative".to_string(),
        ));
    }

    let fee = total_in - total_out;
    if let Some(cap) = max_fee_sat {
        if fee > cap {
            return Err(PlannerError::FeeExceedsCap {
                batch_id: 0,
                fee_sat: fee,
                cap_sat: cap,
            });
        }
    }

    Ok(())
}

/// Build an outpoint -> `script_pubkey_hex` lookup map from an [`pq_core::AuditSnapshot`].
pub fn script_map_from_snapshot(snapshot: &pq_core::AuditSnapshot) -> BTreeMap<String, String> {
    snapshot
        .utxos
        .iter()
        .map(|u| (u.outpoint.clone(), u.script_pubkey_hex.clone()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use pq_core::{audit_snapshot, AuditSnapshot, Bip329Record, Bip329Type, UtxoRecord};

    const DEST_XPUB: &str = "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8";
    const TXID_A: &str = "1111111111111111111111111111111111111111111111111111111111111111";
    const TXID_B: &str = "2222222222222222222222222222222222222222222222222222222222222222";
    const TXID_C: &str = "3333333333333333333333333333333333333333333333333333333333333333";

    fn sample_snapshot() -> AuditSnapshot {
        AuditSnapshot {
            network: "bitcoin".to_string(),
            utxos: vec![
                // Cluster A: KYC Exchange (Taproot -> CRITICAL)
                UtxoRecord {
                    outpoint: format!("{TXID_A}:0"),
                    value_sat: 500_000,
                    script_pubkey_hex:
                        "5120a398a6f7f98d0db24a4288a9024c68617a368a4d5c9f1f565656565656565656"
                            .to_string(),
                    address: Some(
                        "bc1p5d7rjq7g6rdk2yhzks9smlaqtedr4dekq08ge8ztwac72sfr9rusxg3297"
                            .to_string(),
                    ),
                    descriptor_hint: None,
                    descriptor: None,
                    spend_history: AddressSpendHistory::default(),
                    label: None,
                },
                // Cluster B: Non-KYC Peer (Reused P2WPKH -> HIGH)
                UtxoRecord {
                    outpoint: format!("{TXID_B}:1"),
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
                // Dust UTXO in Cluster A (500 sat at 10 sat/vB * 58 vB = 580 sat fee -> uneconomical!)
                UtxoRecord {
                    outpoint: format!("{TXID_C}:0"),
                    value_sat: 500,
                    script_pubkey_hex:
                        "5120a398a6f7f98d0db24a4288a9024c68617a368a4d5c9f1f565656565656565656"
                            .to_string(),
                    address: None,
                    descriptor_hint: None,
                    descriptor: None,
                    spend_history: AddressSpendHistory::default(),
                    label: Some("kyc-vault".to_string()),
                },
            ],
            labels: vec![
                Bip329Record {
                    record_type: Bip329Type::Output,
                    reference: format!("{TXID_A}:0"),
                    label: Some("kyc-vault".to_string()),
                    origin: None,
                    spendable: Some(true),
                },
                Bip329Record {
                    record_type: Bip329Type::Output,
                    reference: format!("{TXID_B}:1"),
                    label: Some("p2p-coinjoin".to_string()),
                    origin: None,
                    spendable: Some(true),
                },
            ],
            descriptor_warnings: vec![],
        }
    }

    #[test]
    fn isolates_bip329_privacy_clusters_filters_dust_and_builds_valid_psbts() {
        let snap = sample_snapshot();
        let summary = audit_snapshot(&snap);
        let raw_scripts = script_map_from_snapshot(&snap);
        let mut cfg = MigrationPlanConfig::new(format!("wpkh({DEST_XPUB}/<0;1>/*)"), 10);
        cfg.max_fee_sat = Some(10_000);

        let plan = build_migration_plan(&summary, &raw_scripts, &cfg).unwrap();

        // Cluster A and Cluster B must NEVER be merged into one PSBT.
        assert_eq!(plan.batches.len(), 2);
        assert_eq!(plan.batches[0].cluster, "label:kyc-vault");
        assert_eq!(plan.batches[1].cluster, "label:p2p-coinjoin");
        assert_ne!(
            plan.batches[0].destination_address,
            plan.batches[1].destination_address
        );

        // Dust UTXO (500 sat <= 580 sat marginal fee) must be skipped cleanly.
        assert_eq!(plan.skipped_utxos.len(), 1);
        assert_eq!(plan.skipped_utxos[0].value_sat, 500);

        // Parse Base64 & binary PSBT outputs and verify zero signatures + non-Taproot destination.
        for batch in &plan.batches {
            let decoded_b64 = Psbt::from_str(&batch.psbt_base64).expect("valid base64 PSBT");
            let decoded_bin = Psbt::deserialize(&batch.psbt_bytes).expect("valid binary PSBT");
            assert_eq!(decoded_b64.unsigned_tx, decoded_bin.unsigned_tx);
            assert_eq!(decoded_bin.unsigned_tx.output.len(), 1);
            assert!(decoded_bin.unsigned_tx.output[0].script_pubkey.is_p2wpkh());
            validate_psbt_sanity(&decoded_bin, DEFAULT_DUST_THRESHOLD_SAT, cfg.max_fee_sat)
                .unwrap();
        }
    }

    #[test]
    fn rejects_taproot_destination_and_taproot_change_descriptors() {
        let snap = sample_snapshot();
        let summary = audit_snapshot(&snap);
        let raw_scripts = script_map_from_snapshot(&snap);

        let bad_dest = MigrationPlanConfig::new(format!("tr({DEST_XPUB}/0/*)"), 10);
        assert!(matches!(
            build_migration_plan(&summary, &raw_scripts, &bad_dest),
            Err(PlannerError::UnsafeDescriptor {
                role: "destination",
                ..
            })
        ));

        let mut bad_change = MigrationPlanConfig::new(format!("wpkh({DEST_XPUB}/0/*)"), 10);
        bad_change.change_descriptor = Some(format!("tr({DEST_XPUB}/1/*)"));
        assert!(matches!(
            build_migration_plan(&summary, &raw_scripts, &bad_change),
            Err(PlannerError::UnsafeDescriptor { role: "change", .. })
        ));
    }

    #[test]
    fn enforces_change_output_hygiene_when_change_is_created() {
        let snap = sample_snapshot();
        let summary = audit_snapshot(&snap);
        let raw_scripts = script_map_from_snapshot(&snap);
        let (dest_spk, _) =
            derive_watch_only_address(&format!("wpkh({DEST_XPUB}/0/*)"), 0, Network::Bitcoin)
                .unwrap();

        let u0 = &summary.utxos[0]; // 500,000 sat

        // Reject Taproot change descriptor.
        let bad_ch = format!("tr({DEST_XPUB}/1/*)");
        let err = build_unsigned_psbt_with_change(
            &[u0],
            &raw_scripts,
            &ChangePsbtRequest {
                dest_spk: dest_spk.clone(),
                send_amount_sat: 200_000,
                change_descriptor: Some(&bad_ch),
                change_index: 0,
                network: Network::Bitcoin,
                fee_sat: 1_500,
                dust_threshold_sat: DEFAULT_DUST_THRESHOLD_SAT,
                max_fee_sat: Some(10_000),
            },
        )
        .unwrap_err();
        assert!(matches!(
            err,
            PlannerError::UnsafeDescriptor { role: "change", .. }
        ));

        // Valid fresh P2WPKH change descriptor succeeds and produces 2 non-Taproot outputs.
        let safe_ch = format!("wpkh([deadbeef/84'/0'/0']{DEST_XPUB}/1/*)");
        let psbt = build_unsigned_psbt_with_change(
            &[u0],
            &raw_scripts,
            &ChangePsbtRequest {
                dest_spk,
                send_amount_sat: 200_000,
                change_descriptor: Some(&safe_ch),
                change_index: 4,
                network: Network::Bitcoin,
                fee_sat: 1_500,
                dust_threshold_sat: DEFAULT_DUST_THRESHOLD_SAT,
                max_fee_sat: Some(10_000),
            },
        )
        .unwrap();
        assert_eq!(psbt.unsigned_tx.output.len(), 2);
        assert!(psbt.unsigned_tx.output[0].script_pubkey.is_p2wpkh());
        assert!(psbt.unsigned_tx.output[1].script_pubkey.is_p2wpkh());
        assert_eq!(psbt.unsigned_tx.output[1].value.to_sat(), 298_500);
        // Hardware wallets require bip32_derivation on change output to verify change ownership.
        assert_eq!(psbt.outputs[1].bip32_derivation.len(), 1);
        let (fp, path) = psbt.outputs[1].bip32_derivation.values().next().unwrap();
        assert_eq!(fp.to_string(), "deadbeef");
        assert_eq!(path.to_string(), "84'/0'/0'/1/4");
    }

    #[test]
    fn populates_hardware_wallet_psbt_metadata_from_descriptors() {
        use bitcoin::hex::DisplayHex;

        let d_sh_wpkh = format!("sh(wpkh([11112222/49'/0'/0']{DEST_XPUB}/0/1))");
        let d_wsh = format!(
            "wsh(sortedmulti(2,[33334444/48'/0'/0'/2']{DEST_XPUB}/0/2,[55556666/48'/0'/0'/2']{DEST_XPUB}/1/2))"
        );
        let d_sh_wsh = format!("sh(wsh(multi(1,[77778888/48'/0'/0'/1']{DEST_XPUB}/0/3)))");
        let d_tr = format!("tr([9999aaaa/86'/0'/0']{DEST_XPUB}/0/0)");

        let spk_sh_wpkh = derive_watch_only_address(&d_sh_wpkh, 0, Network::Bitcoin)
            .unwrap()
            .0;
        let spk_wsh = derive_watch_only_address(&d_wsh, 0, Network::Bitcoin)
            .unwrap()
            .0;
        let spk_sh_wsh = derive_watch_only_address(&d_sh_wsh, 0, Network::Bitcoin)
            .unwrap()
            .0;
        let spk_tr = derive_watch_only_address(&d_tr, 0, Network::Bitcoin)
            .unwrap()
            .0;

        let snap = AuditSnapshot {
            network: "bitcoin".to_string(),
            utxos: vec![
                UtxoRecord {
                    outpoint: format!("{TXID_A}:0"),
                    value_sat: 200_000,
                    script_pubkey_hex: spk_sh_wpkh.as_bytes().to_lower_hex_string(),
                    address: None,
                    descriptor_hint: Some(pq_core::DescriptorHint::NestedWpkh),
                    descriptor: Some(d_sh_wpkh),
                    spend_history: AddressSpendHistory::default(),
                    label: Some("hw-interop".to_string()),
                },
                UtxoRecord {
                    outpoint: format!("{TXID_B}:0"),
                    value_sat: 300_000,
                    script_pubkey_hex: spk_wsh.as_bytes().to_lower_hex_string(),
                    address: None,
                    descriptor_hint: Some(pq_core::DescriptorHint::MultisigOrScript),
                    descriptor: Some(d_wsh),
                    spend_history: AddressSpendHistory {
                        confirmed_spend_count: 1,
                        has_unconfirmed_spend: false,
                    },
                    label: Some("hw-interop".to_string()),
                },
                UtxoRecord {
                    outpoint: format!("{TXID_C}:0"),
                    value_sat: 400_000,
                    script_pubkey_hex: spk_sh_wsh.as_bytes().to_lower_hex_string(),
                    address: None,
                    descriptor_hint: Some(pq_core::DescriptorHint::NestedWsh),
                    descriptor: Some(d_sh_wsh),
                    spend_history: AddressSpendHistory::default(),
                    label: Some("hw-interop".to_string()),
                },
                UtxoRecord {
                    outpoint: format!("{TXID_A}:1"),
                    value_sat: 500_000,
                    script_pubkey_hex: spk_tr.as_bytes().to_lower_hex_string(),
                    address: None,
                    descriptor_hint: None,
                    descriptor: Some(d_tr),
                    spend_history: AddressSpendHistory::default(),
                    label: Some("hw-interop".to_string()),
                },
            ],
            labels: vec![],
            descriptor_warnings: vec![],
        };

        let summary = audit_snapshot(&snap);
        let raw_scripts = script_map_from_snapshot(&snap);
        let inputs: Vec<&AssessedUtxo> = summary.utxos.iter().collect();

        let dest_wsh = format!(
            "wsh(sortedmulti(2,[33334444/48'/0'/0'/2']{DEST_XPUB}/0/*,[55556666/48'/0'/0'/2']{DEST_XPUB}/1/*))"
        );
        let change_wsh = format!(
            "wsh(sortedmulti(2,[33334444/48'/0'/0'/2']{DEST_XPUB}/2/*,[55556666/48'/0'/0'/2']{DEST_XPUB}/3/*))"
        );
        let (dest_spk, _) = derive_watch_only_address(&dest_wsh, 0, Network::Bitcoin).unwrap();

        let mut psbt = build_unsigned_psbt_with_change(
            &inputs,
            &raw_scripts,
            &ChangePsbtRequest {
                dest_spk,
                send_amount_sat: 1_000_000,
                change_descriptor: Some(&change_wsh),
                change_index: 7,
                network: Network::Bitcoin,
                fee_sat: 5_000,
                dust_threshold_sat: DEFAULT_DUST_THRESHOLD_SAT,
                max_fee_sat: Some(20_000),
            },
        )
        .unwrap();
        attach_output_descriptor(&mut psbt, 0, &dest_wsh, 0).unwrap();

        // Input 0: P2SH-P2WPKH
        assert!(psbt.inputs[0].witness_utxo.is_some());
        assert!(psbt.inputs[0].redeem_script.as_ref().unwrap().is_p2wpkh());
        assert!(psbt.inputs[0].witness_script.is_none());
        assert_eq!(psbt.inputs[0].bip32_derivation.len(), 1);
        let (_, path0) = psbt.inputs[0].bip32_derivation.values().next().unwrap();
        assert_eq!(path0.to_string(), "49'/0'/0'/0/1");

        // Input 1: Native P2WSH 2-of-2 multisig
        assert!(psbt.inputs[1].witness_utxo.is_some());
        assert!(psbt.inputs[1].redeem_script.is_none());
        assert!(psbt.inputs[1].witness_script.is_some());
        assert_eq!(psbt.inputs[1].bip32_derivation.len(), 2);

        // Input 2: Nested P2SH-P2WSH
        assert!(psbt.inputs[2].witness_utxo.is_some());
        assert!(psbt.inputs[2].redeem_script.as_ref().unwrap().is_p2wsh());
        assert!(psbt.inputs[2].witness_script.is_some());
        assert_eq!(psbt.inputs[2].bip32_derivation.len(), 1);

        // Input 3: Taproot (witness_utxo + tap_internal_key + tap_key_origins)
        assert!(psbt.inputs[3].witness_utxo.is_some());
        assert!(psbt.inputs[3].tap_internal_key.is_some());
        assert_eq!(psbt.inputs[3].tap_key_origins.len(), 1);

        // Output 0 (destination P2WSH) & Output 1 (change P2WSH) both carry witness_script + bip32_derivation
        assert!(psbt.outputs[0].witness_script.is_some());
        assert_eq!(psbt.outputs[0].bip32_derivation.len(), 2);
        assert!(psbt.outputs[1].witness_script.is_some());
        assert_eq!(psbt.outputs[1].bip32_derivation.len(), 2);

        // Migration plan builder also populates output 0 descriptor metadata automatically.
        let mut cfg = MigrationPlanConfig::new(dest_wsh, 10);
        cfg.min_risk = RiskTier::Low;
        let plan = build_migration_plan(&summary, &raw_scripts, &cfg).unwrap();
        assert_eq!(plan.batches.len(), 1);
        let decoded = Psbt::deserialize(&plan.batches[0].psbt_bytes).unwrap();
        assert!(decoded.outputs[0].witness_script.is_some());
        assert_eq!(decoded.outputs[0].bip32_derivation.len(), 2);
    }

    #[test]
    fn rejects_private_key_in_destination_descriptor() {
        let snap = sample_snapshot();
        let summary = audit_snapshot(&snap);
        let raw_scripts = script_map_from_snapshot(&snap);
        let bad = MigrationPlanConfig::new(
            "wpkh(xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi/0/*)",
            10,
        );
        assert!(matches!(
            build_migration_plan(&summary, &raw_scripts, &bad),
            Err(PlannerError::Core(PqCoreError::PrivateKeyRejected {
                kind: "xprv"
            }))
        ));
    }
}
