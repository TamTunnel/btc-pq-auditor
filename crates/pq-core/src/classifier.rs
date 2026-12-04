// SPDX-License-Identifier: Apache-2.0

//! Deterministic Bitcoin script and address quantum-exposure classifier.

use std::str::FromStr;

use bitcoin::address::NetworkUnchecked;
use bitcoin::hex::FromHex;
use bitcoin::opcodes::all::{OP_CHECKMULTISIG, OP_PUSHNUM_1, OP_PUSHNUM_16};
use bitcoin::script::Instruction;
use bitcoin::{Address, Network, PublicKey, Script, ScriptBuf};

use crate::types::{
    ensure_no_private_material, AddressSpendHistory, DescriptorHint, ExposureVector, PqCoreError,
    RiskTier, ScriptClass, UtxoAssessment,
};

/// Exact scriptPubKey bytes for BIP/Bitcoin Core v28+ Pay-to-Anchor (`OP_1 <0x4e73>`).
const P2A_BYTES: [u8; 4] = [0x51, 0x02, 0x4e, 0x73];

/// Classify a Bitcoin locking script (`scriptPubKey`) combined with spend/mempool history.
pub fn classify_script(
    script: &Script,
    history: &AddressSpendHistory,
    hint: Option<DescriptorHint>,
) -> UtxoAssessment {
    if script.is_op_return() {
        return UtxoAssessment {
            script_class: ScriptClass::NonSpendable,
            risk_tier: RiskTier::None,
            exposure_vector: ExposureVector::NonSpendable,
            is_long_range_exposed: false,
            is_migratable: false,
            explanation: "Provably unspendable OP_RETURN data carrier; no funds or keys at risk."
                .to_string(),
        };
    }

    if script.as_bytes() == P2A_BYTES {
        return UtxoAssessment {
            script_class: ScriptClass::AnchorAnyoneCanSpend,
            risk_tier: RiskTier::None,
            exposure_vector: ExposureVector::AnyoneCanSpend,
            is_long_range_exposed: false,
            is_migratable: false,
            explanation:
                "Pay-to-Anchor (P2A, OP_1 <0x4e73>) anyone-can-spend CPFP anchor; no public key exposure."
                    .to_string(),
        };
    }

    if script.is_p2pk() {
        return UtxoAssessment {
            script_class: ScriptClass::P2pk,
            risk_tier: RiskTier::Critical,
            exposure_vector: ExposureVector::LongRangeScriptPubKey,
            is_long_range_exposed: true,
            is_migratable: true,
            explanation:
                "P2PK embeds a raw public key directly in scriptPubKey (permanent Long-Range quantum exposure)."
                    .to_string(),
        };
    }

    if is_bare_multisig(script) {
        return UtxoAssessment {
            script_class: ScriptClass::P2ms,
            risk_tier: RiskTier::Critical,
            exposure_vector: ExposureVector::LongRangeScriptPubKey,
            is_long_range_exposed: true,
            is_migratable: true,
            explanation:
                "Bare multisig (P2MS) embeds raw public keys directly in scriptPubKey (permanent Long-Range quantum exposure)."
                    .to_string(),
        };
    }

    if script.is_p2tr() {
        return UtxoAssessment {
            script_class: ScriptClass::P2tr,
            risk_tier: RiskTier::Critical,
            exposure_vector: ExposureVector::LongRangeScriptPubKey,
            is_long_range_exposed: true,
            is_migratable: true,
            explanation:
                "P2TR (Taproot) encodes a 32-byte tweaked public key Q directly in scriptPubKey. Both key-path and script-path (even NUMS) outputs are Long-Range exposed."
                    .to_string(),
        };
    }

    if script.is_p2pkh() {
        return classify_hashed(
            ScriptClass::P2pkh,
            false,
            history,
            "P2PKH (HASH160 of public key)",
        );
    }

    if script.is_p2wpkh() {
        return classify_hashed(
            ScriptClass::P2wpkh,
            false,
            history,
            "P2WPKH (SegWit v0 HASH160 of public key)",
        );
    }

    if script.is_p2sh() {
        let (class, is_complex, label) = match hint {
            Some(DescriptorHint::NestedWpkh) => (
                ScriptClass::P2shP2wpkh,
                false,
                "Nested SegWit P2SH-P2WPKH (HASH160)",
            ),
            Some(DescriptorHint::NestedWsh) => (
                ScriptClass::P2shP2wsh,
                true,
                "Nested SegWit P2SH-P2WSH (multisig/script hash)",
            ),
            Some(DescriptorHint::MultisigOrScript) => {
                (ScriptClass::P2sh, true, "P2SH (multisig/script hash)")
            }
            None => (
                ScriptClass::P2sh,
                true,
                "P2SH (unknown inner redeemScript; assumed script/multisig)",
            ),
        };
        return classify_hashed(class, is_complex, history, label);
    }

    if script.is_p2wsh() {
        return classify_hashed(
            ScriptClass::P2wsh,
            true,
            history,
            "P2WSH (SegWit v0 SHA256 of witness script)",
        );
    }

    if let Some(version) = script.witness_version() {
        return UtxoAssessment {
            script_class: ScriptClass::UnknownWitness {
                version: version.to_num(),
            },
            risk_tier: RiskTier::Unknown,
            exposure_vector: ExposureVector::Unknown,
            is_long_range_exposed: false,
            is_migratable: false,
            explanation: format!(
                "Unrecognized witness v{} program (excluding P2A); may represent a future soft fork (e.g., BIP 360) or non-standard output.",
                version.to_num()
            ),
        };
    }

    UtxoAssessment {
        script_class: ScriptClass::Unknown,
        risk_tier: RiskTier::Unknown,
        exposure_vector: ExposureVector::Unknown,
        is_long_range_exposed: false,
        is_migratable: false,
        explanation: "Non-standard locking script; manual cryptographic inspection required."
            .to_string(),
    }
}

/// Classify a hashed output (`P2PKH`, `P2WPKH`, `P2SH`, `P2WSH`) using reuse and mempool state.
fn classify_hashed(
    script_class: ScriptClass,
    is_complex_script: bool,
    history: &AddressSpendHistory,
    label: &str,
) -> UtxoAssessment {
    if history.confirmed_spend_count > 0 {
        return UtxoAssessment {
            script_class,
            risk_tier: RiskTier::High,
            exposure_vector: ExposureVector::LongRangeHistoricalSpend,
            is_long_range_exposed: true,
            is_migratable: true,
            explanation: format!(
                "{label} was previously spent from ({} confirmed spend(s)), permanently exposing its public key(s) on-chain (Long-Range exposure).",
                history.confirmed_spend_count
            ),
        };
    }

    if history.has_unconfirmed_spend {
        return UtxoAssessment {
            script_class,
            risk_tier: RiskTier::High,
            exposure_vector: ExposureVector::ActiveMempoolSpend,
            is_long_range_exposed: false,
            is_migratable: true,
            explanation: format!(
                "{label} has an unconfirmed spend in the mempool, actively exposing its public key(s) right now."
            ),
        };
    }

    if is_complex_script {
        return UtxoAssessment {
            script_class,
            risk_tier: RiskTier::Medium,
            exposure_vector: ExposureVector::ShortRangeOnly,
            is_long_range_exposed: false,
            is_migratable: true,
            explanation: format!(
                "Fresh unspent {label}: public keys hidden behind hash (Short-Range only), but multi-party/script coordination increases emergency migration friction."
            ),
        };
    }

    UtxoAssessment {
        script_class,
        risk_tier: RiskTier::Low,
        exposure_vector: ExposureVector::ShortRangeOnly,
        is_long_range_exposed: false,
        is_migratable: true,
        explanation: format!(
            "Fresh unspent {label}: public key hidden behind hash; exposed only in mempool during spend (Short-Range only)."
        ),
    }
}

/// Detect standard bare multisig scripts: `OP_M <pk1> ... <pkN> OP_N OP_CHECKMULTISIG`.
fn is_bare_multisig(script: &Script) -> bool {
    let Ok(instructions) = script.instructions().collect::<Result<Vec<_>, _>>() else {
        return false;
    };
    if instructions.len() < 4 {
        return false;
    }

    let Some(m) = parse_small_int(&instructions[0]) else {
        return false;
    };
    let last = instructions.len() - 1;
    if instructions[last] != Instruction::Op(OP_CHECKMULTISIG) {
        return false;
    }
    let Some(n) = parse_small_int(&instructions[last - 1]) else {
        return false;
    };
    if m == 0 || n == 0 || m > n || n > 20 {
        return false;
    }

    let key_slice = &instructions[1..last - 1];
    if key_slice.len() != usize::from(n) {
        return false;
    }

    key_slice.iter().all(|inst| match inst {
        Instruction::PushBytes(bytes) => PublicKey::from_slice(bytes.as_bytes()).is_ok(),
        Instruction::Op(_) => false,
    })
}

fn parse_small_int(inst: &Instruction<'_>) -> Option<u8> {
    match inst {
        Instruction::Op(op) => {
            let code = op.to_u8();
            if code >= OP_PUSHNUM_1.to_u8() && code <= OP_PUSHNUM_16.to_u8() {
                Some(code - OP_PUSHNUM_1.to_u8() + 1)
            } else {
                None
            }
        }
        Instruction::PushBytes(bytes) if bytes.len() == 1 => {
            let val = bytes.as_bytes()[0];
            if (17..=20).contains(&val) {
                Some(val)
            } else {
                None
            }
        }
        _ => None,
    }
}

/// Classify a Bitcoin address string (mainnet, testnet, signet, or regtest).
pub fn classify_address(
    address_str: &str,
    expected_network: Option<Network>,
    history: &AddressSpendHistory,
    hint: Option<DescriptorHint>,
) -> Result<UtxoAssessment, PqCoreError> {
    ensure_no_private_material(address_str)?;
    let trimmed = address_str.trim();
    let unchecked = Address::<NetworkUnchecked>::from_str(trimmed)
        .map_err(|e| PqCoreError::InvalidTarget(format!("invalid Bitcoin address: {e}")))?;

    let checked = match expected_network {
        Some(net) => unchecked.require_network(net).map_err(|e| {
            PqCoreError::InvalidTarget(format!("address network mismatch for {net}: {e}"))
        })?,
        None => unchecked.assume_checked(),
    };

    Ok(classify_script(&checked.script_pubkey(), history, hint))
}

/// Classify a hex-encoded `scriptPubKey`.
pub fn classify_script_hex(
    script_hex: &str,
    history: &AddressSpendHistory,
    hint: Option<DescriptorHint>,
) -> Result<UtxoAssessment, PqCoreError> {
    ensure_no_private_material(script_hex)?;
    let trimmed = script_hex.trim().trim_start_matches("0x");
    let bytes = Vec::<u8>::from_hex(trimmed)
        .map_err(|e| PqCoreError::InvalidTarget(format!("invalid scriptPubKey hex: {e}")))?;
    let script = ScriptBuf::from_bytes(bytes);
    Ok(classify_script(&script, history, hint))
}

/// Classify either a Bitcoin address or a raw hex `scriptPubKey`.
pub fn classify_input_str(
    target: &str,
    history: &AddressSpendHistory,
    hint: Option<DescriptorHint>,
) -> Result<UtxoAssessment, PqCoreError> {
    ensure_no_private_material(target)?;
    let trimmed = target.trim();
    if let Ok(assessment) = classify_address(trimmed, None, history, hint) {
        return Ok(assessment);
    }
    classify_script_hex(trimmed, history, hint)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::hashes::Hash;
    use bitcoin::key::UntweakedPublicKey;
    use bitcoin::opcodes::all::OP_RETURN;
    use bitcoin::script::Builder;
    use bitcoin::secp256k1::{Secp256k1, SecretKey};
    use bitcoin::{PubkeyHash, ScriptHash, WPubkeyHash, WScriptHash, WitnessVersion};

    fn sample_pubkey() -> PublicKey {
        // Deterministic test public key derived from fixed test scalar 1 (never a real wallet key).
        let secp = Secp256k1::new();
        let sk = SecretKey::from_slice(&[1u8; 32]).expect("valid test scalar");
        let pk = bitcoin::secp256k1::PublicKey::from_secret_key(&secp, &sk);
        PublicKey::new(pk)
    }

    fn fresh() -> AddressSpendHistory {
        AddressSpendHistory::default()
    }

    fn reused(count: u64) -> AddressSpendHistory {
        AddressSpendHistory {
            confirmed_spend_count: count,
            has_unconfirmed_spend: false,
        }
    }

    #[test]
    fn rejects_private_keys_and_wif() {
        assert!(matches!(
            classify_input_str("xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi", &fresh(), None),
            Err(PqCoreError::PrivateKeyRejected { kind: "xprv" })
        ));
        assert!(matches!(
            classify_input_str(
                "5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ",
                &fresh(),
                None
            ),
            Err(PqCoreError::PrivateKeyRejected { kind: "WIF" })
        ));
    }

    #[test]
    fn classifies_p2pk_as_critical() {
        let script = ScriptBuf::new_p2pk(&sample_pubkey());
        let res = classify_script(&script, &fresh(), None);
        assert_eq!(res.script_class, ScriptClass::P2pk);
        assert_eq!(res.risk_tier, RiskTier::Critical);
        assert_eq!(res.exposure_vector, ExposureVector::LongRangeScriptPubKey);
        assert!(res.is_long_range_exposed);
        assert!(res.is_migratable);
    }

    #[test]
    fn classifies_bare_multisig_as_critical() {
        let pk = sample_pubkey();
        let script = Builder::new()
            .push_int(1)
            .push_key(&pk)
            .push_key(&pk)
            .push_int(2)
            .push_opcode(OP_CHECKMULTISIG)
            .into_script();
        let res = classify_script(&script, &fresh(), None);
        assert_eq!(res.script_class, ScriptClass::P2ms);
        assert_eq!(res.risk_tier, RiskTier::Critical);
        assert_eq!(res.exposure_vector, ExposureVector::LongRangeScriptPubKey);
    }

    #[test]
    fn classifies_all_p2tr_as_critical_even_unspent() {
        let secp = Secp256k1::new();
        let internal_key = UntweakedPublicKey::from(sample_pubkey().inner);
        let script = ScriptBuf::new_p2tr(&secp, internal_key, None);
        let res = classify_script(&script, &fresh(), None);
        assert_eq!(res.script_class, ScriptClass::P2tr);
        assert_eq!(res.risk_tier, RiskTier::Critical);
        assert_eq!(res.exposure_vector, ExposureVector::LongRangeScriptPubKey);
        assert!(res.explanation.contains("NUMS"));
    }

    #[test]
    fn classifies_fresh_vs_reused_vs_mempool_p2wpkh() {
        let pk = sample_pubkey();
        let wpkh = WPubkeyHash::hash(&pk.to_bytes());
        let script = ScriptBuf::new_p2wpkh(&wpkh);

        let low = classify_script(&script, &fresh(), None);
        assert_eq!(low.script_class, ScriptClass::P2wpkh);
        assert_eq!(low.risk_tier, RiskTier::Low);
        assert_eq!(low.exposure_vector, ExposureVector::ShortRangeOnly);
        assert!(!low.is_long_range_exposed);

        let high_reuse = classify_script(&script, &reused(2), None);
        assert_eq!(high_reuse.risk_tier, RiskTier::High);
        assert_eq!(
            high_reuse.exposure_vector,
            ExposureVector::LongRangeHistoricalSpend
        );
        assert!(high_reuse.is_long_range_exposed);

        let high_mempool = classify_script(
            &script,
            &AddressSpendHistory {
                confirmed_spend_count: 0,
                has_unconfirmed_spend: true,
            },
            None,
        );
        assert_eq!(high_mempool.risk_tier, RiskTier::High);
        assert_eq!(
            high_mempool.exposure_vector,
            ExposureVector::ActiveMempoolSpend
        );
        assert!(!high_mempool.is_long_range_exposed);
    }

    #[test]
    fn classifies_p2pkh_and_nested_segwit_hints() {
        let pk = sample_pubkey();
        let pkh = PubkeyHash::hash(&pk.to_bytes());
        let p2pkh_res = classify_script(&ScriptBuf::new_p2pkh(&pkh), &fresh(), None);
        assert_eq!(p2pkh_res.script_class, ScriptClass::P2pkh);
        assert_eq!(p2pkh_res.risk_tier, RiskTier::Low);

        let sh = ScriptHash::hash(&[0x00, 0x14]);
        let p2sh_script = ScriptBuf::new_p2sh(&sh);

        let nested_single =
            classify_script(&p2sh_script, &fresh(), Some(DescriptorHint::NestedWpkh));
        assert_eq!(nested_single.script_class, ScriptClass::P2shP2wpkh);
        assert_eq!(nested_single.risk_tier, RiskTier::Low);

        let nested_wsh = classify_script(&p2sh_script, &fresh(), Some(DescriptorHint::NestedWsh));
        assert_eq!(nested_wsh.script_class, ScriptClass::P2shP2wsh);
        assert_eq!(nested_wsh.risk_tier, RiskTier::Medium);

        let reused_nested =
            classify_script(&p2sh_script, &reused(1), Some(DescriptorHint::NestedWpkh));
        assert_eq!(reused_nested.risk_tier, RiskTier::High);
        assert_eq!(
            reused_nested.exposure_vector,
            ExposureVector::LongRangeHistoricalSpend
        );

        let mempool_nested = classify_script(
            &p2sh_script,
            &AddressSpendHistory {
                confirmed_spend_count: 0,
                has_unconfirmed_spend: true,
            },
            Some(DescriptorHint::NestedWpkh),
        );
        assert_eq!(mempool_nested.risk_tier, RiskTier::High);
        assert_eq!(
            mempool_nested.exposure_vector,
            ExposureVector::ActiveMempoolSpend
        );
    }

    #[test]
    fn classifies_p2wsh_fresh_vs_reused() {
        let wsh = WScriptHash::hash(&[0x51]);
        let script = ScriptBuf::new_p2wsh(&wsh);

        let fresh_res = classify_script(&script, &fresh(), None);
        assert_eq!(fresh_res.script_class, ScriptClass::P2wsh);
        assert_eq!(fresh_res.risk_tier, RiskTier::Medium);

        let reused_res = classify_script(&script, &reused(1), None);
        assert_eq!(reused_res.risk_tier, RiskTier::High);
    }

    #[test]
    fn classifies_p2a_op_return_and_witness_v2_per_constraints() {
        // P2A: OP_1 <0x4e73>
        let p2a_res = classify_script_hex("51024e73", &fresh(), None).expect("valid p2a hex");
        assert_eq!(p2a_res.script_class, ScriptClass::AnchorAnyoneCanSpend);
        assert_eq!(p2a_res.risk_tier, RiskTier::None);
        assert_eq!(p2a_res.exposure_vector, ExposureVector::AnyoneCanSpend);
        assert!(!p2a_res.is_migratable);
        assert_eq!(
            serde_json::to_string(&p2a_res.script_class).unwrap(),
            "\"ANCHOR_ANYONE_CAN_SPEND\""
        );

        // OP_RETURN
        let op_ret = Builder::new()
            .push_opcode(OP_RETURN)
            .push_slice([1, 2, 3])
            .into_script();
        let op_ret_res = classify_script(&op_ret, &fresh(), None);
        assert_eq!(op_ret_res.script_class, ScriptClass::NonSpendable);
        assert_eq!(op_ret_res.risk_tier, RiskTier::None);
        assert_eq!(op_ret_res.exposure_vector, ExposureVector::NonSpendable);
        assert!(!op_ret_res.is_migratable);
        assert_eq!(
            serde_json::to_string(&op_ret_res.script_class).unwrap(),
            "\"NON_SPENDABLE\""
        );

        // Witness v2+ (future soft fork / BIP 360 candidate)
        let prog = bitcoin::WitnessProgram::new(WitnessVersion::V2, &[0xaa; 32]).unwrap();
        let wv2_script = ScriptBuf::new_witness_program(&prog);
        let wv2_res = classify_script(&wv2_script, &fresh(), None);
        assert_eq!(
            wv2_res.script_class,
            ScriptClass::UnknownWitness { version: 2 }
        );
        assert_eq!(wv2_res.risk_tier, RiskTier::Unknown);
        assert_eq!(wv2_res.exposure_vector, ExposureVector::Unknown);
    }

    #[test]
    fn classifies_mainnet_addresses_and_non_standard_scripts() {
        let wpkh = classify_address(
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
            Some(Network::Bitcoin),
            &fresh(),
            None,
        )
        .unwrap();
        assert_eq!(wpkh.script_class, ScriptClass::P2wpkh);
        assert_eq!(wpkh.risk_tier, RiskTier::Low);

        let tr = classify_address(
            "bc1p5d7rjq7g6rdk2yhzks9smlaqtedr4dekq08ge8ztwac72sfr9rusxg3297",
            Some(Network::Bitcoin),
            &fresh(),
            None,
        )
        .unwrap();
        assert_eq!(tr.script_class, ScriptClass::P2tr);
        assert_eq!(tr.risk_tier, RiskTier::Critical);

        let non_std = classify_script_hex("51", &fresh(), None).unwrap();
        assert_eq!(non_std.script_class, ScriptClass::Unknown);
        assert_eq!(non_std.risk_tier, RiskTier::Unknown);
    }
}
