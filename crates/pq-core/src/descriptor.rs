// SPDX-License-Identifier: Apache-2.0

//! Watch-only output descriptor (BIP 380–386) parsing, SLIP-132 normalization,
//! BIP 32 `xpub` risk analysis, and destination safety validation.

use std::str::FromStr;

use bitcoin::base58;
use bitcoin::secp256k1::Secp256k1;
use bitcoin::{Address, Network, ScriptBuf};
use miniscript::descriptor::{Descriptor, DescriptorPublicKey, Wildcard};
use miniscript::ForEachKey;
use serde::{Deserialize, Serialize};

use crate::types::{ensure_no_private_material, DescriptorHint, PqCoreError};

/// Result of analyzing a watch-only output descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DescriptorAnalysis {
    /// Canonical descriptor string as parsed.
    pub descriptor: String,
    /// Hint describing inner script structure (for `P2SH` / `P2WSH` classification).
    pub script_hint: Option<DescriptorHint>,
    /// True if the descriptor yields `P2TR` (Taproot) outputs.
    pub is_taproot: bool,
    /// True if the descriptor embeds raw `pk(...)` or bare multisig without hashing.
    pub is_bare_pubkey: bool,
    /// True if any extended public key (`xpub`) uses unhardened derivation steps or wildcards.
    pub has_unhardened_xpub_derivation: bool,
    /// Security and cryptographic warnings surfaced for this descriptor.
    pub warnings: Vec<String>,
}

/// Destination descriptor safety assessment for migration targets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DestinationSafety {
    /// True if the destination descriptor hides public keys behind a hash until spent.
    pub is_short_range_safe: bool,
    /// Explicit warning if the destination is unsafe or introduces trade-offs.
    pub warnings: Vec<String>,
}

/// Normalize a SLIP-132 extended public key (`ypub`, `zpub`, `upub`, `vpub`) into
/// standard BIP 32 (`xpub` / `tpub`) bytes so `miniscript` descriptors can parse it.
pub fn normalize_slip132_xpub(xpub_str: &str) -> Result<String, PqCoreError> {
    ensure_no_private_material(xpub_str)?;
    let trimmed = xpub_str.trim();
    if trimmed.starts_with("xpub") || trimmed.starts_with("tpub") {
        return Ok(trimmed.to_string());
    }

    let replacement_prefix: Option<[u8; 4]> = if trimmed.starts_with("ypub")
        || trimmed.starts_with("zpub")
        || trimmed.starts_with("Ypub")
        || trimmed.starts_with("Zpub")
    {
        Some([0x04, 0x88, 0xB2, 0x1E]) // mainnet xpub
    } else if trimmed.starts_with("upub")
        || trimmed.starts_with("vpub")
        || trimmed.starts_with("Upub")
        || trimmed.starts_with("Vpub")
    {
        Some([0x04, 0x35, 0x87, 0xCF]) // testnet tpub
    } else {
        None
    };

    let Some(new_version) = replacement_prefix else {
        return Err(PqCoreError::InvalidDescriptor(format!(
            "unsupported extended public key prefix in '{trimmed}'"
        )));
    };

    let mut payload = base58::decode_check(trimmed)
        .map_err(|e| PqCoreError::InvalidDescriptor(format!("invalid Base58Check xpub: {e}")))?;
    if payload.len() != 78 {
        return Err(PqCoreError::InvalidDescriptor(format!(
            "invalid extended key payload length {} (expected 78)",
            payload.len()
        )));
    }
    payload[0..4].copy_from_slice(&new_version);
    Ok(base58::encode_check(&payload))
}

/// Convert a bare extended public key (`xpub`/`ypub`/`zpub`/`tpub`/`upub`/`vpub`) or
/// an already-formatted output descriptor into canonical single-branch watch-only descriptors
/// (`[external, internal]` when wildcard/multipath).
pub fn normalize_to_descriptors(input: &str) -> Result<Vec<String>, PqCoreError> {
    ensure_no_private_material(input)?;
    let trimmed = input.trim();

    let canonical_desc_input = if trimmed.starts_with("zpub") || trimmed.starts_with("vpub") {
        let xpub = normalize_slip132_xpub(trimmed)?;
        format!("wpkh({xpub}/<0;1>/*)")
    } else if trimmed.starts_with("ypub") || trimmed.starts_with("upub") {
        let xpub = normalize_slip132_xpub(trimmed)?;
        format!("sh(wpkh({xpub}/<0;1>/*))")
    } else if trimmed.starts_with("xpub") || trimmed.starts_with("tpub") {
        format!("wpkh({trimmed}/<0;1>/*)")
    } else {
        trimmed.to_string()
    };

    let desc = Descriptor::<DescriptorPublicKey>::from_str(&canonical_desc_input)
        .map_err(|e| PqCoreError::InvalidDescriptor(e.to_string()))?;

    let singles = desc
        .into_single_descriptors()
        .map_err(|e| PqCoreError::InvalidDescriptor(e.to_string()))?;
    Ok(singles.into_iter().map(|d| d.to_string()).collect())
}

/// Parse and analyze a watch-only descriptor, rejecting any private key material.
pub fn analyze_descriptor(desc_str: &str) -> Result<DescriptorAnalysis, PqCoreError> {
    ensure_no_private_material(desc_str)?;
    let trimmed = desc_str.trim();
    let desc = Descriptor::<DescriptorPublicKey>::from_str(trimmed)
        .map_err(|e| PqCoreError::InvalidDescriptor(e.to_string()))?;

    let mut has_unhardened_xpub = false;
    desc.for_each_key(|pk| {
        match pk {
            DescriptorPublicKey::XPub(xkey) => {
                if xkey.wildcard == Wildcard::Unhardened
                    || xkey
                        .derivation_path
                        .into_iter()
                        .any(|child| child.is_normal())
                {
                    has_unhardened_xpub = true;
                }
            }
            DescriptorPublicKey::MultiXPub(mkey) => {
                if mkey.wildcard == Wildcard::Unhardened
                    || mkey
                        .derivation_paths
                        .paths()
                        .iter()
                        .any(|path| path.into_iter().any(|child| child.is_normal()))
                {
                    has_unhardened_xpub = true;
                }
            }
            DescriptorPublicKey::Single(_) => {}
        }
        true
    });

    let (script_hint, is_taproot, is_bare_pubkey) = match &desc {
        Descriptor::Tr(_) => (None, true, false),
        Descriptor::Bare(_) => (None, false, true),
        Descriptor::Pkh(_) | Descriptor::Wpkh(_) => (None, false, false),
        Descriptor::Wsh(_) => (Some(DescriptorHint::MultisigOrScript), false, false),
        Descriptor::Sh(sh) => {
            let hint = match sh.as_inner() {
                miniscript::descriptor::ShInner::Wpkh(_) => DescriptorHint::NestedWpkh,
                miniscript::descriptor::ShInner::Wsh(_) => DescriptorHint::NestedWsh,
                _ => DescriptorHint::MultisigOrScript,
            };
            (Some(hint), false, false)
        }
    };

    let mut warnings = Vec::new();
    if is_taproot {
        warnings.push(
            "Taproot descriptor (tr(...)) exposes a tweaked public key directly in every scriptPubKey (Long-Range quantum exposure)."
                .to_string(),
        );
    }
    if is_bare_pubkey {
        warnings.push(
            "Bare pk()/multi() descriptor exposes raw public key(s) directly in scriptPubKey (Long-Range quantum exposure)."
                .to_string(),
        );
    }
    if has_unhardened_xpub {
        warnings.push(
            "BIP 32 xpub uses unhardened derivation: keep this xpub strictly private. If the xpub is leaked and any single spent child key is broken via Shor's algorithm, all unspent sibling keys in this account can be derived."
                .to_string(),
        );
    }

    Ok(DescriptorAnalysis {
        descriptor: desc.to_string(),
        script_hint,
        is_taproot,
        is_bare_pubkey,
        has_unhardened_xpub_derivation: has_unhardened_xpub,
        warnings,
    })
}

/// Validate whether a destination descriptor is suitable for downgrading Long-Range exposure.
pub fn check_destination_safety(desc_str: &str) -> Result<DestinationSafety, PqCoreError> {
    let analysis = analyze_descriptor(desc_str)?;
    let mut warnings = analysis.warnings;
    let is_short_range_safe = !analysis.is_taproot && !analysis.is_bare_pubkey;
    if !is_short_range_safe {
        warnings.push(
            "Destination descriptor does NOT remove Long-Range quantum exposure; target fresh wpkh() or wsh() instead."
                .to_string(),
        );
    }
    Ok(DestinationSafety {
        is_short_range_safe,
        warnings,
    })
}

/// Derive a range of watch-only `scriptPubKey`s (`start_index..end_index`) from a descriptor.
///
/// For non-wildcard descriptors, returns the single derived script regardless of range length.
pub fn derive_watch_only_scripts(
    desc_str: &str,
    start_index: u32,
    end_index: u32,
) -> Result<Vec<(u32, ScriptBuf)>, PqCoreError> {
    ensure_no_private_material(desc_str)?;
    let desc = Descriptor::<DescriptorPublicKey>::from_str(desc_str.trim())
        .map_err(|e| PqCoreError::InvalidDescriptor(e.to_string()))?;

    let secp = Secp256k1::verification_only();
    if !desc.has_wildcard() {
        let definite = desc
            .at_derivation_index(0)
            .map_err(|e| PqCoreError::InvalidDescriptor(e.to_string()))?;
        let spk = definite.derived_descriptor(&secp).script_pubkey();
        return Ok(vec![(0, spk)]);
    }

    let mut out = Vec::with_capacity(end_index.saturating_sub(start_index) as usize);
    for idx in start_index..end_index {
        let definite = desc
            .at_derivation_index(idx)
            .map_err(|e| PqCoreError::InvalidDescriptor(e.to_string()))?;
        let spk = definite.derived_descriptor(&secp).script_pubkey();
        out.push((idx, spk));
    }
    Ok(out)
}

/// Derive a wildcard-free (definite) descriptor string at `index` while preserving
/// master fingerprints and BIP 32 derivation paths.
pub fn derive_definite_descriptor(desc_str: &str, index: u32) -> Result<String, PqCoreError> {
    ensure_no_private_material(desc_str)?;
    let desc = Descriptor::<DescriptorPublicKey>::from_str(desc_str.trim())
        .map_err(|e| PqCoreError::InvalidDescriptor(e.to_string()))?;
    if desc.is_multipath() {
        return Err(PqCoreError::InvalidDescriptor(
            "multipath descriptor must be normalized into single branches first".to_string(),
        ));
    }
    let effective_idx = if desc.has_wildcard() { index } else { 0 };
    let definite = desc
        .at_derivation_index(effective_idx)
        .map_err(|e| PqCoreError::InvalidDescriptor(e.to_string()))?;
    Ok(definite.to_string())
}

/// Derive a single `(ScriptBuf, Option<Address>)` at `index` for the specified [`Network`].
pub fn derive_watch_only_address(
    desc_str: &str,
    index: u32,
    network: Network,
) -> Result<(ScriptBuf, Option<String>), PqCoreError> {
    ensure_no_private_material(desc_str)?;
    let desc = Descriptor::<DescriptorPublicKey>::from_str(desc_str.trim())
        .map_err(|e| PqCoreError::InvalidDescriptor(e.to_string()))?;
    let secp = Secp256k1::verification_only();
    let effective_idx = if desc.has_wildcard() { index } else { 0 };
    let definite = desc
        .at_derivation_index(effective_idx)
        .map_err(|e| PqCoreError::InvalidDescriptor(e.to_string()))?;
    let spk = definite.derived_descriptor(&secp).script_pubkey();
    let addr = Address::from_script(&spk, network)
        .ok()
        .map(|a| a.to_string());
    Ok((spk, addr))
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_XPUB: &str = "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8";

    #[test]
    fn analyzes_wpkh_and_flags_unhardened_xpub() {
        let desc = format!("wpkh({TEST_XPUB}/0/*)");
        let analysis = analyze_descriptor(&desc).unwrap();
        assert!(!analysis.is_taproot);
        assert!(!analysis.is_bare_pubkey);
        assert!(analysis.has_unhardened_xpub_derivation);
        assert!(!analysis.warnings.is_empty());

        let scripts = derive_watch_only_scripts(&desc, 0, 3).unwrap();
        assert_eq!(scripts.len(), 3);
        assert!(scripts[0].1.is_p2wpkh());
    }

    #[test]
    fn hardened_only_single_key_has_no_unhardened_xpub_warning() {
        let desc = "wpkh([deadbeef/84'/0'/0'/0'/0']0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798)";
        let analysis = analyze_descriptor(desc).unwrap();
        assert!(!analysis.has_unhardened_xpub_derivation);
        assert!(analysis.warnings.is_empty());
    }

    #[test]
    fn flags_unhardened_xpub_even_with_hardened_origin() {
        let desc = format!("wpkh([deadbeef/84'/0'/0']{TEST_XPUB}/0/*)");
        let analysis = analyze_descriptor(&desc).unwrap();
        assert!(analysis.has_unhardened_xpub_derivation);
        assert!(analysis.warnings.iter().any(|w| w.contains("BIP 32 xpub")));
    }

    #[test]
    fn normalizes_slip132_zpub_and_ypub_into_descriptors() {
        let mut payload = base58::decode_check(TEST_XPUB).unwrap();
        payload[0..4].copy_from_slice(&[0x04, 0xB2, 0x47, 0x46]); // zpub
        let zpub = base58::encode_check(&payload);
        let descs = normalize_to_descriptors(&zpub).unwrap();
        assert_eq!(descs.len(), 2);
        assert!(descs[0].starts_with("wpkh(xpub"));
        assert!(descs[1].starts_with("wpkh(xpub"));

        payload[0..4].copy_from_slice(&[0x04, 0x9D, 0x7C, 0xB2]); // ypub
        let ypub = base58::encode_check(&payload);
        let ydescs = normalize_to_descriptors(&ypub).unwrap();
        assert_eq!(ydescs.len(), 2);
        assert!(ydescs[0].starts_with("sh(wpkh(xpub"));
    }

    #[test]
    fn rejects_taproot_destination_as_unsafe() {
        let desc = format!("tr({TEST_XPUB}/0/*)");
        let safety = check_destination_safety(&desc).unwrap();
        assert!(!safety.is_short_range_safe);
        assert!(safety.warnings.iter().any(|w| w.contains("Taproot")));
    }

    #[test]
    fn identifies_nested_segwit_descriptor_hints() {
        let sh_wpkh = format!("sh(wpkh({TEST_XPUB}/0/*))");
        let a1 = analyze_descriptor(&sh_wpkh).unwrap();
        assert_eq!(a1.script_hint, Some(DescriptorHint::NestedWpkh));

        let sh_wsh = format!("sh(wsh(pk({TEST_XPUB}/0/*)))");
        let a2 = analyze_descriptor(&sh_wsh).unwrap();
        assert_eq!(a2.script_hint, Some(DescriptorHint::NestedWsh));
    }

    #[test]
    fn rejects_xprv_in_descriptor() {
        let bad = "wpkh(xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi/0/*)";
        assert!(matches!(
            analyze_descriptor(bad),
            Err(PqCoreError::PrivateKeyRejected { kind: "xprv" })
        ));
    }

    #[test]
    fn analyzes_bip389_multipath_descriptor() {
        let desc = format!("wpkh({TEST_XPUB}/<0;1>/*)");
        let analysis = analyze_descriptor(&desc).unwrap();
        assert!(!analysis.is_taproot);
        assert!(analysis.has_unhardened_xpub_derivation);

        let singles = normalize_to_descriptors(&desc).unwrap();
        assert_eq!(singles.len(), 2);
    }

    #[test]
    fn derives_mainnet_address_from_descriptor() {
        let desc = format!("wpkh({TEST_XPUB}/0/*)");
        let (spk, addr) = derive_watch_only_address(&desc, 0, Network::Bitcoin).unwrap();
        assert!(spk.is_p2wpkh());
        assert!(addr.unwrap().starts_with("bc1q"));
    }
}
