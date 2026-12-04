// SPDX-License-Identifier: Apache-2.0

//! Watch-only output descriptor (BIP 380–386) parsing, BIP 32 `xpub` risk analysis,
//! and destination safety validation.

use std::str::FromStr;

use bitcoin::secp256k1::Secp256k1;
use bitcoin::ScriptBuf;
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
    }
}
