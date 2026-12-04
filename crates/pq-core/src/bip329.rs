// SPDX-License-Identifier: Apache-2.0

//! BIP 329 Wallet Labels JSONL parser and serializer for privacy cluster preservation.

use serde::{Deserialize, Serialize};

use crate::types::{ensure_no_private_material, PqCoreError};

/// BIP 329 record object type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Bip329Type {
    /// Transaction (`tx`).
    Tx,
    /// Address (`addr`).
    Addr,
    /// Public key (`pubkey`).
    Pubkey,
    /// Transaction input (`input`).
    Input,
    /// Transaction output (`output`).
    Output,
    /// Extended public key (`xpub`).
    Xpub,
}

/// A single BIP 329 wallet label record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Bip329Record {
    /// Record type.
    #[serde(rename = "type")]
    pub record_type: Bip329Type,
    /// Identifier (`txid`, address, `txid:vout`, `xpub`, etc.).
    #[serde(rename = "ref")]
    pub reference: String,
    /// Optional human/privacy cluster label.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// Optional origin descriptor or keypath tag.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub origin: Option<String>,
    /// Optional spendable flag (used on `output` records).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub spendable: Option<bool>,
}

/// Parse a BIP 329 JSON Lines (`.jsonl`) document, ignoring blank lines.
pub fn parse_bip329_jsonl(input: &str) -> Result<Vec<Bip329Record>, PqCoreError> {
    ensure_no_private_material(input)?;
    let mut records = Vec::new();
    for (idx, line) in input.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let rec: Bip329Record =
            serde_json::from_str(trimmed).map_err(|e| PqCoreError::InvalidBip329 {
                line: idx + 1,
                reason: e.to_string(),
            })?;
        records.push(rec);
    }
    Ok(records)
}

/// Serialize BIP 329 records into JSON Lines (`.jsonl`) format.
pub fn serialize_bip329_jsonl(records: &[Bip329Record]) -> Result<String, serde_json::Error> {
    let mut out = String::new();
    for rec in records {
        out.push_str(&serde_json::to_string(rec)?);
        out.push('\n');
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrips_bip329_jsonl() {
        let jsonl = concat!(
            r#"{"type":"output","ref":"aaaaaaaa:0","label":"cold-storage-kyc","spendable":true}"#,
            "\n\n",
            r#"{"type":"addr","ref":"bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4","label":"donations"}"#,
            "\n"
        );
        let parsed = parse_bip329_jsonl(jsonl).unwrap();
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].label.as_deref(), Some("cold-storage-kyc"));
        assert_eq!(parsed[0].spendable, Some(true));
        let re_encoded = serialize_bip329_jsonl(&parsed).unwrap();
        let reparsed = parse_bip329_jsonl(&re_encoded).unwrap();
        assert_eq!(parsed, reparsed);
    }

    #[test]
    fn rejects_private_keys_inside_bip329_records() {
        let bad = r#"{"type":"xpub","ref":"xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi","label":"oops"}"#;
        assert!(matches!(
            parse_bip329_jsonl(bad),
            Err(PqCoreError::PrivateKeyRejected { kind: "xprv" })
        ));
    }
}
