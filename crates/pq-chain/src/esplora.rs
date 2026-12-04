// SPDX-License-Identifier: Apache-2.0

//! Esplora HTTP/HTTPS read-only backend (`mempool.space/api`, self-hosted Esplora, etc.).

use bitcoin::hashes::{sha256, Hash};
use bitcoin::hex::DisplayHex;
use bitcoin::{Network, ScriptBuf};
use pq_core::{AddressSpendHistory, DescriptorHint, UtxoRecord};
use serde::Deserialize;

use crate::{
    network_name, parse_checked_address, scan_descriptor_with, ChainBackend, ChainError,
    ScanOptions,
};
use pq_core::AuditSnapshot;

/// Read-only Esplora HTTP/HTTPS adapter.
#[derive(Debug, Clone)]
pub struct EsploraBackend {
    base_url: String,
    agent: ureq::Agent,
}

#[derive(Debug, Deserialize)]
struct EsploraStats {
    spent_txo_count: u64,
    tx_count: u64,
}

#[derive(Debug, Deserialize)]
struct EsploraAddressInfo {
    chain_stats: EsploraStats,
    mempool_stats: EsploraStats,
}

#[derive(Debug, Deserialize)]
struct EsploraUtxo {
    txid: String,
    vout: u32,
    value: u64,
}

impl EsploraBackend {
    /// Construct an [`EsploraBackend`] targeting `base_url` (e.g. `https://mempool.space/api` or `http://127.0.0.1:3002`).
    pub fn new(base_url: impl Into<String>) -> Self {
        let normalized = base_url.into().trim().trim_end_matches('/').to_string();
        Self {
            base_url: normalized,
            agent: ureq::AgentBuilder::new()
                .timeout(std::time::Duration::from_secs(20))
                .build(),
        }
    }

    fn get_json_str(&self, path: &str) -> Result<String, ChainError> {
        let url = format!("{}{}", self.base_url, path);
        let resp = self
            .agent
            .get(&url)
            .call()
            .map_err(|e| ChainError::Esplora {
                url: url.clone(),
                reason: e.to_string(),
            })?;
        resp.into_string().map_err(|e| ChainError::Esplora {
            url,
            reason: e.to_string(),
        })
    }

    fn query_by_script(
        &self,
        script: &ScriptBuf,
        address_opt: Option<&str>,
        hint: Option<DescriptorHint>,
    ) -> Result<(bool, Vec<UtxoRecord>), ChainError> {
        let (info_path, utxo_path) = if let Some(addr) = address_opt {
            (format!("/address/{addr}"), format!("/address/{addr}/utxo"))
        } else {
            // Esplora scripthash uses big-endian hex of sha256(script) reversed.
            let mut hash_bytes = sha256::Hash::hash(script.as_bytes()).to_byte_array();
            hash_bytes.reverse();
            let sh = hash_bytes.to_lower_hex_string();
            (
                format!("/scripthash/{sh}"),
                format!("/scripthash/{sh}/utxo"),
            )
        };

        let info_json = self.get_json_str(&info_path)?;
        let (had_activity, history) = parse_esplora_address_json(&info_json, &info_path)?;
        if !had_activity {
            return Ok((false, Vec::new()));
        }

        let utxo_json = self.get_json_str(&utxo_path)?;
        let records =
            parse_esplora_utxos_json(&utxo_json, &utxo_path, script, address_opt, hint, history)?;
        Ok((true, records))
    }
}

impl ChainBackend for EsploraBackend {
    fn backend_name(&self) -> &'static str {
        "esplora"
    }

    fn scan_descriptor(
        &self,
        descriptor_or_xpub: &str,
        opts: &ScanOptions,
    ) -> Result<AuditSnapshot, ChainError> {
        scan_descriptor_with(descriptor_or_xpub, opts, |spk, addr, hint| {
            self.query_by_script(spk, addr, hint)
        })
    }

    fn scan_address(&self, address: &str, network: Network) -> Result<AuditSnapshot, ChainError> {
        let checked = parse_checked_address(address, network)?;
        let spk = checked.script_pubkey();
        let addr_str = checked.to_string();
        let (_, utxos) = self.query_by_script(&spk, Some(&addr_str), None)?;
        Ok(AuditSnapshot {
            network: network_name(network).to_string(),
            utxos,
            labels: Vec::new(),
            descriptor_warnings: Vec::new(),
        })
    }
}

/// Pure testable parser for Esplora `/address/{addr}` (or `/scripthash/{sh}`) JSON.
pub fn parse_esplora_address_json(
    json_str: &str,
    endpoint_label: &str,
) -> Result<(bool, AddressSpendHistory), ChainError> {
    let info: EsploraAddressInfo =
        serde_json::from_str(json_str).map_err(|e| ChainError::Esplora {
            url: endpoint_label.to_string(),
            reason: format!("invalid address stats JSON: {e}"),
        })?;
    let had_activity = info.chain_stats.tx_count > 0 || info.mempool_stats.tx_count > 0;
    let history = AddressSpendHistory {
        confirmed_spend_count: info.chain_stats.spent_txo_count,
        has_unconfirmed_spend: info.mempool_stats.spent_txo_count > 0,
    };
    Ok((had_activity, history))
}

/// Pure testable parser for Esplora `/address/{addr}/utxo` JSON.
pub fn parse_esplora_utxos_json(
    json_str: &str,
    endpoint_label: &str,
    script: &ScriptBuf,
    address: Option<&str>,
    hint: Option<DescriptorHint>,
    history: AddressSpendHistory,
) -> Result<Vec<UtxoRecord>, ChainError> {
    let raw: Vec<EsploraUtxo> =
        serde_json::from_str(json_str).map_err(|e| ChainError::Esplora {
            url: endpoint_label.to_string(),
            reason: format!("invalid UTXO list JSON: {e}"),
        })?;

    let spk_hex = script.as_bytes().to_lower_hex_string();
    Ok(raw
        .into_iter()
        .map(|u| UtxoRecord {
            outpoint: format!("{}:{}", u.txid, u.vout),
            value_sat: u.value,
            script_pubkey_hex: spk_hex.clone(),
            address: address.map(str::to_owned),
            descriptor_hint: hint,
            descriptor: None,
            spend_history: history,
            label: None,
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_esplora_stats_and_utxos_offline() {
        let info = r#"{
            "chain_stats": {"funded_txo_sum": 500000, "spent_txo_sum": 200000, "spent_txo_count": 1, "tx_count": 2},
            "mempool_stats": {"funded_txo_sum": 0, "spent_txo_sum": 0, "spent_txo_count": 0, "tx_count": 0}
        }"#;
        let (active, history) = parse_esplora_address_json(info, "/address/test").unwrap();
        assert!(active);
        assert_eq!(history.confirmed_spend_count, 1);
        assert!(!history.has_unconfirmed_spend);

        let utxo_json = r#"[{"txid":"aaaa","vout":0,"value":300000}]"#;
        let spk = ScriptBuf::from_hex("0014751e76e8199196d454941c45d1b3a323f1433bd6").unwrap();
        let records = parse_esplora_utxos_json(
            utxo_json,
            "/address/test/utxo",
            &spk,
            Some("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"),
            None,
            history,
        )
        .unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].outpoint, "aaaa:0");
        assert_eq!(records[0].value_sat, 300_000);
        assert_eq!(records[0].spend_history.confirmed_spend_count, 1);
    }
}
