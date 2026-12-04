// SPDX-License-Identifier: Apache-2.0

//! Electrum TCP/TLS read-only backend (`tcp://` and `ssl://`) using `electrum-client`.

use std::collections::HashSet;

use bitcoin::hex::DisplayHex;
use bitcoin::{Network, OutPoint, ScriptBuf, Transaction};
use electrum_client::{Client, ConfigBuilder, ElectrumApi};
use pq_core::{AddressSpendHistory, AuditSnapshot, DescriptorHint, UtxoRecord};

use crate::{
    network_name, parse_checked_address, scan_descriptor_with, ChainBackend, ChainError,
    ScanOptions,
};

/// Read-only Electrum TCP/TLS adapter.
pub struct ElectrumBackend {
    server_url: String,
    client: Client,
}

impl ElectrumBackend {
    /// Connect to an Electrum server (`tcp://127.0.0.1:50001` or `ssl://electrum.example:50002`).
    pub fn connect(server_url: impl Into<String>) -> Result<Self, ChainError> {
        let url = server_url.into().trim().to_string();
        let config = ConfigBuilder::new()
            .timeout(Some(std::time::Duration::from_secs(20)))
            .build();
        let client =
            Client::from_config(&url, config).map_err(|e| ChainError::Electrum(e.to_string()))?;
        Ok(Self {
            server_url: url,
            client,
        })
    }

    /// Configured Electrum endpoint URL.
    pub fn server_url(&self) -> &str {
        &self.server_url
    }

    fn query_by_script(
        &self,
        script: &ScriptBuf,
        address_opt: Option<&str>,
        hint: Option<DescriptorHint>,
    ) -> Result<(bool, Vec<UtxoRecord>), ChainError> {
        let history_items = self
            .client
            .script_get_history(script.as_script())
            .map_err(|e| ChainError::Electrum(e.to_string()))?;
        if history_items.is_empty() {
            return Ok((false, Vec::new()));
        }

        let unspent = self
            .client
            .script_list_unspent(script.as_script())
            .map_err(|e| ChainError::Electrum(e.to_string()))?;

        let txids: Vec<_> = history_items.iter().map(|h| h.tx_hash).collect();
        let txs = self
            .client
            .batch_transaction_get(&txids)
            .map_err(|e| ChainError::Electrum(e.to_string()))?;

        let tx_with_heights: Vec<(i32, Transaction)> = history_items
            .iter()
            .zip(txs)
            .map(|(h, tx)| (h.height, tx))
            .collect();

        let spend_history = compute_spend_history_from_txs(script, &tx_with_heights);
        let spk_hex = script.as_bytes().to_lower_hex_string();

        let records = unspent
            .into_iter()
            .map(|u| UtxoRecord {
                outpoint: format!("{}:{}", u.tx_hash, u.tx_pos),
                value_sat: u.value,
                script_pubkey_hex: spk_hex.clone(),
                address: address_opt.map(str::to_owned),
                descriptor_hint: hint,
                descriptor: None,
                spend_history,
                label: None,
            })
            .collect();

        Ok((true, records))
    }
}

impl ChainBackend for ElectrumBackend {
    fn backend_name(&self) -> &'static str {
        "electrum"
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

/// Pure deterministic helper computing exact `confirmed_spend_count` and `has_unconfirmed_spend`
/// from a script's full Electrum transaction history (`(height, Transaction)` pairs).
pub fn compute_spend_history_from_txs(
    script: &ScriptBuf,
    txs_with_heights: &[(i32, Transaction)],
) -> AddressSpendHistory {
    let mut funded_outpoints = HashSet::new();
    for (_, tx) in txs_with_heights {
        let txid = tx.compute_txid();
        for (vout, out) in tx.output.iter().enumerate() {
            if &out.script_pubkey == script {
                funded_outpoints.insert(OutPoint::new(txid, vout as u32));
            }
        }
    }

    let mut confirmed_spend_count = 0u64;
    let mut has_unconfirmed_spend = false;

    for (height, tx) in txs_with_heights {
        let spends_this_script = tx
            .input
            .iter()
            .filter(|txin| funded_outpoints.contains(&txin.previous_output))
            .count() as u64;
        if spends_this_script > 0 {
            if *height > 0 {
                confirmed_spend_count = confirmed_spend_count.saturating_add(spends_this_script);
            } else {
                has_unconfirmed_spend = true;
            }
        }
    }

    AddressSpendHistory {
        confirmed_spend_count,
        has_unconfirmed_spend,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::absolute::LockTime;
    use bitcoin::transaction::Version;
    use bitcoin::{Amount, Sequence, TxIn, TxOut, Witness};

    #[test]
    fn computes_exact_confirmed_and_mempool_spends() {
        let spk = ScriptBuf::from_hex("0014751e76e8199196d454941c45d1b3a323f1433bd6").unwrap();

        let funding_tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![],
            output: vec![
                TxOut {
                    value: Amount::from_sat(100_000),
                    script_pubkey: spk.clone(),
                },
                TxOut {
                    value: Amount::from_sat(200_000),
                    script_pubkey: spk.clone(),
                },
            ],
        };
        let funding_txid = funding_tx.compute_txid();

        let confirmed_spend = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::new(funding_txid, 0),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::default(),
            }],
            output: vec![],
        };

        let unconfirmed_spend = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::new(funding_txid, 1),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::default(),
            }],
            output: vec![],
        };

        let fresh_hist = compute_spend_history_from_txs(&spk, &[(800_000, funding_tx.clone())]);
        assert_eq!(fresh_hist.confirmed_spend_count, 0);
        assert!(!fresh_hist.has_unconfirmed_spend);

        let reused_hist = compute_spend_history_from_txs(
            &spk,
            &[
                (800_000, funding_tx),
                (800_010, confirmed_spend),
                (0, unconfirmed_spend),
            ],
        );
        assert_eq!(reused_hist.confirmed_spend_count, 1);
        assert!(reused_hist.has_unconfirmed_spend);
    }
}
