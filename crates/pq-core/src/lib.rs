// SPDX-License-Identifier: Apache-2.0

//! Pure, zero-IO domain engine for `btc-pq-auditor`.
//!
//! `pq-core` performs no network, filesystem, or clock I/O and compiles
//! cleanly to WebAssembly (`wasm32-unknown-unknown`) as well as native targets.
//!
//! # Security Invariant
//! This crate **never** accepts, derives, or stores private keys (`xprv`, WIF)
//! or seed phrases. Any input containing private key prefixes is rejected with
//! [`PqCoreError::PrivateKeyRejected`].

pub mod audit;
pub mod bip329;
pub mod classifier;
pub mod descriptor;
pub mod fees;
pub mod types;

pub use audit::{audit_snapshot, AuditSnapshot, AuditSummary, TierSummary, UtxoRecord};
pub use bip329::{parse_bip329_jsonl, serialize_bip329_jsonl, Bip329Record, Bip329Type};
pub use classifier::{classify_address, classify_input_str, classify_script, classify_script_hex};
pub use descriptor::{
    analyze_descriptor, check_destination_safety, derive_definite_descriptor,
    derive_watch_only_address, derive_watch_only_scripts, normalize_slip132_xpub,
    normalize_to_descriptors, DescriptorAnalysis, DestinationSafety,
};
pub use fees::{
    estimate_migration_vbytes, simulate_crisis_fees, CrisisFeePoint, CrisisSimulation,
    MigrationCostEstimate,
};
pub use types::{
    AddressSpendHistory, DescriptorHint, ExposureVector, PqCoreError, RiskTier, ScriptClass,
    UtxoAssessment,
};
