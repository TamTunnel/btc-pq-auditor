// SPDX-License-Identifier: Apache-2.0

//! Deterministic exporters for `btc-pq-auditor`: JSON and print-ready HTML/CSV.

use pq_core::{AuditSummary, CrisisSimulation, UtxoAssessment};

/// Serialize an [`AuditSummary`] into pretty-printed JSON.
pub fn to_json_pretty(summary: &AuditSummary) -> Result<String, serde_json::Error> {
    serde_json::to_string_pretty(summary)
}

/// Serialize a single [`UtxoAssessment`] into pretty-printed JSON.
pub fn assessment_to_json_pretty(assessment: &UtxoAssessment) -> Result<String, serde_json::Error> {
    serde_json::to_string_pretty(assessment)
}

/// Serialize a [`CrisisSimulation`] into pretty-printed JSON.
pub fn simulation_to_json_pretty(sim: &CrisisSimulation) -> Result<String, serde_json::Error> {
    serde_json::to_string_pretty(sim)
}
