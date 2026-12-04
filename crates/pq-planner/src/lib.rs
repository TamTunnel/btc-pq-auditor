// SPDX-License-Identifier: Apache-2.0

//! Privacy-preserving UTXO clustering and unsigned BIP 174 PSBT migration planner.

use thiserror::Error;

/// Errors returned during migration planning or PSBT validation.
#[derive(Debug, Error)]
pub enum PlannerError {
    /// Placeholder error for unimplemented planning routes.
    #[error("planner error: {0}")]
    InvalidPlan(String),
}
