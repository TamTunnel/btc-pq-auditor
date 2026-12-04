// SPDX-License-Identifier: Apache-2.0

//! Local-first CLI entrypoint for `btc-pq-auditor`.

use std::fs;
use std::path::PathBuf;
use std::process;

use clap::{Parser, Subcommand};
use pq_chain::load_offline_snapshot;
use pq_core::{audit_snapshot, simulate_crisis_fees, AddressSpendHistory, ScriptClass};

#[derive(Debug, Parser)]
#[command(
    name = "pq-cli",
    version,
    about = "Zero-custody Bitcoin quantum-exposure UTXO auditor & migration planner"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Classify a single Bitcoin address or raw scriptPubKey hex offline.
    Check {
        /// Bitcoin address or hex-encoded scriptPubKey.
        #[arg(long)]
        target: String,
        /// Historical confirmed spend count for this script/address.
        #[arg(long, default_value_t = 0)]
        spend_count: u64,
        /// Whether an unconfirmed spending transaction is currently in the mempool.
        #[arg(long, default_value_t = false)]
        mempool_spend: bool,
    },
    /// Audit an offline AuditSnapshot JSON file and run a crisis fee simulation.
    AuditOffline {
        /// Path to the offline AuditSnapshot JSON file.
        #[arg(long)]
        file: PathBuf,
        /// Target destination script class for vByte simulation (p2wpkh or p2wsh).
        #[arg(long, default_value = "p2wpkh")]
        dest: String,
    },
}

fn main() {
    let cli = Cli::parse();
    match cli.command {
        Commands::Check {
            target,
            spend_count,
            mempool_spend,
        } => {
            let history = AddressSpendHistory {
                confirmed_spend_count: spend_count,
                has_unconfirmed_spend: mempool_spend,
            };
            let result = pq_core::classify_input_str(&target, &history, None);
            match result {
                Ok(assessment) => match pq_report::assessment_to_json_pretty(&assessment) {
                    Ok(json) => println!("{json}"),
                    Err(e) => {
                        eprintln!("Failed to serialize assessment: {e}");
                        process::exit(1);
                    }
                },
                Err(e) => {
                    eprintln!("Error classifying target: {e}");
                    process::exit(1);
                }
            }
        }
        Commands::AuditOffline { file, dest } => {
            let raw = match fs::read_to_string(&file) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("Failed to read {}: {e}", file.display());
                    process::exit(1);
                }
            };
            let snapshot = match load_offline_snapshot(&raw) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("Invalid snapshot: {e}");
                    process::exit(1);
                }
            };
            let dest_class = match dest.to_lowercase().as_str() {
                "p2wpkh" => ScriptClass::P2wpkh,
                "p2wsh" => ScriptClass::P2wsh,
                other => {
                    eprintln!("Unsupported destination script '{other}' (use p2wpkh or p2wsh)");
                    process::exit(1);
                }
            };
            let summary = audit_snapshot(&snapshot);
            let sim = simulate_crisis_fees(&summary, dest_class, &[1, 10, 50, 200, 500]);
            match pq_report::to_json_pretty(&summary) {
                Ok(json) => {
                    println!("{json}");
                    if let Ok(sim_json) = pq_report::simulation_to_json_pretty(&sim) {
                        println!("\n--- Crisis Fee Simulation ---\n{sim_json}");
                    }
                }
                Err(e) => {
                    eprintln!("Serialization failed: {e}");
                    process::exit(1);
                }
            }
        }
    }
}
