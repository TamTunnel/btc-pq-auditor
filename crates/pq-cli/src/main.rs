// SPDX-License-Identifier: Apache-2.0

//! Local-first zero-custody CLI entrypoint for `btc-pq-auditor`.

use std::fs;
use std::path::PathBuf;
use std::process;

use bitcoin::Network;
use clap::{Args, Parser, Subcommand, ValueEnum};
use pq_chain::{
    explain_bitcoin_core_rescan_requirement, load_offline_snapshot, merge_bip329_labels,
    ChainBackend, ElectrumBackend, EsploraBackend, ScanOptions,
};
use pq_core::{
    audit_snapshot, simulate_crisis_fees, AddressSpendHistory, AuditSnapshot, AuditSummary,
    RiskTier, ScriptClass,
};
use pq_planner::{
    build_migration_plan, script_map_from_snapshot, MigrationPlanConfig,
    DEFAULT_DUST_THRESHOLD_SAT, DEFAULT_MAX_FEE_RATE_SAT_VB,
};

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

#[derive(Debug, Clone, Copy, ValueEnum)]
enum NetworkArg {
    Bitcoin,
    Testnet,
    Testnet4,
    Signet,
    Regtest,
}

impl From<NetworkArg> for Network {
    fn from(value: NetworkArg) -> Self {
        match value {
            NetworkArg::Bitcoin => Network::Bitcoin,
            NetworkArg::Testnet => Network::Testnet,
            NetworkArg::Testnet4 => Network::Testnet4,
            NetworkArg::Signet => Network::Signet,
            NetworkArg::Regtest => Network::Regtest,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum DestScriptArg {
    P2wpkh,
    P2wsh,
}

impl From<DestScriptArg> for ScriptClass {
    fn from(value: DestScriptArg) -> Self {
        match value {
            DestScriptArg::P2wpkh => ScriptClass::P2wpkh,
            DestScriptArg::P2wsh => ScriptClass::P2wsh,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum MinRiskArg {
    Critical,
    High,
    Medium,
    Low,
}

impl From<MinRiskArg> for RiskTier {
    fn from(value: MinRiskArg) -> Self {
        match value {
            MinRiskArg::Critical => RiskTier::Critical,
            MinRiskArg::High => RiskTier::High,
            MinRiskArg::Medium => RiskTier::Medium,
            MinRiskArg::Low => RiskTier::Low,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ReportFormatArg {
    Json,
    Csv,
    Html,
    All,
}

#[derive(Debug, Args)]
struct SourceArgs {
    /// Path to an offline AuditSnapshot JSON file.
    #[arg(long)]
    offline_snapshot: Option<PathBuf>,
    /// Esplora HTTP/HTTPS base URL (e.g. http://127.0.0.1:3002 or https://mempool.space/api).
    #[arg(long)]
    esplora: Option<String>,
    /// Electrum TCP/TLS server URL (e.g. tcp://127.0.0.1:50001 or ssl://electrum.example:50002).
    #[arg(long)]
    electrum: Option<String>,
    /// Bitcoin Core RPC endpoint (returns guidance explaining watch-only rescan/indexer requirements).
    #[arg(long)]
    bitcoin_core_rpc: Option<String>,
    /// Watch-only descriptor or xpub/ypub/zpub (for live Esplora/Electrum scans).
    #[arg(long)]
    descriptor: Option<String>,
    /// Single Bitcoin address (for live Esplora/Electrum scans).
    #[arg(long)]
    address: Option<String>,
    /// Optional BIP 329 Wallet Labels JSONL file to merge into the audit.
    #[arg(long)]
    bip329_labels: Option<PathBuf>,
    /// Bitcoin network.
    #[arg(long, value_enum, default_value_t = NetworkArg::Bitcoin)]
    network: NetworkArg,
    /// BIP 44 gap limit for wildcard descriptor scanning.
    #[arg(long, default_value_t = 20)]
    gap_limit: u32,
    /// Skip scanning internal/change (<1>/*) derivation branch.
    #[arg(long, default_value_t = false)]
    no_change: bool,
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
    /// Audit an offline AuditSnapshot JSON file (legacy alias for `audit --offline-snapshot`).
    AuditOffline {
        /// Path to the offline AuditSnapshot JSON file.
        #[arg(long)]
        file: PathBuf,
        /// Target destination script class for vByte simulation.
        #[arg(long, value_enum, default_value_t = DestScriptArg::P2wpkh)]
        dest: DestScriptArg,
    },
    /// Run a full read-only quantum exposure audit from offline JSON, Esplora, or Electrum.
    Audit {
        #[command(flatten)]
        source: SourceArgs,
        /// Optional path to write the AuditSummary JSON report.
        #[arg(long)]
        json_out: Option<PathBuf>,
    },
    /// Simulate migration vBytes, fees, blockspace, and stranded dust across fee tiers.
    Simulate {
        #[command(flatten)]
        source: SourceArgs,
        /// Target destination script class.
        #[arg(long, value_enum, default_value_t = DestScriptArg::P2wpkh)]
        dest: DestScriptArg,
        /// Comma-separated fee rates in sat/vB.
        #[arg(long, default_value = "1,10,50,200,500")]
        fee_rates: String,
    },
    /// Generate privacy-isolated unsigned BIP 174 PSBT migration batches (.psbt + .psbt.b64).
    Plan {
        #[command(flatten)]
        source: SourceArgs,
        /// Non-Taproot destination descriptor or xpub/zpub (e.g. wpkh(xpub.../<0;1>/*)).
        #[arg(long)]
        dest_descriptor: String,
        /// Optional explicit non-Taproot change descriptor.
        #[arg(long)]
        change_descriptor: Option<String>,
        /// Minimum risk tier to migrate.
        #[arg(long, value_enum, default_value_t = MinRiskArg::High)]
        min_risk: MinRiskArg,
        /// Target fee rate in sat/vB.
        #[arg(long, default_value_t = 10)]
        fee_rate: u64,
        /// Maximum allowed fee rate safety cap in sat/vB.
        #[arg(long, default_value_t = DEFAULT_MAX_FEE_RATE_SAT_VB)]
        max_fee_rate: u64,
        /// Optional maximum fee per PSBT in satoshis.
        #[arg(long)]
        max_fee_sat: Option<u64>,
        /// Maximum inputs per batch PSBT.
        #[arg(long, default_value_t = 100)]
        max_inputs: usize,
        /// Override privacy isolation and allow merging unrelated BIP 329 clusters.
        #[arg(long, default_value_t = false)]
        allow_merge_clusters: bool,
        /// Directory where .psbt, .psbt.b64, and plan_summary.json will be written.
        #[arg(long)]
        out_dir: Option<PathBuf>,
    },
    /// Export JSON, Tax-Lot CSV, and self-contained print-ready HTML reports.
    Report {
        #[command(flatten)]
        source: SourceArgs,
        /// Output format (json, csv, html, or all).
        #[arg(long, value_enum, default_value_t = ReportFormatArg::Html)]
        format: ReportFormatArg,
        /// Target destination script class for Crisis Fee Simulation.
        #[arg(long, value_enum, default_value_t = DestScriptArg::P2wpkh)]
        dest: DestScriptArg,
        /// Optional non-Taproot destination descriptor (required for CSV or embedded PSBT summary).
        #[arg(long)]
        dest_descriptor: Option<String>,
        /// Fee rate (sat/vB) when generating a migration plan for CSV/report output.
        #[arg(long, default_value_t = 10)]
        fee_rate: u64,
        /// Output directory for generated artifacts (prints to stdout when omitted for single format).
        #[arg(long)]
        out_dir: Option<PathBuf>,
    },
}

fn load_snapshot_from_source(source: &SourceArgs) -> Result<AuditSnapshot, String> {
    if source.bitcoin_core_rpc.is_some() {
        return Err(explain_bitcoin_core_rescan_requirement().to_string());
    }

    let mut snapshot = if let Some(path) = &source.offline_snapshot {
        let raw = fs::read_to_string(path)
            .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
        load_offline_snapshot(&raw).map_err(|e| e.to_string())?
    } else if let Some(url) = &source.esplora {
        let backend = EsploraBackend::new(url);
        scan_with_backend(&backend, source)?
    } else if let Some(url) = &source.electrum {
        let backend = ElectrumBackend::connect(url).map_err(|e| e.to_string())?;
        scan_with_backend(&backend, source)?
    } else {
        return Err(
            "specify one data source: --offline-snapshot, --esplora, or --electrum".to_string(),
        );
    };

    if let Some(labels_path) = &source.bip329_labels {
        let raw_labels = fs::read_to_string(labels_path)
            .map_err(|e| format!("failed to read {}: {e}", labels_path.display()))?;
        merge_bip329_labels(&mut snapshot, &raw_labels).map_err(|e| e.to_string())?;
    }

    Ok(snapshot)
}

fn scan_with_backend(
    backend: &dyn ChainBackend,
    source: &SourceArgs,
) -> Result<AuditSnapshot, String> {
    let network: Network = source.network.into();
    if let Some(desc) = &source.descriptor {
        let opts = ScanOptions {
            network,
            gap_limit: source.gap_limit,
            include_change: !source.no_change,
        };
        backend
            .scan_descriptor(desc, &opts)
            .map_err(|e| e.to_string())
    } else if let Some(addr) = &source.address {
        backend
            .scan_address(addr, network)
            .map_err(|e| e.to_string())
    } else {
        Err(format!(
            "{} backend requires --descriptor or --address",
            backend.backend_name()
        ))
    }
}

fn parse_fee_rates(csv: &str) -> Result<Vec<u64>, String> {
    let mut rates = Vec::new();
    for part in csv.split(',') {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        let val: u64 = trimmed
            .parse()
            .map_err(|_| format!("invalid fee rate '{trimmed}'"))?;
        rates.push(val);
    }
    if rates.is_empty() {
        return Err("provide at least one fee rate".to_string());
    }
    Ok(rates)
}

fn print_summary_table(summary: &AuditSummary) {
    eprintln!(
        "Audit [{}] — {} UTXOs | Total: {} sat | Long-Range Exposed: {} sat",
        summary.network, summary.total_utxos, summary.total_sat, summary.long_range_exposed_sat
    );
    for w in &summary.descriptor_warnings {
        eprintln!("WARNING: {w}");
    }
}

fn exit_err(msg: impl std::fmt::Display) -> ! {
    eprintln!("Error: {msg}");
    process::exit(1);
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
            match pq_core::classify_input_str(&target, &history, None) {
                Ok(assessment) => match pq_report::assessment_to_json_pretty(&assessment) {
                    Ok(json) => println!("{json}"),
                    Err(e) => exit_err(e),
                },
                Err(e) => exit_err(e),
            }
        }
        Commands::AuditOffline { file, dest } => {
            let raw = fs::read_to_string(&file).unwrap_or_else(|e| exit_err(e));
            let snapshot = load_offline_snapshot(&raw).unwrap_or_else(|e| exit_err(e));
            let summary = audit_snapshot(&snapshot);
            let sim = simulate_crisis_fees(&summary, dest.into(), &[1, 10, 50, 200, 500]);
            let json = pq_report::bundle_to_json_pretty(&summary, &sim, None)
                .unwrap_or_else(|e| exit_err(e));
            println!("{json}");
        }
        Commands::Audit { source, json_out } => {
            let snapshot = load_snapshot_from_source(&source).unwrap_or_else(|e| exit_err(e));
            let summary = audit_snapshot(&snapshot);
            print_summary_table(&summary);
            let json = pq_report::to_json_pretty(&summary).unwrap_or_else(|e| exit_err(e));
            if let Some(path) = json_out {
                fs::write(&path, &json).unwrap_or_else(|e| exit_err(e));
                eprintln!("Wrote audit summary to {}", path.display());
            } else {
                println!("{json}");
            }
        }
        Commands::Simulate {
            source,
            dest,
            fee_rates,
        } => {
            let rates = parse_fee_rates(&fee_rates).unwrap_or_else(|e| exit_err(e));
            let snapshot = load_snapshot_from_source(&source).unwrap_or_else(|e| exit_err(e));
            let summary = audit_snapshot(&snapshot);
            let sim = simulate_crisis_fees(&summary, dest.into(), &rates);
            let json = pq_report::simulation_to_json_pretty(&sim).unwrap_or_else(|e| exit_err(e));
            println!("{json}");
        }
        Commands::Plan {
            source,
            dest_descriptor,
            change_descriptor,
            min_risk,
            fee_rate,
            max_fee_rate,
            max_fee_sat,
            max_inputs,
            allow_merge_clusters,
            out_dir,
        } => {
            let snapshot = load_snapshot_from_source(&source).unwrap_or_else(|e| exit_err(e));
            let summary = audit_snapshot(&snapshot);
            let raw_scripts = script_map_from_snapshot(&snapshot);

            let cfg = MigrationPlanConfig {
                network: source.network.into(),
                min_risk: min_risk.into(),
                destination_descriptor: dest_descriptor,
                change_descriptor,
                fee_rate_sat_vb: fee_rate,
                max_fee_rate_sat_vb: max_fee_rate,
                max_fee_sat,
                max_inputs_per_tx: max_inputs,
                dust_threshold_sat: DEFAULT_DUST_THRESHOLD_SAT,
                allow_merge_clusters,
                start_dest_index: 0,
            };

            let plan =
                build_migration_plan(&summary, &raw_scripts, &cfg).unwrap_or_else(|e| exit_err(e));

            if let Some(dir) = out_dir {
                fs::create_dir_all(&dir).unwrap_or_else(|e| exit_err(e));
                for batch in &plan.batches {
                    let bin_path = dir.join(format!("batch_{}.psbt", batch.batch_id));
                    let b64_path = dir.join(format!("batch_{}.psbt.b64", batch.batch_id));
                    fs::write(&bin_path, &batch.psbt_bytes).unwrap_or_else(|e| exit_err(e));
                    fs::write(&b64_path, &batch.psbt_base64).unwrap_or_else(|e| exit_err(e));
                }
                let sim =
                    simulate_crisis_fees(&summary, ScriptClass::P2wpkh, &[1, 10, 50, 200, 500]);
                let bundle_json = pq_report::bundle_to_json_pretty(&summary, &sim, Some(&plan))
                    .unwrap_or_else(|e| exit_err(e));
                fs::write(dir.join("plan_summary.json"), bundle_json)
                    .unwrap_or_else(|e| exit_err(e));
                eprintln!(
                    "Wrote {} unsigned PSBT batch(es) and plan_summary.json to {}",
                    plan.batches.len(),
                    dir.display()
                );
            } else {
                let sim =
                    simulate_crisis_fees(&summary, ScriptClass::P2wpkh, &[1, 10, 50, 200, 500]);
                let bundle_json = pq_report::bundle_to_json_pretty(&summary, &sim, Some(&plan))
                    .unwrap_or_else(|e| exit_err(e));
                println!("{bundle_json}");
            }
        }
        Commands::Report {
            source,
            format,
            dest,
            dest_descriptor,
            fee_rate,
            out_dir,
        } => {
            let snapshot = load_snapshot_from_source(&source).unwrap_or_else(|e| exit_err(e));
            let summary = audit_snapshot(&snapshot);
            let sim = simulate_crisis_fees(&summary, dest.into(), &[1, 10, 50, 200, 500]);

            let plan = dest_descriptor.map(|dd| {
                let raw_scripts = script_map_from_snapshot(&snapshot);
                let cfg = MigrationPlanConfig {
                    network: source.network.into(),
                    ..MigrationPlanConfig::new(dd, fee_rate)
                };
                build_migration_plan(&summary, &raw_scripts, &cfg).unwrap_or_else(|e| exit_err(e))
            });

            match (format, out_dir) {
                (ReportFormatArg::Csv, _) if plan.is_none() => {
                    exit_err("--format csv requires --dest-descriptor to link migration outputs");
                }
                (ReportFormatArg::All, None) => {
                    exit_err("--format all requires --out-dir");
                }
                (ReportFormatArg::Json, None) => {
                    let json = pq_report::bundle_to_json_pretty(&summary, &sim, plan.as_ref())
                        .unwrap_or_else(|e| exit_err(e));
                    println!("{json}");
                }
                (ReportFormatArg::Csv, None) => {
                    let csv = pq_report::to_tax_lot_csv(plan.as_ref().expect("checked above"));
                    print!("{csv}");
                }
                (ReportFormatArg::Html, None) => {
                    let html = pq_report::to_print_ready_html(&summary, &sim, plan.as_ref());
                    print!("{html}");
                }
                (_, Some(dir)) => {
                    fs::create_dir_all(&dir).unwrap_or_else(|e| exit_err(e));
                    if matches!(format, ReportFormatArg::Json | ReportFormatArg::All) {
                        let json = pq_report::bundle_to_json_pretty(&summary, &sim, plan.as_ref())
                            .unwrap_or_else(|e| exit_err(e));
                        fs::write(dir.join("report.json"), json).unwrap_or_else(|e| exit_err(e));
                    }
                    if matches!(format, ReportFormatArg::Csv | ReportFormatArg::All) {
                        if let Some(p) = &plan {
                            let csv = pq_report::to_tax_lot_csv(p);
                            fs::write(dir.join("tax_lots.csv"), csv)
                                .unwrap_or_else(|e| exit_err(e));
                        } else if matches!(format, ReportFormatArg::Csv) {
                            exit_err("--format csv requires --dest-descriptor");
                        }
                    }
                    if matches!(format, ReportFormatArg::Html | ReportFormatArg::All) {
                        let html = pq_report::to_print_ready_html(&summary, &sim, plan.as_ref());
                        fs::write(dir.join("report.html"), html).unwrap_or_else(|e| exit_err(e));
                    }
                    eprintln!("Exported report artifact(s) to {}", dir.display());
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_all_subcommands() {
        assert!(Cli::try_parse_from(["pq-cli", "check", "--target", "51024e73"]).is_ok());
        assert!(Cli::try_parse_from([
            "pq-cli",
            "audit",
            "--offline-snapshot",
            "snap.json",
            "--bip329-labels",
            "labels.jsonl"
        ])
        .is_ok());
        assert!(Cli::try_parse_from([
            "pq-cli",
            "simulate",
            "--offline-snapshot",
            "snap.json",
            "--fee-rates",
            "1,10,50,200,500"
        ])
        .is_ok());
        assert!(Cli::try_parse_from([
            "pq-cli",
            "plan",
            "--offline-snapshot",
            "snap.json",
            "--dest-descriptor",
            "wpkh(xpub.../0/*)",
            "--fee-rate",
            "12",
            "--out-dir",
            "/tmp/out"
        ])
        .is_ok());
        assert!(Cli::try_parse_from([
            "pq-cli",
            "report",
            "--offline-snapshot",
            "snap.json",
            "--format",
            "all",
            "--out-dir",
            "/tmp/rep"
        ])
        .is_ok());
    }

    #[test]
    fn core_rpc_source_returns_rescan_guidance() {
        let src = SourceArgs {
            offline_snapshot: None,
            esplora: None,
            electrum: None,
            bitcoin_core_rpc: Some("http://127.0.0.1:8332".to_string()),
            descriptor: None,
            address: None,
            bip329_labels: None,
            network: NetworkArg::Bitcoin,
            gap_limit: 20,
            no_change: false,
        };
        let err = load_snapshot_from_source(&src).unwrap_err();
        assert!(err.contains("scantxoutset"));
        assert!(err.contains("rescanblockchain"));
    }
}
