// SPDX-License-Identifier: Apache-2.0

//! Deterministic exporters for `btc-pq-auditor`:
//! 1. Structured JSON (`AuditReportBundle`, `AuditSummary`, `CrisisSimulation`, `MigrationPlan`).
//! 2. Tax-Lot / Proof-of-Self-Transfer CSV.
//! 3. Self-contained print-ready HTML (zero external assets; browser-printable to PDF).

use std::fmt::Write as _;

use pq_core::{AuditSummary, CrisisSimulation, UtxoAssessment};
use pq_planner::MigrationPlan;
use serde::Serialize;

/// Combined deterministic report bundle serialized by `pq-report`.
#[derive(Debug, Clone, Serialize)]
pub struct AuditReportBundle<'a> {
    /// Aggregated cryptographic exposure audit summary.
    pub summary: &'a AuditSummary,
    /// Multi-tier crisis fee & blockspace simulation.
    pub crisis_simulation: &'a CrisisSimulation,
    /// Optional unsigned PSBT migration plan.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub migration_plan: Option<&'a MigrationPlan>,
}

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

/// Serialize a full [`AuditReportBundle`] into pretty-printed JSON.
pub fn bundle_to_json_pretty(
    summary: &AuditSummary,
    crisis_simulation: &CrisisSimulation,
    migration_plan: Option<&MigrationPlan>,
) -> Result<String, serde_json::Error> {
    let bundle = AuditReportBundle {
        summary,
        crisis_simulation,
        migration_plan,
    };
    serde_json::to_string_pretty(&bundle)
}

fn csv_escape(field: &str) -> String {
    // Neutralize leading spreadsheet formula triggers and RFC-4180 quote when needed.
    let neutralized = if field.starts_with('=')
        || field.starts_with('+')
        || field.starts_with('-')
        || field.starts_with('@')
    {
        format!("'{field}")
    } else {
        field.to_string()
    };

    if neutralized.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", neutralized.replace('"', "\"\""))
    } else {
        neutralized
    }
}

/// Export a Tax-Lot / Proof-of-Self-Transfer CSV linking every input UTXO to its
/// internal migration destination descriptor, unsigned `txid`, and batch fee.
pub fn to_tax_lot_csv(plan: &MigrationPlan) -> String {
    let mut out = String::from(
        "batch_id,cluster,input_outpoint,input_script_class,input_risk_tier,input_value_sat,destination_descriptor,destination_address,destination_output_sat,batch_fee_sat,fee_rate_sat_vb,unsigned_txid,event_type\n",
    );

    for batch in &plan.batches {
        let dest_addr = batch.destination_address.as_deref().unwrap_or("");
        for input in &batch.inputs {
            let class_str = serde_json::to_value(input.script_class)
                .ok()
                .and_then(|v| v.as_str().map(str::to_owned))
                .unwrap_or_else(|| format!("{:?}", input.script_class));
            let tier_str = format!("{:?}", input.risk_tier).to_uppercase();
            let _ = writeln!(
                out,
                "{},{},{},{},{},{},{},{},{},{},{},{},INTERNAL_SELF_TRANSFER_PQ_HYGIENE",
                batch.batch_id,
                csv_escape(&batch.cluster),
                csv_escape(&input.outpoint),
                csv_escape(&class_str),
                csv_escape(&tier_str),
                input.value_sat,
                csv_escape(&plan.destination_descriptor),
                csv_escape(dest_addr),
                batch.destination_output_sat,
                batch.fee_sat,
                batch.fee_rate_sat_vb,
                csv_escape(&batch.unsigned_txid),
            );
        }
    }

    out
}

fn html_escape(s: &str) -> String {
    let mut escaped = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&#39;"),
            other => escaped.push(other),
        }
    }
    escaped
}

fn format_btc(sat: u64) -> String {
    let whole = sat / 100_000_000;
    let frac = sat % 100_000_000;
    format!("{whole}.{frac:08} BTC")
}

/// Render a self-contained, zero-external-asset, print-ready HTML cryptographic audit report
/// including the 5-tier Crisis Fee & Blockspace Simulation and optional migration batches.
pub fn to_print_ready_html(
    summary: &AuditSummary,
    crisis_simulation: &CrisisSimulation,
    migration_plan: Option<&MigrationPlan>,
) -> String {
    let mut warnings_html = String::new();
    if !summary.descriptor_warnings.is_empty() {
        warnings_html
            .push_str("<section class=\"warn-box\"><h2>Descriptor &amp; BIP 32 Warnings</h2><ul>");
        for w in &summary.descriptor_warnings {
            let _ = write!(warnings_html, "<li>{}</li>", html_escape(w));
        }
        warnings_html.push_str("</ul></section>");
    }

    let mut tier_rows = String::new();
    for (tier, stats) in &summary.by_tier {
        let _ = write!(
            tier_rows,
            "<tr><td><strong>{}</strong></td><td>{}</td><td>{} sat ({})</td></tr>",
            html_escape(tier),
            stats.utxo_count,
            stats.total_sat,
            format_btc(stats.total_sat)
        );
    }

    let mut sim_rows = String::new();
    for pt in &crisis_simulation.scenarios {
        let _ = write!(
            sim_rows,
            "<tr><td>{} sat/vB</td><td>{} vB</td><td>{} sat</td><td>{:.2}%</td><td>{:.4}</td><td>{} ({} sat)</td></tr>",
            pt.fee_rate_sat_vb,
            pt.total_vbytes,
            pt.total_fee_sat,
            pt.fee_pct_of_exposed_value,
            pt.blocks_required,
            pt.stranded_dust_utxos,
            pt.stranded_dust_sat
        );
    }

    let mut utxo_rows = String::new();
    for u in &summary.utxos {
        let tier = format!("{:?}", u.assessment.risk_tier).to_uppercase();
        let class_str = serde_json::to_value(u.assessment.script_class)
            .ok()
            .and_then(|v| v.as_str().map(str::to_owned))
            .unwrap_or_else(|| format!("{:?}", u.assessment.script_class));
        let label = u.privacy_label.as_deref().unwrap_or("—");
        let addr = u.address.as_deref().unwrap_or("—");
        let _ = write!(
            utxo_rows,
            "<tr><td class=\"mono\">{}</td><td class=\"mono\">{}</td><td>{}</td><td><span class=\"badge badge-{}\">{}</span></td><td>{} sat</td><td>{}</td></tr>",
            html_escape(&u.outpoint),
            html_escape(addr),
            html_escape(&class_str),
            html_escape(&tier.to_lowercase()),
            html_escape(&tier),
            u.value_sat,
            html_escape(label)
        );
    }

    let mut plan_section = String::new();
    if let Some(plan) = migration_plan {
        let mut batch_rows = String::new();
        for b in &plan.batches {
            let dest = b
                .destination_address
                .as_deref()
                .unwrap_or(&b.destination_script_hex);
            let _ = write!(
                batch_rows,
                "<tr><td>#{}</td><td>{}</td><td>{}</td><td>{} sat</td><td>{} sat</td><td class=\"mono\">{}</td><td class=\"mono\">{}</td></tr>",
                b.batch_id,
                html_escape(&b.cluster),
                b.inputs.len(),
                b.destination_output_sat,
                b.fee_sat,
                html_escape(dest),
                html_escape(&b.unsigned_txid)
            );
        }
        let change_note = plan
            .change_descriptor
            .as_deref()
            .map(|ch| {
                format!(
                    " &bull; Change descriptor: <code>{}</code>",
                    html_escape(ch)
                )
            })
            .unwrap_or_default();
        let _ = write!(
            plan_section,
            r#"<section>
  <h2>Unsigned Migration Plan (BIP 174 PSBTs)</h2>
  <p>Target descriptor: <code>{}</code>{} &bull; Fee rate: <strong>{} sat/vB</strong> &bull; Total fee: <strong>{} sat</strong> &bull; Skipped dust UTXOs: <strong>{}</strong></p>
  <table>
    <thead><tr><th>Batch</th><th>Privacy Cluster</th><th>Inputs</th><th>Output</th><th>Fee</th><th>Destination</th><th>Unsigned TxID</th></tr></thead>
    <tbody>{}</tbody>
  </table>
</section>"#,
            html_escape(&plan.destination_descriptor),
            change_note,
            plan.fee_rate_sat_vb,
            plan.total_fee_sat,
            plan.skipped_utxos.len(),
            batch_rows
        );
    }

    let dest_class_str = serde_json::to_value(crisis_simulation.destination_script)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_else(|| format!("{:?}", crisis_simulation.destination_script));

    format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline';" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>btc-pq-auditor — Cryptographic Exposure Report</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #111827; margin: 2rem auto; max-width: 980px; padding: 0 1rem; line-height: 1.45; }}
  h1 {{ margin-bottom: 0.25rem; font-size: 1.6rem; }}
  h2 {{ margin-top: 1.8rem; font-size: 1.15rem; border-bottom: 1px solid #d1d5db; padding-bottom: 0.3rem; }}
  .meta {{ color: #4b5563; font-size: 0.9rem; margin-bottom: 1.25rem; }}
  .cards {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 0.75rem; margin-bottom: 1.25rem; }}
  .card {{ border: 1px solid #d1d5db; border-radius: 8px; padding: 0.75rem 1rem; background: #f9fafb; }}
  .card .lbl {{ font-size: 0.78rem; color: #6b7280; text-transform: uppercase; }}
  .card .val {{ font-size: 1.05rem; font-weight: 700; margin-top: 0.2rem; }}
  .warn-box {{ border: 1px solid #f59e0b; background: #fffbeb; padding: 0.75rem 1rem; border-radius: 8px; margin-bottom: 1rem; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 0.85rem; margin-top: 0.5rem; }}
  th, td {{ text-align: left; padding: 0.45rem 0.55rem; border-bottom: 1px solid #e5e7eb; }}
  th {{ background: #f3f4f6; font-weight: 600; }}
  .mono {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.78rem; word-break: break-all; }}
  .badge {{ display: inline-block; padding: 0.12rem 0.45rem; border-radius: 4px; font-size: 0.74rem; font-weight: 700; }}
  .badge-critical {{ background: #fee2e2; color: #991b1b; }}
  .badge-high {{ background: #ffedd5; color: #9a3412; }}
  .badge-medium {{ background: #fef3c7; color: #92400e; }}
  .badge-low {{ background: #d1fae5; color: #065f46; }}
  .badge-none {{ background: #e5e7eb; color: #374151; }}
  .badge-unknown {{ background: #ede9fe; color: #5b21b6; }}
  @media print {{
    body {{ margin: 0.5in; max-width: none; }}
    .card {{ break-inside: avoid; }}
    table {{ page-break-inside: auto; }}
    tr {{ page-break-inside: avoid; }}
  }}
</style>
</head>
<body>
  <h1>Bitcoin Post-Quantum Exposure Audit Report</h1>
  <p class="meta">Network: <strong>{}</strong> &bull; Zero-Custody Read-Only Audit (No private keys handled)</p>
  <div class="cards">
    <div class="card"><div class="lbl">Total UTXOs</div><div class="val">{}</div></div>
    <div class="card"><div class="lbl">Total Audited Value</div><div class="val">{}</div></div>
    <div class="card"><div class="lbl">Long-Range Exposed</div><div class="val">{}</div></div>
  </div>
  {}
  <section>
    <h2>Exposure Breakdown by Risk Tier</h2>
    <table>
      <thead><tr><th>Risk Tier</th><th>UTXOs</th><th>Total Value</th></tr></thead>
      <tbody>{}</tbody>
    </table>
  </section>
  <section>
    <h2>Crisis Fee &amp; Blockspace Simulation (&rarr; {})</h2>
    <table>
      <thead><tr><th>Fee Rate</th><th>Est. vBytes</th><th>Migration Fee</th><th>% Exposed Value</th><th>Blocks Needed</th><th>Stranded Dust</th></tr></thead>
      <tbody>{}</tbody>
    </table>
  </section>
  {}
  <section>
    <h2>Audited UTXOs</h2>
    <table>
      <thead><tr><th>Outpoint</th><th>Address</th><th>Script</th><th>Risk Tier</th><th>Value</th><th>Privacy Label</th></tr></thead>
      <tbody>{}</tbody>
    </table>
  </section>
</body>
</html>
"#,
        html_escape(&summary.network),
        summary.total_utxos,
        format_btc(summary.total_sat),
        format_btc(summary.long_range_exposed_sat),
        warnings_html,
        tier_rows,
        html_escape(&dest_class_str),
        sim_rows,
        plan_section,
        utxo_rows
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use pq_core::{
        audit_snapshot, simulate_crisis_fees, AddressSpendHistory, AuditSnapshot, ScriptClass,
        UtxoRecord,
    };
    use pq_planner::{build_migration_plan, script_map_from_snapshot, MigrationPlanConfig};

    const DEST_XPUB: &str = "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8";

    #[test]
    fn generates_csv_json_and_self_contained_html() {
        let snap = AuditSnapshot {
            network: "bitcoin".to_string(),
            utxos: vec![UtxoRecord {
                outpoint: "1111111111111111111111111111111111111111111111111111111111111111:0"
                    .to_string(),
                value_sat: 400_000,
                script_pubkey_hex:
                    "5120a398a6f7f98d0db24a4288a9024c68617a368a4d5c9f1f565656565656565656"
                        .to_string(),
                address: None,
                descriptor_hint: None,
                descriptor: None,
                spend_history: AddressSpendHistory::default(),
                label: Some("=danger<script>".to_string()),
            }],
            labels: vec![],
            descriptor_warnings: vec!["BIP 32 xpub unhardened warning".to_string()],
        };

        let summary = audit_snapshot(&snap);
        let sim = simulate_crisis_fees(&summary, ScriptClass::P2wpkh, &[1, 10, 50, 200, 500]);
        let raw_scripts = script_map_from_snapshot(&snap);
        let cfg = MigrationPlanConfig::new(format!("wpkh({DEST_XPUB}/<0;1>/*)"), 10);
        let plan = build_migration_plan(&summary, &raw_scripts, &cfg).unwrap();

        let json = bundle_to_json_pretty(&summary, &sim, Some(&plan)).unwrap();
        assert!(json.contains("crisis_simulation"));
        assert!(json.contains("migration_plan"));

        let csv = to_tax_lot_csv(&plan);
        assert!(csv.contains("INTERNAL_SELF_TRANSFER_PQ_HYGIENE"));
        assert!(csv.contains("label:=danger<script>"));

        let html = to_print_ready_html(&summary, &sim, Some(&plan));
        assert!(html.contains("<!doctype html>"));
        assert!(html.contains("@media print"));
        assert!(html.contains("500 sat/vB"));
        assert!(!html.contains("<script>"));
        assert!(html.contains("&lt;script&gt;"));
    }

    #[test]
    fn escapes_xss_payloads_in_bip329_labels_descriptors_and_addresses() {
        use pq_core::{Bip329Record, Bip329Type};

        let outpoint = "2222222222222222222222222222222222222222222222222222222222222222:0";
        let snap = AuditSnapshot {
            network: "bitcoin\"><script>alert('net')</script>".to_string(),
            utxos: vec![UtxoRecord {
                outpoint: outpoint.to_string(),
                value_sat: 500_000,
                script_pubkey_hex:
                    "5120a398a6f7f98d0db24a4288a9024c68617a368a4d5c9f1f565656565656565656"
                        .to_string(),
                address: Some("\"><img src=x onerror=alert(1)>".to_string()),
                descriptor_hint: None,
                descriptor: None,
                spend_history: AddressSpendHistory::default(),
                label: None,
            }],
            labels: vec![Bip329Record {
                record_type: Bip329Type::Output,
                reference: outpoint.to_string(),
                label: Some("<script>alert(1)</script>".to_string()),
                origin: None,
                spendable: Some(true),
            }],
            descriptor_warnings: vec!["<b>warn</b><script>alert(2)</script>".to_string()],
        };

        let summary = audit_snapshot(&snap);
        let sim = simulate_crisis_fees(&summary, ScriptClass::P2wpkh, &[1, 10, 50, 200, 500]);
        let raw_scripts = script_map_from_snapshot(&snap);
        let cfg = MigrationPlanConfig::new(format!("wpkh({DEST_XPUB}/<0;1>/*)"), 10);
        let mut plan = build_migration_plan(&summary, &raw_scripts, &cfg).unwrap();
        // Also simulate an untrusted descriptor/address string in rendered plan metadata.
        plan.destination_descriptor
            .push_str("<script>alert('desc')</script>");
        plan.batches[0].destination_address =
            Some("bc1q\"><script>alert('addr')</script>".to_string());

        let html = to_print_ready_html(&summary, &sim, Some(&plan));
        assert!(html.contains("Content-Security-Policy"));
        assert!(!html.contains("<script>"));
        assert!(!html.contains("<img "));
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(html.contains("&quot;&gt;&lt;img src=x onerror=alert(1)&gt;"));
        assert!(html.contains("&lt;script&gt;alert(&#39;desc&#39;)&lt;/script&gt;"));
        assert!(html.contains("&lt;script&gt;alert(&#39;addr&#39;)&lt;/script&gt;"));
        assert!(html.contains("&lt;b&gt;warn&lt;/b&gt;&lt;script&gt;alert(2)&lt;/script&gt;"));
    }
}
