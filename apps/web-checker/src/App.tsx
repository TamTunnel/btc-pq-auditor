// SPDX-License-Identifier: Apache-2.0

import { useEffect, useState } from 'react';
import initWasm, {
  assess_single_target,
  audit_offline_json,
  validate_single_address_input,
} from './wasm/pq_wasm';
import { fetchEsploraAddressStats } from './esplora';
import type {
  DestScript,
  EsploraAddressStats,
  LookupMode,
  OfflineAuditResult,
  RiskTier,
  SingleTargetCheckResult,
} from './types';

const DEFAULT_PUBLIC_ESPLORA = 'https://mempool.space/api';
const REPO_URL = 'https://github.com/TamTunnel/btc-pq-auditor';

const SAMPLE_OFFLINE_SNAPSHOT = JSON.stringify(
  {
    network: 'bitcoin',
    utxos: [
      {
        outpoint: '4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b:0',
        value_sat: 5000000,
        script_pubkey_hex:
          '5120a398a6f7f98d0db24a4288a9024c68617a368a4d5c9f1f565656565656565656',
        label: 'taproot-savings',
      },
      {
        outpoint: '9b1a2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef:1',
        value_sat: 1200000,
        script_pubkey_hex: '0014751e76e8199196d454941c45d1b3a323f1433bd6',
        address: 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4',
        spend_history: { confirmed_spend_count: 2, has_unconfirmed_spend: false },
        label: 'reused-exchange-withdrawal',
      },
      {
        outpoint: '1111111111111111111111111111111111111111111111111111111111111111:0',
        value_sat: 2500000,
        script_pubkey_hex: '0014751e76e8199196d454941c45d1b3a323f1433bd6',
        label: 'fresh-cold-segwit',
      },
      {
        outpoint: '2222222222222222222222222222222222222222222222222222222222222222:0',
        value_sat: 0,
        script_pubkey_hex: '51024e73',
      },
    ],
  },
  null,
  2,
);

function formatSats(sats: number): string {
  const btc = (sats / 100_000_000).toFixed(8);
  return `${sats.toLocaleString()} sat (${btc} BTC)`;
}

function tierClass(tier: RiskTier): string {
  switch (tier) {
    case 'CRITICAL':
      return 'badge-critical';
    case 'HIGH':
      return 'badge-high';
    case 'MEDIUM':
      return 'badge-medium';
    case 'LOW':
      return 'badge-low';
    case 'NONE':
      return 'badge-none';
    default:
      return 'badge-unknown';
  }
}

export default function App() {
  const [wasmReady, setWasmReady] = useState(false);
  const [wasmError, setWasmError] = useState<string | null>(null);

  const [mode, setMode] = useState<LookupMode>('public_esplora');
  const [addressInput, setAddressInput] = useState('');
  const [customEsploraUrl, setCustomEsploraUrl] = useState('https://mempool.space/api');
  const [destScript, setDestScript] = useState<DestScript>('p2wpkh');

  // Offline paste controls
  const [offlineInput, setOfflineInput] = useState('');
  const [offlineSpendCount, setOfflineSpendCount] = useState(0);
  const [offlineMempoolSpend, setOfflineMempoolSpend] = useState(false);

  const [loading, setLoading] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [singleResult, setSingleResult] = useState<SingleTargetCheckResult | null>(null);
  const [chainStats, setChainStats] = useState<EsploraAddressStats | null>(null);
  const [offlineJsonResult, setOfflineJsonResult] = useState<OfflineAuditResult | null>(null);

  useEffect(() => {
    initWasm()
      .then(() => setWasmReady(true))
      .catch((err) => setWasmError(err instanceof Error ? err.message : String(err)));
  }, []);

  async function handleRunCheck(e: React.FormEvent) {
    e.preventDefault();
    if (!wasmReady) return;

    setErrorMsg(null);
    setSingleResult(null);
    setChainStats(null);
    setOfflineJsonResult(null);

    if (mode === 'offline_paste') {
      const trimmed = offlineInput.trim();
      if (!trimmed) {
        setErrorMsg('Paste a Bitcoin address, hex scriptPubKey, or AuditSnapshot/UTXO JSON.');
        return;
      }
      if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
        try {
          const jsonOut = audit_offline_json(trimmed, destScript);
          setOfflineJsonResult(JSON.parse(jsonOut) as OfflineAuditResult);
        } catch (err) {
          setErrorMsg(String(err));
        }
      } else {
        try {
          const jsonOut = assess_single_target(
            trimmed,
            BigInt(0),
            BigInt(offlineSpendCount),
            offlineMempoolSpend,
            destScript,
            false,
          );
          setSingleResult(JSON.parse(jsonOut) as SingleTargetCheckResult);
        } catch (err) {
          setErrorMsg(String(err));
        }
      }
      return;
    }

    // Modes 1 & 2: Single-address Esplora lookup
    let validatedAddress: string;
    try {
      validatedAddress = validate_single_address_input(addressInput);
      // Verify address syntax/classification locally before any network request leaves the browser.
      assess_single_target(validatedAddress, BigInt(0), BigInt(0), false, destScript, true);
    } catch (err) {
      setErrorMsg(String(err));
      return;
    }

    const endpoint =
      mode === 'public_esplora' ? DEFAULT_PUBLIC_ESPLORA : customEsploraUrl.trim();
    if (!endpoint) {
      setErrorMsg('Enter an HTTPS Esplora API base URL.');
      return;
    }

    setLoading(true);
    try {
      const stats = await fetchEsploraAddressStats(endpoint, validatedAddress);
      const jsonOut = assess_single_target(
        validatedAddress,
        BigInt(stats.balanceSat),
        BigInt(stats.confirmedSpendCount),
        stats.hasUnconfirmedSpend,
        destScript,
        true,
      );
      setChainStats(stats);
      setSingleResult(JSON.parse(jsonOut) as SingleTargetCheckResult);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="page">
      <header className="hero">
        <div className="hero-top">
          <span className="pill">Apache-2.0 • Zero Custody • Powered by pq-core WASM</span>
          <a className="gh-link" href={REPO_URL} target="_blank" rel="noreferrer">
            GitHub Repository →
          </a>
        </div>
        <h1>Bitcoin Quantum-Exposure Checker</h1>
        <p className="subtitle">
          Inspect whether an address or UTXO exposes its public key to long-range quantum attacks
          (Shor&apos;s algorithm) on Bitcoin&apos;s public ledger. All classification and vByte math
          runs locally in your browser via WebAssembly compiled from <code>pq-core</code>.
        </p>
      </header>

      {wasmError && (
        <div className="alert alert-danger">
          <strong>WASM Initialization Failed:</strong> {wasmError}
        </div>
      )}

      <section className="card">
        <div className="mode-tabs" role="tablist" aria-label="Lookup mode">
          <button
            type="button"
            className={mode === 'public_esplora' ? 'tab active' : 'tab'}
            onClick={() => {
              setMode('public_esplora');
              setErrorMsg(null);
            }}
          >
            1. Public Esplora (mempool.space)
          </button>
          <button
            type="button"
            className={mode === 'custom_esplora' ? 'tab active' : 'tab'}
            onClick={() => {
              setMode('custom_esplora');
              setErrorMsg(null);
            }}
          >
            2. Custom Esplora URL
          </button>
          <button
            type="button"
            className={mode === 'offline_paste' ? 'tab active' : 'tab'}
            onClick={() => {
              setMode('offline_paste');
              setErrorMsg(null);
            }}
          >
            3. Offline Paste Mode (Zero Network)
          </button>
        </div>

        {mode === 'public_esplora' && (
          <div className="notice notice-warn">
            <strong>Privacy Disclosure:</strong> Querying <code>mempool.space/api</code> sends your
            browser&apos;s IP address and the queried Bitcoin address to mempool.space. Extended keys
            (<code>xpub</code>/<code>ypub</code>/<code>zpub</code>) and descriptors are strictly
            blocked. For private full-wallet audits, use <strong>Offline Paste Mode</strong> or run{' '}
            <code>pq-cli</code> locally.
          </div>
        )}

        {mode === 'custom_esplora' && (
          <div className="notice notice-info">
            <strong>Self-Hosted Esplora Note:</strong> Your browser must be able to reach an
            HTTPS/CORS-enabled Esplora endpoint (e.g., <code>https://your-node/api</code>). Standard
            HTTP endpoints on an HTTPS origin will be blocked by browser mixed-content rules—use{' '}
            <strong>Offline Paste Mode</strong> or <code>pq-cli</code> if blocked.
          </div>
        )}

        {mode === 'offline_paste' && (
          <div className="notice notice-ok">
            <strong>Zero-Network Mode:</strong> Nothing leaves your browser. Paste a raw Bitcoin
            address, hex <code>scriptPubKey</code>, or an <code>AuditSnapshot</code> JSON exported
            from <code>pq-cli</code>.
          </div>
        )}

        <form onSubmit={handleRunCheck} className="form">
          {mode !== 'offline_paste' ? (
            <>
              {mode === 'custom_esplora' && (
                <label className="field">
                  <span>Esplora API Base URL</span>
                  <input
                    type="url"
                    value={customEsploraUrl}
                    onChange={(e) => setCustomEsploraUrl(e.target.value)}
                    placeholder="https://your-esplora.example/api"
                    required
                  />
                </label>
              )}
              <label className="field">
                <span>Single Bitcoin Address (xpubs &amp; descriptors rejected)</span>
                <input
                  type="text"
                  value={addressInput}
                  onChange={(e) => setAddressInput(e.target.value)}
                  placeholder="bc1p... / bc1q... / 1... / 3..."
                  spellCheck={false}
                  autoComplete="off"
                />
              </label>
              <div className="quick-row">
                <span>Try sample:</span>
                <button
                  type="button"
                  className="chip"
                  onClick={() =>
                    setAddressInput(
                      'bc1p5d7rjq7g6rdk2yhzks9smlaqtedr4dekq08ge8ztwac72sfr9rusxg3297',
                    )
                  }
                >
                  Taproot (P2TR)
                </button>
                <button
                  type="button"
                  className="chip"
                  onClick={() =>
                    setAddressInput('bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4')
                  }
                >
                  SegWit (P2WPKH)
                </button>
              </div>
            </>
          ) : (
            <>
              <label className="field">
                <span>Address, Hex scriptPubKey, or AuditSnapshot JSON</span>
                <textarea
                  rows={7}
                  value={offlineInput}
                  onChange={(e) => setOfflineInput(e.target.value)}
                  placeholder="Paste bc1p..., 51024e73, or { &quot;network&quot;: &quot;bitcoin&quot;, &quot;utxos&quot;: [...] }"
                  spellCheck={false}
                />
              </label>
              <div className="offline-controls">
                <label className="inline-field">
                  <span>Confirmed Spend Count (for single address/hex):</span>
                  <input
                    type="number"
                    min={0}
                    value={offlineSpendCount}
                    onChange={(e) => setOfflineSpendCount(Math.max(0, Number(e.target.value)))}
                  />
                </label>
                <label className="checkbox-field">
                  <input
                    type="checkbox"
                    checked={offlineMempoolSpend}
                    onChange={(e) => setOfflineMempoolSpend(e.target.checked)}
                  />
                  <span>Active unconfirmed mempool spend</span>
                </label>
              </div>
              <div className="quick-row">
                <span>Samples:</span>
                <button
                  type="button"
                  className="chip"
                  onClick={() =>
                    setOfflineInput(
                      'bc1p5d7rjq7g6rdk2yhzks9smlaqtedr4dekq08ge8ztwac72sfr9rusxg3297',
                    )
                  }
                >
                  Taproot Address
                </button>
                <button
                  type="button"
                  className="chip"
                  onClick={() => setOfflineInput('51024e73')}
                >
                  P2A Anchor Hex (51024e73)
                </button>
                <button
                  type="button"
                  className="chip"
                  onClick={() => setOfflineInput(SAMPLE_OFFLINE_SNAPSHOT)}
                >
                  Mixed AuditSnapshot JSON
                </button>
              </div>
            </>
          )}

          <div className="actions-row">
            <label className="dest-select">
              <span>Migration Target Simulation:</span>
              <select
                value={destScript}
                onChange={(e) => setDestScript(e.target.value as DestScript)}
              >
                <option value="p2wpkh">Fresh P2WPKH (Native SegWit Single-Sig)</option>
                <option value="p2wsh">Fresh P2WSH (Native SegWit Multisig/Script)</option>
              </select>
            </label>

            <button type="submit" className="btn-primary" disabled={!wasmReady || loading}>
              {loading
                ? 'Querying Esplora...'
                : mode === 'offline_paste'
                  ? 'Inspect Locally (Zero Network)'
                  : 'Check Address Exposure'}
            </button>
          </div>
        </form>

        {errorMsg && <div className="alert alert-danger">{errorMsg}</div>}
      </section>

      {singleResult && (
        <section className="card result-card">
          <div className="result-header">
            <div>
              <span className={`badge ${tierClass(singleResult.assessment.risk_tier)}`}>
                {singleResult.assessment.risk_tier}
              </span>
              <span className="script-tag">{singleResult.assessment.script_class}</span>
            </div>
            <span className="vector-tag">{singleResult.assessment.exposure_vector}</span>
          </div>

          <p className="explanation">{singleResult.assessment.explanation}</p>

          {chainStats && (
            <div className="stats-grid">
              <div className="stat-box">
                <span className="stat-label">Current Balance</span>
                <strong>{formatSats(chainStats.balanceSat)}</strong>
              </div>
              <div className="stat-box">
                <span className="stat-label">Confirmed Spends (Reuse)</span>
                <strong>{chainStats.confirmedSpendCount}</strong>
              </div>
              <div className="stat-box">
                <span className="stat-label">Mempool Spend Active</span>
                <strong>{chainStats.hasUnconfirmedSpend ? 'YES' : 'No'}</strong>
              </div>
              <div className="stat-box">
                <span className="stat-label">Est. Input Weight</span>
                <strong>{singleResult.input_vbytes} vB</strong>
              </div>
            </div>
          )}

          {singleResult.migration_estimates.length > 0 && (
            <div className="table-wrap">
              <h3>Estimated Single-UTXO Migration Cost → {destScript.toUpperCase()}</h3>
              <table>
                <thead>
                  <tr>
                    <th>Fee Rate</th>
                    <th>Est. Tx Size</th>
                    <th>Migration Fee</th>
                    <th>Status</th>
                  </tr>
                </thead>
                <tbody>
                  {singleResult.migration_estimates.map((est) => (
                    <tr key={est.fee_rate_sat_vb}>
                      <td>{est.fee_rate_sat_vb} sat/vB</td>
                      <td>{est.total_vbytes} vB</td>
                      <td>{est.total_fee_sat.toLocaleString()} sat</td>
                      <td>
                        {est.uneconomical_utxo_count > 0 ? 'Uneconomical Dust' : 'Spendable'}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}

      {offlineJsonResult && (
        <section className="card result-card">
          <h2>Offline Audit Summary ({offlineJsonResult.summary.network})</h2>
          <div className="stats-grid">
            <div className="stat-box">
              <span className="stat-label">Total UTXOs</span>
              <strong>{offlineJsonResult.summary.total_utxos}</strong>
            </div>
            <div className="stat-box">
              <span className="stat-label">Total Audited Value</span>
              <strong>{formatSats(offlineJsonResult.summary.total_sat)}</strong>
            </div>
            <div className="stat-box">
              <span className="stat-label">Long-Range Exposed</span>
              <strong className="text-danger">
                {formatSats(offlineJsonResult.summary.long_range_exposed_sat)}
              </strong>
            </div>
          </div>

          <div className="table-wrap">
            <h3>Per-UTXO Breakdown</h3>
            <table>
              <thead>
                <tr>
                  <th>Outpoint</th>
                  <th>Script</th>
                  <th>Risk Tier</th>
                  <th>Value</th>
                  <th>Label</th>
                </tr>
              </thead>
              <tbody>
                {offlineJsonResult.summary.utxos.map((u) => (
                  <tr key={u.outpoint}>
                    <td className="mono">{u.outpoint.slice(0, 16)}…</td>
                    <td>{u.assessment.script_class}</td>
                    <td>
                      <span className={`badge ${tierClass(u.assessment.risk_tier)}`}>
                        {u.assessment.risk_tier}
                      </span>
                    </td>
                    <td>{u.value_sat.toLocaleString()} sat</td>
                    <td>{u.privacy_label ?? '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <div className="table-wrap">
            <h3>
              Crisis Fee &amp; Blockspace Simulation →{' '}
              {offlineJsonResult.crisis_simulation.destination_script}
            </h3>
            <table>
              <thead>
                <tr>
                  <th>Fee Rate</th>
                  <th>Total vBytes</th>
                  <th>Total Fee</th>
                  <th>% of Exposed Value</th>
                  <th>Blocks Needed</th>
                  <th>Stranded Dust</th>
                </tr>
              </thead>
              <tbody>
                {offlineJsonResult.crisis_simulation.scenarios.map((s) => (
                  <tr key={s.fee_rate_sat_vb}>
                    <td>{s.fee_rate_sat_vb} sat/vB</td>
                    <td>{s.total_vbytes.toLocaleString()} vB</td>
                    <td>{s.total_fee_sat.toLocaleString()} sat</td>
                    <td>{s.fee_pct_of_exposed_value}%</td>
                    <td>{s.blocks_required}</td>
                    <td>
                      {s.stranded_dust_utxos} ({s.stranded_dust_sat.toLocaleString()} sat)
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}

      <section className="cta-card">
        <div>
          <h2>Need a Full-Wallet Private Audit &amp; Unsigned PSBTs?</h2>
          <p>
            Never paste <code>xpub</code>s or output descriptors into any website. Download the
            open-source Apache-2.0 <strong>pq-cli</strong> to audit your full wallet against your
            local Electrum or Bitcoin Core node, preserve BIP 329 privacy clusters, and generate
            unsigned BIP 174 PSBTs for hardware-wallet signing.
          </p>
          <pre className="cli-snippet">
            <code>
              git clone {REPO_URL}.git &amp;&amp; cd btc-pq-auditor{'\n'}
              cargo run -p pq-cli -- audit-offline --file snapshot.json
            </code>
          </pre>
        </div>
        <a className="btn-secondary" href={REPO_URL} target="_blank" rel="noreferrer">
          Get pq-cli on GitHub
        </a>
      </section>
    </div>
  );
}
