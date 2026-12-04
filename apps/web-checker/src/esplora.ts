// SPDX-License-Identifier: Apache-2.0

import type { EsploraAddressStats } from './types';

interface EsploraAddressResponse {
  chain_stats: {
    funded_txo_sum: number;
    spent_txo_sum: number;
    spent_txo_count: number;
    tx_count: number;
  };
  mempool_stats: {
    funded_txo_sum: number;
    spent_txo_sum: number;
    spent_txo_count: number;
    tx_count: number;
  };
}

export async function fetchEsploraAddressStats(
  baseUrl: string,
  address: string,
): Promise<EsploraAddressStats> {
  const normalizedBase = baseUrl.trim().replace(/\/+$/, '');
  const encodedAddr = encodeURIComponent(address.trim());
  const url = `${normalizedBase}/address/${encodedAddr}`;

  let res: Response;
  try {
    res = await fetch(url, {
      method: 'GET',
      headers: { Accept: 'application/json' },
    });
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new Error(
      `Network/CORS request failed (${msg}). Browser CORS or HTTPS mixed-content rules may block non-HTTPS or unconfigured Esplora endpoints — use Offline Paste Mode or pq-cli instead.`,
    );
  }

  if (!res.ok) {
    const body = await res.text().catch(() => '');
    throw new Error(`Esplora API returned HTTP ${res.status}: ${body || res.statusText}`);
  }

  const data = (await res.json()) as EsploraAddressResponse;
  const chainBalance = data.chain_stats.funded_txo_sum - data.chain_stats.spent_txo_sum;
  const mempoolBalance = data.mempool_stats.funded_txo_sum - data.mempool_stats.spent_txo_sum;

  return {
    balanceSat: Math.max(0, chainBalance + mempoolBalance),
    confirmedSpendCount: data.chain_stats.spent_txo_count,
    hasUnconfirmedSpend: data.mempool_stats.spent_txo_count > 0,
    txCount: data.chain_stats.tx_count + data.mempool_stats.tx_count,
  };
}
