// SPDX-License-Identifier: Apache-2.0

export type RiskTier =
  | 'CRITICAL'
  | 'HIGH'
  | 'MEDIUM'
  | 'LOW'
  | 'NONE'
  | 'UNKNOWN';

export type LookupMode = 'public_esplora' | 'custom_esplora' | 'offline_paste';
export type DestScript = 'p2wpkh' | 'p2wsh';

export interface UtxoAssessment {
  script_class: string;
  risk_tier: RiskTier;
  exposure_vector: string;
  is_long_range_exposed: boolean;
  is_migratable: boolean;
  explanation: string;
}

export interface MigrationCostEstimate {
  total_vbytes: number;
  fee_rate_sat_vb: number;
  total_fee_sat: number;
  economical_utxo_count: number;
  uneconomical_utxo_count: number;
  uneconomical_value_sat: number;
}

export interface SingleTargetCheckResult {
  assessment: UtxoAssessment;
  input_vbytes: number;
  migration_estimates: MigrationCostEstimate[];
}

export interface AssessedUtxo {
  outpoint: string;
  value_sat: number;
  address: string | null;
  privacy_label: string | null;
  assessment: UtxoAssessment;
}

export interface TierSummary {
  utxo_count: number;
  total_sat: number;
}

export interface AuditSummary {
  network: string;
  total_utxos: number;
  total_sat: number;
  long_range_exposed_sat: number;
  by_tier: Record<string, TierSummary>;
  by_script_class: Record<string, TierSummary>;
  descriptor_warnings: string[];
  utxos: AssessedUtxo[];
}

export interface CrisisFeePoint {
  fee_rate_sat_vb: number;
  total_vbytes: number;
  total_fee_sat: number;
  fee_pct_of_exposed_value: number;
  blocks_required: number;
  stranded_dust_utxos: number;
  stranded_dust_sat: number;
}

export interface CrisisSimulation {
  destination_script: string;
  total_exposed_sat: number;
  total_exposed_utxos: number;
  scenarios: CrisisFeePoint[];
}

export interface OfflineAuditResult {
  summary: AuditSummary;
  crisis_simulation: CrisisSimulation;
}

export interface EsploraAddressStats {
  balanceSat: number;
  confirmedSpendCount: number;
  hasUnconfirmedSpend: boolean;
  txCount: number;
}
