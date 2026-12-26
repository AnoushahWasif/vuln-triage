// The JSON from `vuln-triage scan --format json` and POST /scan (output.to_json, version 1).

export interface Package {
  ecosystem: string;
  name: string;
  version: string;
}

export type Tier = 'exploited' | 'likely' | 'possible' | 'no_cve';

export interface Finding {
  rank: number;
  tier: Tier;
  tier_label: string;
  package: Package;
  id: string;
  ids: string[];
  cves: string[];
  summary: string;
  severity: string | null;
  epss: { score: number; percentile: number; date: string } | null;
  kev: { cve: string; added: string; ransomware: boolean } | null;
  fixed: string | null;
  dev_only: boolean;
  reasons: string[];
  note: Note | null;
}

export interface Note {
  text: string;
  source: 'model' | 'template';
  rejected: string | null;
}

export interface Upgrade {
  package: Package;
  to: string | null;
  unfixed: string[];
  problem: string | null;
}

export interface ScanReport {
  version: 1;
  tool: { name: string; version: string };
  input: { file: string; format: string; packages: number };
  offline: boolean;
  sources: {
    osv_oldest: string | null;
    epss_oldest: string | null;
    kev_checked: boolean;
    kev_version: string | null;
    kev_fetched: string | null;
  };
  findings: Finding[];
  upgrades: Upgrade[];
  withdrawn: { package: Package; id: string }[];
  not_checked: {
    skipped: string[];
    not_fetched: Package[];
    unreadable: { package: Package; id: string; reason: string }[];
    epss_missing: string[];
  };
  warnings: string[];
}
