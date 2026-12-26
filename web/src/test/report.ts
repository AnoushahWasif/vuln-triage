import type { Finding, ScanReport } from '../types';

export function finding(overrides: Partial<Finding> = {}): Finding {
  return {
    rank: 1,
    tier: 'exploited',
    tier_label: 'Exploited now',
    package: { ecosystem: 'PyPI', name: 'jinja2', version: '2.11.2' },
    id: 'GHSA-h5c8-rqwp-cp95',
    ids: ['GHSA-h5c8-rqwp-cp95', 'PYSEC-2024-1'],
    cves: ['CVE-2024-22195'],
    summary: 'Jinja vulnerable to HTML attribute injection when passing user input as keys to xmlattr filter',
    severity: 'MODERATE',
    epss: { score: 0.0123, percentile: 0.78, date: '2026-12-19' },
    kev: { cve: 'CVE-2024-22195', added: '2026-01-05', ransomware: false },
    fixed: '3.1.3',
    dev_only: false,
    reasons: ['on the CISA KEV list since 2026-01-05'],
    note: { text: 'jinja2 2.11.2 has GHSA-h5c8-rqwp-cp95. Upgrade to 3.1.3.', source: 'template', rejected: null },
    ...overrides,
  };
}

export function report(overrides: Partial<ScanReport> = {}): ScanReport {
  return {
    version: 1,
    tool: { name: 'vuln-triage', version: '0.1.0' },
    input: { file: 'requirements.txt', format: 'requirements', packages: 3 },
    offline: false,
    sources: {
      osv_oldest: '2026-12-20T10:00:00+00:00',
      epss_oldest: '2026-12-20T10:00:00+00:00',
      kev_checked: true,
      kev_version: '2026.12.19',
      kev_fetched: '2026-12-20T10:00:00+00:00',
    },
    findings: [finding()],
    upgrades: [{ package: finding().package, to: '3.1.3', unfixed: [], problem: null }],
    withdrawn: [],
    not_checked: { skipped: [], not_fetched: [], unreadable: [], epss_missing: [] },
    warnings: [],
    ...overrides,
  };
}
