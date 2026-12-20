import type { Finding, Note, Package, ScanReport, Upgrade } from './types';

// Same set as output.printable: control characters and the bidi overrides that can make a package
// name or summary display as something else (Trojan Source style).
// eslint-disable-next-line no-control-regex -- matching control characters is the point
const UNPRINTABLE = /[\u0000-\u001f\u007f-\u009f\u200e\u200f\u202a-\u202e\u2066-\u2069\u2028\u2029]+/g;

export function printable(text: string, limit: number): string {
  const clean = text.replace(UNPRINTABLE, ' ').trim();
  return clean.length <= limit ? clean : `${clean.slice(0, limit - 1)}…`;
}

export function count(n: number, noun: string, plural = `${noun}s`): string {
  return `${n} ${n === 1 ? noun : plural}`;
}

// The JSON has only a package count, so "several ecosystems" is judged from the packages it names.
export function severalEcosystems(report: ScanReport): boolean {
  const packages = [
    ...report.findings.map((f) => f.package),
    ...report.upgrades.map((u) => u.package),
    ...report.not_checked.not_fetched,
  ];
  return new Set(packages.map((p) => p.ecosystem)).size > 1;
}

export function packageLabel(pkg: Package, several: boolean): string {
  const text = `${pkg.name} ${pkg.version}`;
  return printable(several ? `${pkg.ecosystem}/${text}` : text, 60);
}

export function epss(finding: Finding): string {
  if (finding.epss === null) {
    return '-';
  }
  return finding.epss.score < 0.01 ? '<0.01' : finding.epss.score.toFixed(2);
}

export function shownTime(iso: string): string {
  const when = new Date(iso);
  if (Number.isNaN(when.getTime())) {
    return printable(iso, 40);
  }
  return `${when.toISOString().slice(0, 16).replace('T', ' ')} UTC`;
}

export function heading(report: ScanReport): string {
  const mode = report.offline ? ', offline' : '';
  return (
    `${printable(report.input.file, 120)} (${printable(report.input.format, 20)}${mode}): ` +
    `${count(report.input.packages, 'package')}, ${count(report.findings.length, 'finding')}`
  );
}

// The CLI's wording (output._clean_result): an empty table is only "clean" for what was checked.
export function cleanResult(report: ScanReport): string {
  const total = report.input.packages;
  const checked = total - report.not_checked.not_fetched.length;
  if (total === 0) {
    return 'No packages found to check.';
  }
  if (checked === 0) {
    return `None of the ${count(total, 'package')} could be checked, so this is not a clean result.`;
  }
  if (report.not_checked.unreadable.length > 0) {
    const unread = count(report.not_checked.unreadable.length, 'advisory', 'advisories');
    return `Nothing could be ranked: OSV listed ${unread} that couldn't be read. See Not checked.`;
  }
  if (checked < total) {
    return `No known vulnerabilities in the ${checked} of ${total} packages checked.`;
  }
  return `No known vulnerabilities in ${count(total, 'package')}.`;
}

export function notChecked(report: ScanReport, several: boolean): string[] {
  const why = report.offline ? 'not in the cache' : "OSV couldn't be reached and nothing was cached";
  const gaps = report.not_checked.skipped.map((s) => printable(s, 200));
  gaps.push(...report.not_checked.not_fetched.map((p) => `${packageLabel(p, several)}: ${why}`));
  gaps.push(
    ...report.not_checked.unreadable.map(
      (u) => `${printable(u.id, 40)} for ${packageLabel(u.package, several)}: ${printable(u.reason, 160)}`,
    ),
  );
  const missing = report.not_checked.epss_missing;
  if (missing.length > 0) {
    gaps.push(`no EPSS answer for ${count(missing.length, 'CVE')}: ${missing.map((c) => printable(c, 40)).join(', ')}`);
  }
  return gaps;
}

export function dataLine(report: ScanReport): string {
  const { sources } = report;
  const parts: string[] = [];
  if (sources.osv_oldest !== null) {
    parts.push(`OSV from ${shownTime(sources.osv_oldest)}`);
  }
  if (sources.epss_oldest !== null) {
    parts.push(`EPSS from ${shownTime(sources.epss_oldest)}`);
  }
  if (!sources.kev_checked) {
    parts.push('KEV not checked');
  } else if (sources.kev_fetched !== null) {
    parts.push(`KEV catalog ${printable(sources.kev_version ?? 'unknown', 40)} from ${shownTime(sources.kev_fetched)}`);
  }
  return `Data: ${parts.length > 0 ? parts.join(', ') : 'nothing looked up'}`;
}

export function upgradeText(upgrade: Upgrade, several: boolean): string {
  let text = packageLabel(upgrade.package, several);
  if (upgrade.to !== null) {
    text += ` → ${printable(upgrade.to, 40)}`;
  }
  if (upgrade.problem !== null) {
    text += `: ${printable(upgrade.problem, 200)}`;
  }
  if (upgrade.unfixed.length > 0) {
    const ids = upgrade.unfixed.map((i) => printable(i, 40)).join(', ');
    text += upgrade.to !== null || upgrade.problem !== null ? `; no fixed version for ${ids}` : `: no fixed version for ${ids}`;
  }
  return text;
}

export function noteSource(note: Note): string {
  if (note.source === 'model') {
    return 'Written by the local model and checked against the advisory data.';
  }
  if (note.rejected !== null) {
    return `Built from the advisory data. The model's note wasn't used: ${printable(note.rejected, 160)}.`;
  }
  return 'Built from the advisory data.';
}

// Links are made only from ids that look like ids, so text from an advisory never becomes a URL.
const ADVISORY_ID = /^[A-Za-z][A-Za-z0-9]*-[A-Za-z0-9._:-]{1,80}$/;
const CVE_ID = /^CVE-\d{4}-\d{4,}$/;

export function osvUrl(id: string): string | null {
  return ADVISORY_ID.test(id) ? `https://osv.dev/vulnerability/${encodeURIComponent(id)}` : null;
}

export function nvdUrl(cve: string): string | null {
  return CVE_ID.test(cve) ? `https://nvd.nist.gov/vuln/detail/${cve}` : null;
}
