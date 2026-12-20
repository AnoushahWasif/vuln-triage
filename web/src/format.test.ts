import {
  cleanResult,
  count,
  dataLine,
  epss,
  heading,
  noteSource,
  notChecked,
  nvdUrl,
  osvUrl,
  packageLabel,
  printable,
  severalEcosystems,
  shownTime,
  upgradeText,
} from './format';
import { finding, report } from './test/report';

const npm = { ecosystem: 'npm', name: 'lodash', version: '4.17.20' };

describe('printable', () => {
  test('replaces control and bidi override characters', () => {
    expect(printable('evil\u202Egnp.exe', 60)).toBe('evil gnp.exe');
    expect(printable('a\u0000b\nc\u2066d', 60)).toBe('a b c d');
  });

  test('cuts long text with an ellipsis at the limit', () => {
    expect(printable('abcdef', 4)).toBe('abc…');
    expect(printable('abcd', 4)).toBe('abcd');
  });
});

test('count picks singular or plural', () => {
  expect(count(1, 'package')).toBe('1 package');
  expect(count(0, 'package')).toBe('0 packages');
  expect(count(2, 'advisory', 'advisories')).toBe('2 advisories');
});

test('epss shows a dash, <0.01 or two decimals', () => {
  expect(epss(finding({ epss: null }))).toBe('-');
  expect(epss(finding({ epss: { score: 0.0099, percentile: 0.5, date: '2026-12-19' } }))).toBe('<0.01');
  expect(epss(finding({ epss: { score: 0.946, percentile: 0.99, date: '2026-12-19' } }))).toBe('0.95');
});

test('the ecosystem is shown only when there is more than one', () => {
  expect(severalEcosystems(report())).toBe(false);
  const mixed = report({ findings: [finding(), finding({ package: npm })] });
  expect(severalEcosystems(mixed)).toBe(true);
  expect(packageLabel(npm, true)).toBe('npm/lodash 4.17.20');
  expect(packageLabel(npm, false)).toBe('lodash 4.17.20');
});

test('shownTime gives UTC minutes and leaves a bad date as text', () => {
  expect(shownTime('2026-12-20T15:30:59+05:00')).toBe('2026-12-20 10:30 UTC');
  expect(shownTime('yesterday')).toBe('yesterday');
});

test('heading matches the CLI', () => {
  expect(heading(report())).toBe('requirements.txt (requirements): 3 packages, 1 finding');
  expect(heading(report({ offline: true, findings: [] }))).toBe('requirements.txt (requirements, offline): 3 packages, 0 findings');
});

describe('cleanResult', () => {
  const empty = (input: number, notChecked: Partial<ReturnType<typeof report>['not_checked']> = {}) =>
    report({
      findings: [],
      input: { file: 'r.txt', format: 'requirements', packages: input },
      not_checked: { skipped: [], not_fetched: [], unreadable: [], epss_missing: [], ...notChecked },
    });

  test('no packages', () => {
    expect(cleanResult(empty(0))).toBe('No packages found to check.');
  });

  test('every package checked', () => {
    expect(cleanResult(empty(1))).toBe('No known vulnerabilities in 1 package.');
  });

  test('some packages not fetched', () => {
    expect(cleanResult(empty(3, { not_fetched: [npm] }))).toBe('No known vulnerabilities in the 2 of 3 packages checked.');
  });

  test('nothing fetched is not clean', () => {
    expect(cleanResult(empty(1, { not_fetched: [npm] }))).toBe(
      'None of the 1 package could be checked, so this is not a clean result.',
    );
  });

  test('unreadable advisories are not clean', () => {
    const unreadable = [{ package: npm, id: 'GHSA-x', reason: 'bad JSON' }];
    expect(cleanResult(empty(2, { unreadable }))).toBe(
      "Nothing could be ranked: OSV listed 1 advisory that couldn't be read. See Not checked.",
    );
  });
});

test('notChecked lists every gap with the right reason', () => {
  const r = report({
    offline: true,
    not_checked: {
      skipped: ['line 3: flask>=2 is not pinned'],
      not_fetched: [npm],
      unreadable: [{ package: npm, id: 'GHSA-x', reason: 'bad JSON' }],
      epss_missing: ['CVE-2024-1', 'CVE-2024-2'],
    },
  });
  expect(notChecked(r, false)).toEqual([
    'line 3: flask>=2 is not pinned',
    'lodash 4.17.20: not in the cache',
    'GHSA-x for lodash 4.17.20: bad JSON',
    'no EPSS answer for 2 CVEs: CVE-2024-1, CVE-2024-2',
  ]);
  expect(notChecked(report({ not_checked: { ...r.not_checked, skipped: [], unreadable: [], epss_missing: [] } }), false)).toEqual([
    "lodash 4.17.20: OSV couldn't be reached and nothing was cached",
  ]);
});

describe('dataLine', () => {
  test('names each source and its age', () => {
    expect(dataLine(report())).toBe(
      'Data: OSV from 2026-12-20 10:00 UTC, EPSS from 2026-12-20 10:00 UTC, KEV catalog 2026.12.19 from 2026-12-20 10:00 UTC',
    );
  });

  test('says KEV was not checked, so a missing KEV entry is not read as safe', () => {
    const sources = { osv_oldest: null, epss_oldest: null, kev_checked: false, kev_version: null, kev_fetched: null };
    expect(dataLine(report({ sources }))).toBe('Data: KEV not checked');
  });

  test('nothing looked up', () => {
    const sources = { osv_oldest: null, epss_oldest: null, kev_checked: true, kev_version: null, kev_fetched: null };
    expect(dataLine(report({ sources }))).toBe('Data: nothing looked up');
  });
});

describe('upgradeText', () => {
  const pkg = { ecosystem: 'PyPI', name: 'urllib3', version: '1.24.1' };

  test('the version to move to', () => {
    expect(upgradeText({ package: pkg, to: '1.26.19', unfixed: [], problem: null }, false)).toBe('urllib3 1.24.1 → 1.26.19');
  });

  test('advisories with no fix, alone and after a version', () => {
    expect(upgradeText({ package: pkg, to: null, unfixed: ['GHSA-a', 'GHSA-b'], problem: null }, false)).toBe(
      'urllib3 1.24.1: no fixed version for GHSA-a, GHSA-b',
    );
    expect(upgradeText({ package: pkg, to: '2.0', unfixed: ['GHSA-a'], problem: null }, false)).toBe(
      'urllib3 1.24.1 → 2.0; no fixed version for GHSA-a',
    );
  });

  test('a problem finding the version', () => {
    expect(upgradeText({ package: pkg, to: null, unfixed: [], problem: 'versions could not be compared' }, false)).toBe(
      'urllib3 1.24.1: versions could not be compared',
    );
  });
});

test('noteSource says where the note came from and why a model note was dropped', () => {
  expect(noteSource({ text: 'x', source: 'model', rejected: null })).toBe(
    'Written by the local model and checked against the advisory data.',
  );
  expect(noteSource({ text: 'x', source: 'template', rejected: null })).toBe('Built from the advisory data.');
  expect(noteSource({ text: 'x', source: 'template', rejected: 'mentions version 9.9 not in the data' })).toBe(
    "Built from the advisory data. The model's note wasn't used: mentions version 9.9 not in the data.",
  );
});

describe('links', () => {
  test.each(['GHSA-h5c8-rqwp-cp95', 'PYSEC-2021-66', 'CVE-2024-22195', 'RUSTSEC-2023-0001'])('OSV link for %s', (id) => {
    expect(osvUrl(id)).toBe(`https://osv.dev/vulnerability/${id}`);
  });

  test.each(['javascript:alert(1)', 'https://evil.example', '../../admin', 'GHSA-a b', '', 'GHSA-'])(
    'no link for %j',
    (id) => {
      expect(osvUrl(id)).toBeNull();
    },
  );

  test('NVD links only for CVE ids', () => {
    expect(nvdUrl('CVE-2024-22195')).toBe('https://nvd.nist.gov/vuln/detail/CVE-2024-22195');
    expect(nvdUrl('CVE-2024-1')).toBeNull();
    expect(nvdUrl('CVE-2024-22195/../x')).toBeNull();
  });
});
