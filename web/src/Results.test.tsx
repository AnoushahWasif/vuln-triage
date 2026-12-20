import { render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { Results } from './Results';
import { finding, report } from './test/report';
import type { Finding } from './types';

function open(findings: Finding[] = [finding()], kevChecked = true) {
  const sources = { ...report().sources, kev_checked: kevChecked };
  render(<Results report={report({ findings, sources })} />);
}

function detail() {
  return screen.getByRole('region', { name: /^#\d+ / });
}

test('clicking an advisory opens its detail and moves focus there', async () => {
  open();
  const button = screen.getByRole('button', { name: 'GHSA-h5c8-rqwp-cp95' });
  expect(button).toHaveAttribute('aria-expanded', 'false');

  await userEvent.click(button);

  expect(button).toHaveAttribute('aria-expanded', 'true');
  const heading = screen.getByRole('heading', { name: '#1 GHSA-h5c8-rqwp-cp95 in jinja2 2.11.2' });
  expect(heading).toHaveFocus();
  const panel = detail();
  expect(within(panel).getByText(/HTML attribute injection/)).toBeInTheDocument();
  expect(within(panel).getByText('jinja2 2.11.2 has GHSA-h5c8-rqwp-cp95. Upgrade to 3.1.3.')).toBeInTheDocument();
  expect(within(panel).getByText('Built from the advisory data.')).toBeInTheDocument();
  expect(within(panel).getByText('Upgrade to 3.1.3 or later.')).toBeInTheDocument();
  expect(within(panel).getByText('0.0123 (percentile 0.78), scored 2026-12-19')).toBeInTheDocument();
  expect(within(panel).getByText('CVE-2024-22195 added 2026-01-05')).toBeInTheDocument();
});

test('links every advisory to OSV and every CVE to NVD, in a new tab without a referrer', async () => {
  open();
  await userEvent.click(screen.getByRole('button', { name: 'GHSA-h5c8-rqwp-cp95' }));

  const links = within(detail()).getAllByRole('link');
  expect(links.map((a) => a.getAttribute('href'))).toEqual([
    'https://osv.dev/vulnerability/GHSA-h5c8-rqwp-cp95',
    'https://osv.dev/vulnerability/PYSEC-2024-1',
    'https://nvd.nist.gov/vuln/detail/CVE-2024-22195',
  ]);
  for (const a of links) {
    expect(a).toHaveAttribute('rel', 'noopener noreferrer');
    expect(a).toHaveAttribute('target', '_blank');
  }
});

test('an id that is not an id is shown as text, not a link', async () => {
  open([finding({ ids: ['GHSA-h5c8-rqwp-cp95', 'javascript:alert(1)'], cves: [] })]);
  await userEvent.click(screen.getByRole('button', { name: 'GHSA-h5c8-rqwp-cp95' }));

  const panel = detail();
  expect(within(panel).getByText('javascript:alert(1)').closest('a')).toBeNull();
  expect(within(panel).getAllByRole('link')).toHaveLength(1);
  expect(within(panel).getByText('none')).toBeInTheDocument();
});

test('Close hides the detail and gives focus back to the row', async () => {
  open();
  const button = screen.getByRole('button', { name: 'GHSA-h5c8-rqwp-cp95' });
  await userEvent.click(button);

  await userEvent.click(screen.getByRole('button', { name: 'Close' }));

  expect(screen.queryByRole('button', { name: 'Close' })).not.toBeInTheDocument();
  expect(button).toHaveFocus();
  expect(button).toHaveAttribute('aria-expanded', 'false');
});

test('clicking the open advisory again closes it, and another one switches', async () => {
  open([finding(), finding({ rank: 2, id: 'GHSA-g3rq-g295-4j3m', ids: ['GHSA-g3rq-g295-4j3m'] })]);
  const first = screen.getByRole('button', { name: 'GHSA-h5c8-rqwp-cp95' });

  await userEvent.click(first);
  await userEvent.click(screen.getByRole('button', { name: 'GHSA-g3rq-g295-4j3m' }));
  expect(screen.getByRole('heading', { name: /^#2 GHSA-g3rq-g295-4j3m/ })).toBeInTheDocument();
  expect(screen.queryByRole('heading', { name: /^#1 / })).not.toBeInTheDocument();

  await userEvent.click(screen.getByRole('button', { name: 'GHSA-g3rq-g295-4j3m' }));
  expect(screen.queryByRole('button', { name: 'Close' })).not.toBeInTheDocument();
});

test.each([
  ['on the list, with ransomware use', { cve: 'CVE-2024-22195', added: '2026-01-05', ransomware: true }, true, 'CVE-2024-22195 added 2026-01-05; known use in ransomware campaigns'],
  ['not on the list', null, true, 'not on the list'],
  ['not checked', null, false, 'not checked, so unknown'],
])('KEV %s', async (_, kev, kevChecked, text) => {
  open([finding({ kev })], kevChecked);
  await userEvent.click(screen.getByRole('button', { name: 'GHSA-h5c8-rqwp-cp95' }));

  expect(within(detail()).getByText(text)).toBeInTheDocument();
});

test('says what is missing: no EPSS, no severity, no fix, no summary, no note', async () => {
  open([finding({ epss: null, severity: null, fixed: null, summary: '', note: null, cves: [], kev: null })]);
  await userEvent.click(screen.getByRole('button', { name: 'GHSA-h5c8-rqwp-cp95' }));

  const panel = detail();
  expect(within(panel).getByText('no score')).toBeInTheDocument();
  expect(within(panel).getByText('not given')).toBeInTheDocument();
  expect(within(panel).getByText('No fixed version is known; check the advisory.')).toBeInTheDocument();
  expect(within(panel).getByText('The advisory has no summary.')).toBeInTheDocument();
});

test("a rejected model note says why it wasn't used", async () => {
  const note = { text: 'Template text.', source: 'template' as const, rejected: 'uses markup' };
  open([finding({ note })]);
  await userEvent.click(screen.getByRole('button', { name: 'GHSA-h5c8-rqwp-cp95' }));

  expect(within(detail()).getByText("Built from the advisory data. The model's note wasn't used: uses markup.")).toBeInTheDocument();
});

test('lists the upgrades', () => {
  open();
  expect(screen.getByRole('heading', { name: 'Upgrades' })).toBeInTheDocument();
  expect(screen.getByText('jinja2 2.11.2 → 3.1.3')).toBeInTheDocument();
});
