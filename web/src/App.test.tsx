import { fireEvent, render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { App } from './App';
import { finding, report } from './test/report';
import type { ScanReport } from './types';

const fetchMock = vi.fn<typeof fetch>();

beforeEach(() => {
  vi.stubGlobal('fetch', fetchMock);
});

afterEach(() => {
  vi.unstubAllGlobals();
  fetchMock.mockReset();
});

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
}

// A fetch that stays open until the test answers it, and fails like the browser's if aborted.
function pending() {
  let answer: (response: Response) => void = () => undefined;
  let signal: AbortSignal | undefined;
  fetchMock.mockImplementationOnce((_, init) => {
    signal = init?.signal ?? undefined;
    return new Promise<Response>((resolve, reject) => {
      answer = resolve;
      signal?.addEventListener('abort', () => reject(new DOMException('aborted', 'AbortError')));
    });
  });
  return { answer: (r: Response) => answer(r), signal: () => signal };
}

async function upload(name = 'requirements.txt') {
  const file = new File(['jinja2==2.11.2\n'], name);
  await userEvent.upload(screen.getByLabelText('Lockfile or SBOM'), file);
  return file;
}

test('shows the page heading', () => {
  render(<App />);
  expect(screen.getByRole('heading', { level: 1, name: 'vuln-triage' })).toBeInTheDocument();
});

test('scans a chosen file and shows the ranked table', async () => {
  fetchMock.mockResolvedValue(json(report()));
  render(<App />);

  await upload();

  expect(await screen.findByRole('heading', { name: 'requirements.txt (requirements): 3 packages, 1 finding' })).toBeInTheDocument();
  const rows = within(screen.getByRole('table')).getAllByRole('row');
  expect(rows).toHaveLength(2);
  const cells = within(rows[1] as HTMLElement).getAllByRole('cell').map((c) => c.textContent);
  expect(cells).toEqual([
    '1',
    'Exploited now',
    'jinja2 2.11.2',
    'GHSA-h5c8-rqwp-cp95',
    '0.01',
    'moderate',
    '3.1.3',
    'on the CISA KEV list since 2026-01-05',
  ]);
  expect(screen.getByText(/^Data: OSV from/)).toBeInTheDocument();
});

test('an empty result uses the clean-result wording and lists what was not checked', async () => {
  const notFetched = [{ ecosystem: 'PyPI', name: 'flask', version: '2.0.0' }];
  fetchMock.mockResolvedValue(
    json(
      report({
        findings: [],
        upgrades: [],
        not_checked: { skipped: [], not_fetched: notFetched, unreadable: [], epss_missing: [] },
      }),
    ),
  );
  render(<App />);

  await upload();

  expect(await screen.findByText('No known vulnerabilities in the 2 of 3 packages checked.')).toBeInTheDocument();
  expect(screen.queryByRole('table')).not.toBeInTheDocument();
  expect(screen.getByRole('heading', { name: 'Not checked' })).toBeInTheDocument();
  expect(screen.getByText("flask 2.0.0: OSV couldn't be reached and nothing was cached")).toBeInTheDocument();
});

test('shows warnings and withdrawn advisories', async () => {
  fetchMock.mockResolvedValue(
    json(report({ warnings: ['EPSS data is 3 days old'], withdrawn: [{ package: finding().package, id: 'GHSA-old' }] })),
  );
  render(<App />);

  await upload();

  expect(await screen.findByText('EPSS data is 3 days old')).toBeInTheDocument();
  expect(screen.getByText('Withdrawn advisories, not ranked: GHSA-old (jinja2 2.11.2)')).toBeInTheDocument();
});

test("shows the API's error as an alert", async () => {
  fetchMock.mockResolvedValue(json({ error: 'CycloneDX XML is not supported, only JSON' }, 400));
  render(<App />);

  await upload('bom.xml');

  expect(await screen.findByRole('alert')).toHaveTextContent('CycloneDX XML is not supported, only JSON.');
});

test('shows a scanning status with a cancel button, and cancel drops a late answer', async () => {
  const request = pending();
  render(<App />);

  await upload();

  expect(screen.getByRole('status')).toHaveTextContent('Scanning requirements.txt…');
  await userEvent.click(screen.getByRole('button', { name: 'Cancel' }));
  expect(request.signal()?.aborted).toBe(true);
  expect(screen.queryByRole('status')).not.toBeInTheDocument();
  expect(screen.queryByRole('button', { name: 'Cancel' })).not.toBeInTheDocument();
  request.answer(json(report()));
  await new Promise((resolve) => setTimeout(resolve, 0));
  expect(screen.queryByRole('table')).not.toBeInTheDocument();
  expect(screen.queryByRole('alert')).not.toBeInTheDocument();
});

test('a new file cancels the scan in progress, and only the newer answer is shown', async () => {
  const first = pending();
  const second = pending();
  render(<App />);

  await upload('first.txt');
  await upload('second.txt');

  expect(first.signal()?.aborted).toBe(true);
  second.answer(json(report({ input: { file: 'second.txt', format: 'requirements', packages: 1 } })));
  expect(await screen.findByRole('heading', { name: /^second\.txt/ })).toBeInTheDocument();
  expect(screen.queryByRole('alert')).not.toBeInTheDocument();
});

test('scans a dropped file', async () => {
  fetchMock.mockResolvedValue(json(report()));
  render(<App />);
  const file = new File(['x==1\n'], 'dropped.txt');

  fireEvent.drop(screen.getByRole('region', { name: 'Upload' }), { dataTransfer: { files: [file] } });

  expect(await screen.findByRole('table')).toBeInTheDocument();
  expect(String(fetchMock.mock.calls[0]?.[0])).toBe('/scan?name=dropped.txt');
});

test('renders text from the file and advisories as text, never as HTML', async () => {
  const hostile: ScanReport = report({
    findings: [
      finding({
        package: { ecosystem: 'PyPI', name: 'evil\u202Egnp.exe', version: '1.0' },
        reasons: ['<img src=x onerror="alert(1)">'],
      }),
    ],
  });
  fetchMock.mockResolvedValue(json(hostile));
  const { container } = render(<App />);

  await upload();

  expect(await screen.findByText('<img src=x onerror="alert(1)">')).toBeInTheDocument();
  expect(container.querySelector('img')).toBeNull();
  expect(screen.getByText('evil gnp.exe 1.0')).toBeInTheDocument();
});

test('a new scan clears the finding picked in the last one', async () => {
  fetchMock.mockResolvedValueOnce(json(report())).mockResolvedValueOnce(json(report()));
  render(<App />);
  await upload();
  await userEvent.click(await screen.findByRole('button', { name: 'GHSA-h5c8-rqwp-cp95' }));
  expect(screen.getByRole('button', { name: 'Close' })).toBeInTheDocument();

  await upload();

  expect(await screen.findByRole('button', { name: 'GHSA-h5c8-rqwp-cp95' })).toHaveAttribute('aria-expanded', 'false');
  expect(screen.queryByRole('button', { name: 'Close' })).not.toBeInTheDocument();
});
