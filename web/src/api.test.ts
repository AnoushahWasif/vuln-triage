import { MAX_BYTES, ScanError, scanFile } from './api';
import { report } from './test/report';

const fetchMock = vi.fn<typeof fetch>();

beforeEach(() => {
  vi.stubGlobal('fetch', fetchMock);
});

afterEach(() => {
  vi.unstubAllGlobals();
  fetchMock.mockReset();
});

function file(text = '{}', name = 'package-lock.json'): File {
  return new File([text], name);
}

function sent(): [string, RequestInit | undefined] {
  const call = fetchMock.mock.calls[0];
  if (call === undefined) {
    throw new Error('fetch was not called');
  }
  return [String(call[0]), call[1]];
}

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
}

test('posts the file as the raw body with its name in the query', async () => {
  fetchMock.mockResolvedValue(json(report()));
  const upload = file('{"lockfileVersion": 3}', 'my lock#1.json');

  await scanFile(upload);

  const [url, init] = sent();
  expect(url).toBe('/scan?name=my%20lock%231.json');
  expect(init?.method).toBe('POST');
  expect(init?.body).toBe(upload);
});

test('returns the report', async () => {
  const expected = report();
  fetchMock.mockResolvedValue(json(expected));

  await expect(scanFile(file())).resolves.toEqual(expected);
});

test('keeps the end of a long name, where the format is detected from', async () => {
  fetchMock.mockResolvedValue(json(report()));

  await scanFile(file('{}', 'a'.repeat(300) + '.cdx.json'));

  const name = new URL(sent()[0], 'http://x').searchParams.get('name') ?? '';
  expect(name).toHaveLength(255);
  expect(name.endsWith('.cdx.json')).toBe(true);
});

test('refuses an empty file without uploading it', async () => {
  await expect(scanFile(file(''))).rejects.toThrow(new ScanError('The file is empty.'));
  expect(fetchMock).not.toHaveBeenCalled();
});

test('refuses a file over 5 MB without uploading it', async () => {
  const big = new File([new Uint8Array(MAX_BYTES + 1)], 'big.json');

  await expect(scanFile(big)).rejects.toThrow('The file is over 5 MB.');
  expect(fetchMock).not.toHaveBeenCalled();
});

test('accepts a file of exactly 5 MB', async () => {
  fetchMock.mockResolvedValue(json(report()));

  await scanFile(new File([new Uint8Array(MAX_BYTES)], 'edge.json'));

  expect(fetchMock).toHaveBeenCalledOnce();
});

test("shows the API's own error message", async () => {
  fetchMock.mockResolvedValue(json({ error: 'CycloneDX XML is not supported, only JSON' }, 400));

  await expect(scanFile(file())).rejects.toThrow('CycloneDX XML is not supported, only JSON.');
});

test("doesn't add a second full stop", async () => {
  fetchMock.mockResolvedValue(json({ error: 'too many scans at once, try again shortly.' }, 429));

  await expect(scanFile(file())).rejects.toThrow('Too many scans at once, try again shortly.');
});

test.each([
  ['not JSON', new Response('<html>Bad Gateway</html>', { status: 502 })],
  ['JSON without an error field', json({ detail: 'x' }, 500)],
  ['an empty error', json({ error: '' }, 503)],
])('falls back to the status for an error that is %s', async (_, response) => {
  fetchMock.mockResolvedValue(response);

  await expect(scanFile(file())).rejects.toThrow(`The scanner answered with an error (${response.status}).`);
});

test.each([
  ['not JSON', new Response('ok', { status: 200 })],
  ['another version', json({ ...report(), version: 2 })],
  ['missing findings', json({ version: 1, upgrades: [] })],
  ['null', json(null)],
])('refuses an answer that is %s', async (_, response) => {
  fetchMock.mockResolvedValue(response);

  await expect(scanFile(file())).rejects.toThrow("The scanner's answer isn't in the expected shape.");
});

test("says the scanner couldn't be reached on a network failure", async () => {
  fetchMock.mockRejectedValue(new TypeError('Failed to fetch'));

  await expect(scanFile(file())).rejects.toThrow("The scanner couldn't be reached.");
});

test('passes a cancellation through instead of calling it a network failure', async () => {
  const controller = new AbortController();
  controller.abort();
  fetchMock.mockRejectedValue(new DOMException('aborted', 'AbortError'));

  await expect(scanFile(file(), controller.signal)).rejects.toMatchObject({ name: 'AbortError' });
});
