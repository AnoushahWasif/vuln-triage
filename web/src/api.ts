import type { ScanReport } from './types';

// Same limits as the API (api.MAX_BYTES and the name query's max_length), checked here so a
// file that would be refused is never uploaded.
export const MAX_BYTES = 5 * 1024 * 1024;
const MAX_NAME = 255;

export class ScanError extends Error {}

export async function scanFile(file: File, signal?: AbortSignal): Promise<ScanReport> {
  if (file.size === 0) {
    throw new ScanError('The file is empty.');
  }
  if (file.size > MAX_BYTES) {
    throw new ScanError('The file is over 5 MB.');
  }
  // The format is detected from the end of the name (package-lock.json, .cdx.json), so keep the end.
  const name = file.name.slice(-MAX_NAME) || 'upload';
  let response: Response;
  try {
    response = await fetch(`/scan?name=${encodeURIComponent(name)}`, {
      method: 'POST',
      body: file,
      headers: { 'Content-Type': 'application/octet-stream' },
      signal,
    });
  } catch (err) {
    if (signal?.aborted) {
      throw err;
    }
    throw new ScanError("The scanner couldn't be reached. Is `vuln-triage serve` running?");
  }
  const body: unknown = await response.json().catch(() => null);
  if (!response.ok) {
    throw new ScanError(errorMessage(body) ?? `The scanner answered with an error (${response.status}).`);
  }
  if (!isReport(body)) {
    throw new ScanError("The scanner's answer isn't in the expected shape.");
  }
  return body;
}

function errorMessage(body: unknown): string | null {
  if (typeof body === 'object' && body !== null && 'error' in body && typeof body.error === 'string' && body.error) {
    const text = body.error.charAt(0).toUpperCase() + body.error.slice(1);
    return /[.!?]$/.test(text) ? text : `${text}.`;
  }
  return null;
}

// Only the parts every view relies on; the API and this page ship from the same repo.
function isReport(body: unknown): body is ScanReport {
  if (typeof body !== 'object' || body === null) {
    return false;
  }
  const report = body as Partial<ScanReport>;
  return report.version === 1 && Array.isArray(report.findings) && Array.isArray(report.upgrades);
}
