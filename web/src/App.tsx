import { useEffect, useRef, useState } from 'react';
import { ScanError, scanFile } from './api';
import { printable } from './format';
import { Results } from './Results';
import type { ScanReport } from './types';
import { Upload } from './Upload';

type State =
  | { kind: 'idle' }
  | { kind: 'scanning'; name: string }
  | { kind: 'done'; report: ScanReport }
  | { kind: 'error'; message: string };

export function App() {
  const [state, setState] = useState<State>({ kind: 'idle' });
  const running = useRef<AbortController | null>(null);

  useEffect(() => () => running.current?.abort(), []);

  async function scan(file: File) {
    // A new file replaces the scan in progress, so an older answer can't land on top of a newer one.
    running.current?.abort();
    const controller = new AbortController();
    running.current = controller;
    setState({ kind: 'scanning', name: file.name });
    try {
      const report = await scanFile(file, controller.signal);
      if (!controller.signal.aborted) {
        setState({ kind: 'done', report });
      }
    } catch (err) {
      if (!controller.signal.aborted) {
        setState({ kind: 'error', message: err instanceof ScanError ? err.message : 'Something went wrong while scanning.' });
      }
    }
  }

  function cancel() {
    running.current?.abort();
    running.current = null;
    setState({ kind: 'idle' });
  }

  return (
    <main>
      <h1>vuln-triage</h1>
      <p>Rank the known vulnerabilities in a lockfile or SBOM.</p>
      <Upload busy={state.kind === 'scanning'} onFile={(file) => void scan(file)} onCancel={cancel} />
      {state.kind === 'scanning' && <p role="status">Scanning {printable(state.name, 120)}…</p>}
      {state.kind === 'error' && (
        <p role="alert" className="error">
          {state.message}
        </p>
      )}
      {state.kind === 'done' && <Results report={state.report} />}
    </main>
  );
}
