import { Fragment, useState } from 'react';
import { Detail } from './Detail';
import {
  cleanResult,
  count,
  dataLine,
  epss,
  heading,
  notChecked,
  packageLabel,
  printable,
  severalEcosystems,
  upgradeText,
} from './format';
import type { Finding, ScanReport } from './types';

export function Results({ report }: { report: ScanReport }) {
  const several = severalEcosystems(report);
  const gaps = notChecked(report, several);
  const [selected, setSelected] = useState<number | null>(null);

  return (
    <section aria-labelledby="results-heading">
      <h2 id="results-heading">{heading(report)}</h2>
      {report.findings.length > 0 ? (
        <FindingsTable
          findings={report.findings}
          several={several}
          kevChecked={report.sources.kev_checked}
          selected={selected}
          onSelect={setSelected}
        />
      ) : (
        <p className="clean">{cleanResult(report)}</p>
      )}
      <List title="Upgrades" items={report.upgrades.map((u) => upgradeText(u, several))} />
      {report.withdrawn.length > 0 && (
        <p>
          Withdrawn advisories, not ranked:{' '}
          {report.withdrawn.map((w) => `${printable(w.id, 40)} (${packageLabel(w.package, several)})`).join(', ')}
        </p>
      )}
      <List title="Not checked" items={gaps} />
      <List title="Warnings" items={report.warnings.map((w) => printable(w, 300))} />
      <p className="data">{dataLine(report)}</p>
    </section>
  );
}

interface TableProps {
  findings: Finding[];
  several: boolean;
  kevChecked: boolean;
  selected: number | null;
  onSelect: (rank: number | null) => void;
}

function FindingsTable({ findings, several, kevChecked, selected, onSelect }: TableProps) {
  function close(rank: number) {
    onSelect(null);
    document.getElementById(`finding-${rank}`)?.focus();
  }

  return (
    <table>
      <caption>{count(findings.length, 'finding')}, most urgent first</caption>
      <thead>
        <tr>
          <th scope="col">#</th>
          <th scope="col">Tier</th>
          <th scope="col">Package</th>
          <th scope="col">Advisory</th>
          <th scope="col">EPSS</th>
          <th scope="col">Severity</th>
          <th scope="col">Fix</th>
          <th scope="col">Why here</th>
        </tr>
      </thead>
      <tbody>
        {findings.map((f) => (
          <Fragment key={`${f.rank}-${f.id}`}>
            <tr className={f.rank === selected ? 'selected' : undefined}>
              <td>{f.rank}</td>
              <td>
                <span className={`tier tier-${f.tier}`}>{printable(f.tier_label, 20)}</span>
              </td>
              <td>{packageLabel(f.package, several)}</td>
              <td>
                <button
                  type="button"
                  id={`finding-${f.rank}`}
                  className="link"
                  aria-expanded={f.rank === selected}
                  aria-controls={f.rank === selected ? 'detail' : undefined}
                  onClick={() => onSelect(f.rank === selected ? null : f.rank)}
                >
                  {printable(f.id, 40)}
                </button>
              </td>
              <td>{epss(f)}</td>
              <td>{f.severity === null ? '-' : printable(f.severity, 20).toLowerCase()}</td>
              <td>{f.fixed === null ? 'none' : printable(f.fixed, 40)}</td>
              <td>{printable(f.reasons.join('; '), 200)}</td>
            </tr>
            {f.rank === selected && (
              <tr className="detail-row">
                <td colSpan={8}>
                  <Detail finding={f} several={several} kevChecked={kevChecked} onClose={() => close(f.rank)} />
                </td>
              </tr>
            )}
          </Fragment>
        ))}
      </tbody>
    </table>
  );
}

function List({ title, items }: { title: string; items: string[] }) {
  if (items.length === 0) {
    return null;
  }
  return (
    <>
      <h3>{title}</h3>
      <ul>
        {items.map((item, i) => (
          <li key={i}>{item}</li>
        ))}
      </ul>
    </>
  );
}
