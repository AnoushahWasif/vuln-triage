import { useEffect, useRef } from 'react';
import { noteSource, nvdUrl, osvUrl, packageLabel, printable } from './format';
import type { Finding } from './types';

interface Props {
  finding: Finding;
  several: boolean;
  kevChecked: boolean;
  onClose: () => void;
}

export function Detail({ finding, several, kevChecked, onClose }: Props) {
  const heading = useRef<HTMLHeadingElement>(null);

  useEffect(() => {
    heading.current?.focus();
  }, [finding]);

  const { epss, note } = finding;
  return (
    <section id="detail" aria-labelledby="detail-heading" className="detail">
      <h3 id="detail-heading" ref={heading} tabIndex={-1}>
        #{finding.rank} {printable(finding.id, 40)} in {packageLabel(finding.package, several)}
      </h3>
      <p>{printable(finding.summary, 500) || 'The advisory has no summary.'}</p>
      {note !== null && (
        <div className="note">
          <p>{printable(note.text, 600)}</p>
          <p className="hint">{noteSource(note)}</p>
        </div>
      )}
      <dl>
        <dt>Tier</dt>
        <dd>
          {printable(finding.tier_label, 20)}: {printable(finding.reasons.join('; '), 300)}
        </dd>
        <dt>Advisories</dt>
        <dd>
          <Ids ids={finding.ids} url={osvUrl} />
        </dd>
        <dt>CVEs</dt>
        <dd>{finding.cves.length > 0 ? <Ids ids={finding.cves} url={nvdUrl} /> : 'none'}</dd>
        <dt>Severity</dt>
        <dd>{finding.severity === null ? 'not given' : printable(finding.severity, 20).toLowerCase()}</dd>
        <dt>EPSS</dt>
        <dd>
          {epss === null
            ? 'no score'
            : `${epss.score.toFixed(4)} (percentile ${epss.percentile.toFixed(2)}), scored ${printable(epss.date, 20)}`}
        </dd>
        <dt>CISA KEV</dt>
        <dd>{kevText(finding, kevChecked)}</dd>
        <dt>Fix</dt>
        <dd>
          {finding.fixed === null
            ? 'No fixed version is known; check the advisory.'
            : `Upgrade to ${printable(finding.fixed, 40)} or later.`}
        </dd>
      </dl>
      <button type="button" onClick={onClose}>
        Close
      </button>
    </section>
  );
}

function kevText(finding: Finding, kevChecked: boolean): string {
  if (finding.kev !== null) {
    const ransomware = finding.kev.ransomware ? '; known use in ransomware campaigns' : '';
    return `${printable(finding.kev.cve, 40)} added ${printable(finding.kev.added, 20)}${ransomware}`;
  }
  // Without the catalog a missing entry means "unknown", not "safe".
  return kevChecked ? 'not on the list' : 'not checked, so unknown';
}

function Ids({ ids, url }: { ids: string[]; url: (id: string) => string | null }) {
  return (
    <ul className="ids">
      {ids.map((id) => {
        const href = url(id);
        const text = printable(id, 40);
        return (
          <li key={id}>
            {href === null ? (
              text
            ) : (
              <a href={href} target="_blank" rel="noopener noreferrer">
                {text}
              </a>
            )}
          </li>
        );
      })}
    </ul>
  );
}
