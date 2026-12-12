import type { ReactNode } from 'react';
import type { EvidenceClass, Severity } from '../types';
import { label } from '../text';

export const SeverityBadge = ({ value }: { value: Severity | string }) => (
  <span className={`badge sev-${value}`}>{value}</span>
);
export const StatusBadge = ({ value }: { value: string }) => (
  <span className={`badge st-${value}`}>{label(value)}</span>
);
export const ClassBadge = ({ value }: { value: EvidenceClass | string }) => (
  <span className={`badge ev-${value}`} title={EVIDENCE_HELP[value as EvidenceClass]}>
    {value}
  </span>
);
export const EVIDENCE_HELP: Record<EvidenceClass, string> = {
  OBSERVED: 'Seen directly in the logs',
  INFERRED: 'Derived from observed facts by a stated rule',
  POTENTIAL: 'Possible given configuration (reachability, vulnerabilities, rights); not seen',
  UNKNOWN: 'Not enough data to say',
};

export function RiskMeter({ score }: { score: number | null }) {
  if (score === null) return <span className="muted">—</span>;
  const tone = score >= 80 ? 'critical' : score >= 60 ? 'high' : score >= 40 ? 'medium' : 'low';
  return (
    <span className="risk" title={`Risk ${score}/100`}>
      <span className={`risk-bar sev-${tone}`} style={{ width: `${score}%` }} />
      <b>{score}</b>
    </span>
  );
}

export const Card = ({ title, children, actions }: { title?: ReactNode; children: ReactNode; actions?: ReactNode }) => (
  <section className="card">
    {(title || actions) && (
      <header>
        <h3>{title}</h3>
        <div>{actions}</div>
      </header>
    )}
    {children}
  </section>
);

export const ErrorLine = ({ error }: { error: string | null }) =>
  error ? (
    <p className="error" role="alert">
      {error}
    </p>
  ) : null;

export const Empty = ({ children }: { children: ReactNode }) => <p className="muted empty">{children}</p>;
