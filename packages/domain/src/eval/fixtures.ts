import type { IncidentDraft } from '../incident/grouping.js';

/**
 * Expected-output snapshot of a labeled scenario (SOC-05): only the fields an analyst would check, in a stable
 * order, so a change in rules or mappings shows up as a readable diff of datasets fixtures.
 */
export interface ExpectedIncident {
  title: string;
  severity: string;
  rules: string[];
  techniques: string[];
  tactics: string[];
  hosts: string[];
  identities: string[];
}
export interface ScenarioFixture {
  key: string;
  description: string;
  label: { category: string; techniques: string[] };
  events: number;
  incidents: ExpectedIncident[];
}

const sorted = (a: Iterable<string>) => [...new Set(a)].sort();

export function expectedOf(incidents: IncidentDraft[]): ExpectedIncident[] {
  return incidents
    .map((i) => ({
      title: i.title,
      severity: i.severity,
      rules: sorted(i.ruleIds),
      techniques: sorted(i.techniques),
      tactics: sorted(i.tactics),
      hosts: sorted(
        i.entities.filter((e) => e.type === 'asset' && e.role === 'host').map((e) => e.label.toUpperCase()),
      ),
      identities: sorted(i.entities.filter((e) => e.type === 'identity').map((e) => e.label)),
    }))
    .sort((a, b) => a.title.localeCompare(b.title));
}
