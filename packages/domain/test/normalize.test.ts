import { describe, expect, it } from 'vitest';
import { validate } from '@tracea/contracts';
import { normalize, detectNormalizer, redactText, REDACTED } from '../src/normalize/index.js';
import { idFor } from '../src/util/ids.js';
import { apt29, atomic, atomicFiles, SOURCE, TENANT } from './helpers/data.js';

const run = (payload: Record<string, unknown>, i = 0) =>
  normalize({
    tenantId: TENANT,
    sourceId: SOURCE,
    sourceType: 'edr',
    rawEventId: idFor('raw', i),
    receivedAt: new Date('2020-05-02T04:00:00Z'),
    normalizedAt: new Date('2020-05-02T04:00:01Z'),
    payload,
    mappingVersion: 'test',
  });

describe('normalizers on the curated datasets', () => {
  const day1 = apt29(1, 'windows');

  it('every APT29 day-1 host event normalizes and validates', () => {
    let bad = 0;
    day1.forEach((p, i) => {
      const r = validate('normalized-event.v1', run(p, i));
      if (!r.ok && bad++ < 3) console.error(JSON.stringify(r.issues).slice(0, 500));
    });
    expect(bad).toBe(0);
  });

  it('every Zeek and atomic event normalizes and validates', () => {
    const all = [...apt29(1, 'zeek'), ...apt29(2, 'zeek'), ...atomicFiles().flatMap((f) => atomic(f))];
    let bad = 0;
    all.forEach((p, i) => {
      if (!detectNormalizer(p)) return;
      const r = validate('normalized-event.v1', run(p, i));
      if (!r.ok && bad++ < 3) console.error(JSON.stringify(r.issues).slice(0, 500));
    });
    expect(bad).toBe(0);
  });

  it('decodes the right-to-left override in the lure file name and uses UtcTime', () => {
    const p = day1.find((e) => e.EventID === 1 && String(e.Image).includes('cod.3aka3'))!;
    const ev = run(p);
    expect(ev.process?.name).toBe('‮cod.3aka3.scr');
    expect(ev.event_time).toBe('2020-05-02T02:55:56.157Z');
    expect(ev.provenance.time_field).toBe('UtcTime');
    expect(ev.actor.identity).toMatchObject({ name: 'pbeesly', domain: 'DMEVALS', kind: 'user' });
    expect(ev.host).toMatchObject({ hostname: 'SCRANTON', fqdn: 'scranton.dmevals.local' });
  });

  it('converts Security local time to UTC using the collector offset', () => {
    const p = day1.find((e) => e.EventID === 4624 && e.Channel === 'Security')!;
    const ev = run(p);
    expect(ev.provenance.time_field).toBe('EventTime+receive_offset');
    // EventTime is local (UTC-4 in May); the UTC result is four hours later.
    expect(ev.event_time.slice(11, 13)).toBe(
      String((Number(String(p.EventTime).slice(11, 13)) + 4) % 24).padStart(2, '0'),
    );
  });

  it('never stores the PsExec password from the APT29 command line', () => {
    const psexec = day1.filter(
      (e) => /psexec/i.test(String(e.CommandLine ?? '')) && /\s-p\s/i.test(String(e.CommandLine)),
    );
    expect(psexec.length).toBeGreaterThan(0);
    for (const p of psexec) {
      const ev = run(p);
      expect(ev.process?.command_line).toContain(REDACTED);
      expect(ev.redactions.some((r) => r.reason === 'credential')).toBe(true);
      const secret = /\s-p\s+(\S+)/i.exec(String(p.CommandLine))![1]!;
      expect(JSON.stringify(ev)).not.toContain(secret);
    }
  });

  it('marks lsass access as credential access', () => {
    const p = day1.find((e) => e.EventID === 10 && /lsass\.exe$/i.test(String(e.TargetImage)))!;
    expect(run(p)).toMatchObject({ category: 'credential_access', action: 'lsass_access' });
  });

  it('is deterministic: same raw event id gives the same event id', () => {
    expect(run(day1[0]!, 7).event_id).toBe(run(day1[0]!, 7).event_id);
  });
});

describe('redaction', () => {
  it.each([
    ['net use \\\\nashua\\c$ Hunter2! /user:dmevals\\pbeesly', 'Hunter2!'],
    ['net user toby Winter2020 /add /domain', 'Winter2020'],
    ['mimikatz /password:abc123', 'abc123'],
    ['Invoke-Thing -Password "S3cret!"', 'S3cret!'],
    ['curl https://admin:pa55@internal/x', 'pa55'],
    ['Authorization: Bearer abcdefghijklmnopqrstuvwxyz012345', 'abcdefghijklmnopqrstuvwxyz012345'],
  ])('%s', (input, secret) => {
    const r = redactText(input);
    expect(r.text).not.toContain(secret);
    expect(r.hits.length).toBeGreaterThan(0);
  });
  it('leaves normal command lines alone', () => {
    expect(redactText('powershell.exe -nop -w hidden -c Get-Process').hits).toHaveLength(0);
  });
});
