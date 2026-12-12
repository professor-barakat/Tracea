import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { assetId, identityId, referenceData, type ReferenceFile } from '../src/enrich/reference.js';
import { Resolver } from '../src/enrich/resolve.js';
import { runScenario } from '../src/eval/scenario.js';
import { idFor } from '../src/util/ids.js';
import { repoRoot } from './helpers/data.js';
import { lsassAccess, networkLogon, newGuid, procStart, taskCreated } from './helpers/raw.js';

/**
 * Scenario tests (SOC-05, SOC-13). Each scenario is a few raw Sysmon / Security records shaped like the OTRF
 * recordings, run through the real normalize → resolve → map → correlate → group pipeline.
 */
const T = idFor('tenant', 'theshire');
const shire = JSON.parse(
  readFileSync(join(repoRoot, 'datasets', 'reference', 'theshire.json'), 'utf8'),
) as ReferenceFile;
const empty: ReferenceFile = { tenant: 'theshire', identities: [], assets: [], ip_assignments: [] };

const SID_SHIRE = 'S-1-5-21-3786818125-2382361537-3207726629-1104';
const SID_MORDOR = 'S-1-5-21-2253742117-2054739524-205962475-1104';
const WORD = 'C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE';
const PS = 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe';
const CMD = 'C:\\Windows\\System32\\cmd.exe';
const EXPLORER = 'C:\\Windows\\explorer.exe';

const at = (base: string, min: number) => new Date(Date.parse(base) + min * 60_000).toISOString();

/** Word opens a document that starts PowerShell, which starts cmd (R1). */
function lure(host: string, when: string, user = 'THESHIRE\\pgustavo') {
  const word = newGuid();
  const ps = newGuid();
  return [
    procStart({ host, at: when, user, image: WORD, parentImage: EXPLORER, guid: word }),
    procStart({
      host,
      at: at(when, 1),
      user,
      image: PS,
      cmd: 'powershell.exe -nop -w hidden -enc SQBFAFgA',
      parentImage: WORD,
      parentGuid: word,
      guid: ps,
    }),
    procStart({ host, at: at(when, 2), user, image: CMD, cmd: 'cmd.exe /c whoami', parentImage: PS, parentGuid: ps }),
  ];
}

/** A network logon from another machine followed by a scheduled task created by the same user (R9). */
function remoteTask(host: string, when: string, o: { domain: string; sid: string; fromIp: string }) {
  return [
    networkLogon({ host, at: when, user: 'pgustavo', domain: o.domain, sid: o.sid, fromIp: o.fromIp }),
    taskCreated({ host, at: at(when, 1), user: 'pgustavo', domain: o.domain, sid: o.sid, name: '\\Updater' }),
  ];
}

describe('SOC-13 identity and asset edge cases', () => {
  const r = new Resolver(referenceData(T, shire));

  it('keeps two users called pgustavo apart: SID wins, a bare name is ambiguous', () => {
    const shireUser = r.identity({
      sid: SID_SHIRE,
      domain: 'THESHIRE',
      name: 'pgustavo',
      kind: 'user',
      resolution: 'unknown',
    } as never);
    const mordorUser = r.identity({
      sid: SID_MORDOR,
      domain: 'MORDOR',
      name: 'pgustavo',
      kind: 'user',
      resolution: 'unknown',
    } as never);
    expect(shireUser?.identity_id).toBe(identityId(T, SID_SHIRE));
    expect(mordorUser?.identity_id).toBe(identityId(T, SID_MORDOR));
    expect(shireUser?.identity_id).not.toBe(mordorUser?.identity_id);

    // Wrong domain on the record, right SID: the SID decides.
    const sidWins = r.identity({
      sid: SID_MORDOR,
      domain: 'THESHIRE',
      name: 'pgustavo',
      kind: 'user',
      resolution: 'unknown',
    } as never);
    expect(sidWins?.identity_id).toBe(identityId(T, SID_MORDOR));

    // Name with a domain is unique; name alone matches both and must not be guessed.
    const named = r.identity({
      sid: null,
      domain: 'MORDOR',
      name: 'PGUSTAVO',
      kind: 'user',
      resolution: 'unknown',
    } as never);
    expect(named?.identity_id).toBe(identityId(T, SID_MORDOR));
    const bare = r.identity({
      sid: null,
      domain: null,
      name: 'pgustavo',
      kind: 'user',
      resolution: 'unknown',
    } as never);
    expect(bare).toMatchObject({ identity_id: null, resolution: 'ambiguous' });
  });

  it('resolves a reused IP to the machine that held it at the time of the event', () => {
    expect(r.assetAtIp('172.18.39.6', '2020-03-15T10:00:00Z').assetId).toBe(assetId(T, 'mordor:WORKSTATION6'));
    expect(r.assetAtIp('172.18.39.6', '2020-09-15T10:00:00Z').assetId).toBe(assetId(T, 'theshire:WORKSTATION6'));
    // Same short hostname in two domains: the IP at that moment settles it.
    const h = (ip: string, when: string) =>
      r.host({ hostname: 'WORKSTATION6', fqdn: null, ip, resolution: 'unresolved' }, when).asset_id;
    expect(h('172.18.39.6', '2020-03-15T10:00:00Z')).toBe(assetId(T, 'mordor:WORKSTATION6'));
    expect(h('172.18.39.6', '2020-09-15T10:00:00Z')).toBe(assetId(T, 'theshire:WORKSTATION6'));
    expect(
      r.host({ hostname: 'WORKSTATION6', fqdn: null, ip: null, resolution: 'unresolved' }, '2020-09-15T10:00:00Z'),
    ).toMatchObject({ asset_id: null, resolution: 'ambiguous' });
  });

  it('links one user across two machines into a single incident (multi-session)', () => {
    const t0 = '2020-09-20T09:00:00.000Z';
    const res = runScenario(T, shire, [
      ...lure('WORKSTATION5', t0),
      // 40 minutes later the same THESHIRE user runs a remote task on WORKSTATION6 from an IP nobody owns.
      ...remoteTask('WORKSTATION6', at(t0, 40), { domain: 'THESHIRE', sid: SID_SHIRE, fromIp: '172.18.40.99' }),
    ]);
    expect(res.matches.map((m) => m.ruleId).sort()).toEqual(['R1_LURE_TO_INTERPRETER', 'R9_REMOTE_EXECUTION']);
    expect(res.incidents).toHaveLength(1);
    const ents = res.incidents[0]!.entities.map((e) => e.id);
    expect(ents).toContain(assetId(T, 'theshire:WORKSTATION5'));
    expect(ents).toContain(assetId(T, 'theshire:WORKSTATION6'));
    expect(ents).toContain(identityId(T, SID_SHIRE));
  });

  it('does not merge activity of the other pgustavo (same name, other domain) into that incident', () => {
    const t0 = '2020-03-20T09:00:00.000Z';
    const res = runScenario(T, shire, [
      ...lure('WORKSTATION5', t0),
      ...remoteTask('WORKSTATION6.mordor.local', at(t0, 40), {
        domain: 'MORDOR',
        sid: SID_MORDOR,
        fromIp: '172.18.40.99',
      }),
    ]);
    expect(res.matches).toHaveLength(2);
    expect(res.incidents).toHaveLength(2);
    const r9 = res.incidents.find((i) => i.ruleIds.includes('R9_REMOTE_EXECUTION'))!;
    expect(r9.entities.map((e) => e.id)).toContain(identityId(T, SID_MORDOR));
    expect(r9.entities.map((e) => e.id)).toContain(assetId(T, 'mordor:WORKSTATION6'));
  });

  it('still detects and groups with no directory data at all (missing AD context)', () => {
    const t0 = '2020-09-20T09:00:00.000Z';
    const res = runScenario(T, empty, [
      ...lure('WORKSTATION5', t0),
      ...remoteTask('WORKSTATION6', at(t0, 40), { domain: 'THESHIRE', sid: SID_SHIRE, fromIp: '172.18.40.99' }),
    ]);
    expect(res.events.every((e) => e.host.asset_id === null)).toBe(true);
    expect(res.matches.map((m) => m.ruleId).sort()).toEqual(['R1_LURE_TO_INTERPRETER', 'R9_REMOTE_EXECUTION']);
    // Unresolved entities are kept by name and marked so; the named user still links the two machines.
    expect(res.incidents).toHaveLength(1);
    expect(res.incidents[0]!.entities.every((e) => !e.resolved)).toBe(true);
  });

  it('does not link two incidents through a bare, unresolved IP', () => {
    const t0 = '2020-09-20T09:00:00.000Z';
    const res = runScenario(T, empty, [
      ...remoteTask('WORKSTATION6', t0, { domain: 'THESHIRE', sid: SID_SHIRE, fromIp: '172.18.40.99' }),
      ...remoteTask('WORKSTATION7', at(t0, 20), { domain: 'MORDOR', sid: SID_MORDOR, fromIp: '172.18.40.99' }),
    ]);
    expect(res.matches).toHaveLength(2);
    expect(res.incidents).toHaveLength(2);
  });
});

describe('SOC-05 benign look-alikes raise nothing', () => {
  const t0 = '2020-09-21T08:00:00.000Z';
  const cases: [string, Record<string, unknown>[]][] = [
    [
      'admin opens PowerShell from the desktop',
      [procStart({ host: 'WORKSTATION5', at: t0, user: 'THESHIRE\\wardog', image: PS, parentImage: EXPLORER })],
    ],
    [
      'Word opens a document and starts nothing',
      [procStart({ host: 'WORKSTATION5', at: t0, user: 'THESHIRE\\pgustavo', image: WORD, parentImage: EXPLORER })],
    ],
    [
      'an installer from Downloads runs msiexec',
      [
        procStart({
          host: 'WORKSTATION6',
          at: t0,
          user: 'THESHIRE\\sbeavers',
          image: 'C:\\Users\\sbeavers\\Downloads\\ZoomInstaller.exe',
          parentImage: EXPLORER,
        }),
        procStart({
          host: 'WORKSTATION6',
          at: at(t0, 1),
          user: 'THESHIRE\\sbeavers',
          image: 'C:\\Windows\\System32\\msiexec.exe',
          cmd: 'msiexec.exe /i zoom.msi /qn',
          parentImage: 'C:\\Users\\sbeavers\\Downloads\\ZoomInstaller.exe',
        }),
      ],
    ],
    [
      'Task Manager reads LSASS',
      [
        lsassAccess({
          host: 'WORKSTATION5',
          at: t0,
          user: 'THESHIRE\\pgustavo',
          image: 'C:\\Windows\\System32\\Taskmgr.exe',
        }),
      ],
    ],
    [
      'a computer account logs on over the network and SYSTEM creates a task',
      [
        networkLogon({
          host: 'WORKSTATION6',
          at: t0,
          user: 'WORKSTATION5$',
          domain: 'THESHIRE',
          fromIp: '172.18.39.5',
        }),
        taskCreated({
          host: 'WORKSTATION6',
          at: at(t0, 1),
          user: 'SYSTEM',
          domain: 'NT AUTHORITY',
          sid: 'S-1-5-18',
          name: '\\Microsoft\\Windows\\Defrag',
        }),
      ],
    ],
    [
      'a user maps a share from their own machine (loopback logon)',
      [
        networkLogon({
          host: 'WORKSTATION5',
          at: t0,
          user: 'pgustavo',
          domain: 'THESHIRE',
          sid: SID_SHIRE,
          fromIp: '127.0.0.1',
        }),
      ],
    ],
  ];
  for (const [name, payloads] of cases)
    it(name, () => {
      const res = runScenario(T, shire, payloads, { key: name });
      expect(res.events.length).toBe(payloads.length);
      expect(res.incidents).toEqual([]);
    });
});

describe('SOC-05 malicious counterparts do raise an incident', () => {
  const t0 = '2020-09-21T08:00:00.000Z';
  it('PowerShell reading LSASS is a critical credential theft incident', () => {
    const res = runScenario(T, shire, [
      lsassAccess({ host: 'WORKSTATION5', at: t0, user: 'THESHIRE\\pgustavo', image: PS }),
    ]);
    expect(res.incidents).toHaveLength(1);
    expect(res.incidents[0]).toMatchObject({ severity: 'critical', techniques: ['T1003.001'] });
  });
  it('a user network logon then a task on the same machine is remote execution', () => {
    const res = runScenario(
      T,
      shire,
      remoteTask('WORKSTATION6', t0, { domain: 'THESHIRE', sid: SID_SHIRE, fromIp: '172.18.39.5' }),
    );
    expect(res.incidents).toHaveLength(1);
    expect(res.incidents[0]!.title).toBe('Remote execution on WORKSTATION6 by THESHIRE\\pgustavo from 172.18.39.5');
    // The source IP resolves to WORKSTATION5 at that time, so the incident names both machines.
    expect(res.incidents[0]!.entities.map((e) => e.id)).toContain(assetId(T, 'theshire:WORKSTATION5'));
  });
});
