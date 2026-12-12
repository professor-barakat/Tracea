import { describe, expect, it } from 'vitest';
import { recordTime, shiftRecord, vendorId } from '../src/replay.js';

describe('replay', () => {
  const win = {
    '@timestamp': '2020-05-02T02:55:28.511Z',
    Channel: 'Microsoft-Windows-Sysmon/Operational',
    EventReceivedTime: '2020-05-01 22:55:28',
    EventTime: '2020-05-01 22:55:26',
    Hostname: 'NEWYORK.dmevals.local',
    RecordNumber: 250911,
    UtcTime: '2020-05-02 02:55:25.828',
  };
  it('shifts every time field by the same amount and keeps the format', () => {
    const day = 86_400_000;
    const s = shiftRecord(win, day);
    expect(s.UtcTime).toBe('2020-05-03 02:55:25.828');
    expect(s.EventTime).toBe('2020-05-02 22:55:26');
    expect(s.EventReceivedTime).toBe('2020-05-02 22:55:28');
    expect(s['@timestamp']).toBe('2020-05-03T02:55:28.511Z');
    expect(recordTime(s)! - recordTime(win)!).toBe(day);
    expect(shiftRecord({ ts: 1588205198.5, uid: 'C1', '@stream': 'conn' }, 1000).ts).toBe(1588205199.5);
  });
  it('builds stable vendor ids for Windows and Zeek records', () => {
    expect(vendorId(win)).toBe('NEWYORK.dmevals.local:Microsoft-Windows-Sysmon/Operational:250911');
    const a = { ts: 1.5, uid: 'C1', '@stream': 'dns', qtype_name: 'A' };
    const b = { ...a, qtype_name: 'AAAA' };
    expect(vendorId(a)).toMatch(/^dns:C1:[0-9a-f]{16}$/);
    expect(vendorId(a)).not.toBe(vendorId(b));
    expect(vendorId(a)).toBe(vendorId({ ...a }));
  });
});
