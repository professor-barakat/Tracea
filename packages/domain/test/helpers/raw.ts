/**
 * Small builders for raw Sysmon and Windows Security records, shaped like the OTRF recordings, so scenario tests
 * (SOC-05, SOC-13) can describe a situation in a few lines and run it through the real normalizers.
 */
let rec = 900000;
const base = (host: string, at: string) => ({
  '@timestamp': at,
  Hostname: host.includes('.') ? host : `${host}.theshire.local`,
  RecordNumber: rec++,
  EventType: 'INFO',
  Severity: 'INFO',
});
const sysmon = { Channel: 'Microsoft-Windows-Sysmon/Operational', SourceName: 'Microsoft-Windows-Sysmon' };
const security = { Channel: 'Security', SourceName: 'Microsoft-Windows-Security-Auditing' };
const utc = (at: string) => at.replace('T', ' ').replace('Z', '');
let guid = 1;
export const newGuid = () => `{297bc33e-0000-0000-${String(guid++).padStart(4, '0')}-000000000400}`;

export function procStart(o: {
  host: string;
  at: string;
  user: string;
  image: string;
  cmd?: string;
  parentImage: string;
  guid?: string;
  parentGuid?: string;
}) {
  const name = o.image.split('\\').pop()!;
  return {
    ...base(o.host, o.at),
    ...sysmon,
    EventID: 1,
    UtcTime: utc(o.at),
    User: o.user,
    Image: o.image,
    OriginalFileName: name,
    CommandLine: o.cmd ?? `"${o.image}"`,
    ProcessGuid: o.guid ?? newGuid(),
    ProcessId: String(1000 + (rec % 5000)),
    ParentImage: o.parentImage,
    ParentCommandLine: `"${o.parentImage}"`,
    ParentProcessGuid: o.parentGuid ?? newGuid(),
    ParentProcessId: '4000',
    IntegrityLevel: 'Medium',
    LogonId: '0x1234',
  };
}

export function lsassAccess(o: { host: string; at: string; user: string; image: string }) {
  return {
    ...base(o.host, o.at),
    ...sysmon,
    EventID: 10,
    UtcTime: utc(o.at),
    SourceImage: o.image,
    SourceProcessGUID: newGuid(),
    SourceProcessId: '5000',
    SourceUser: o.user,
    TargetImage: 'C:\\windows\\system32\\lsass.exe',
    TargetProcessGUID: '{297bc33e-0000-0000-0001-000000000001}',
    GrantedAccess: '0x1010',
  };
}

export function networkLogon(o: {
  host: string;
  at: string;
  user: string;
  domain: string;
  sid?: string;
  fromIp: string;
}) {
  return {
    ...base(o.host, o.at),
    ...security,
    EventID: 4624,
    TimeCreated: o.at,
    LogonType: '3',
    IpAddress: o.fromIp,
    IpPort: '50000',
    TargetUserName: o.user,
    TargetDomainName: o.domain,
    TargetUserSid: o.sid ?? 'S-1-0-0',
    TargetLogonId: '0xead4335',
    AuthenticationPackageName: 'Kerberos',
    LogonProcessName: 'Kerberos',
    SubjectUserSid: 'S-1-0-0',
    SubjectUserName: '-',
    SubjectDomainName: '-',
    WorkstationName: '-',
  };
}

export function taskCreated(o: { host: string; at: string; user: string; domain: string; sid?: string; name: string }) {
  return {
    ...base(o.host, o.at),
    ...security,
    EventID: 4698,
    TimeCreated: o.at,
    SubjectUserName: o.user,
    SubjectDomainName: o.domain,
    SubjectUserSid: o.sid ?? 'S-1-0-0',
    SubjectLogonId: '0xead4335',
    TaskName: o.name,
    TaskContent: '<Task><Actions><Exec><Command>cmd.exe</Command></Exec></Actions></Task>',
  };
}
