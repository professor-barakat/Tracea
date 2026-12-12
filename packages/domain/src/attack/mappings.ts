import type { NormalizedEvent } from '@tracea/contracts';

/**
 * Event → ATT&CK technique mapping table (BE-15, SOC-04/05). Each entry is a small, explainable predicate on a
 * normalized event. Confidence says how specific the predicate is; severity is the event-level score it implies.
 * The id is stored on the technique_ref so every mapping decision can be traced and tested.
 */
export interface TechniqueMapping {
  id: string;
  technique: string;
  name: string;
  tactics: string[];
  confidence: number;
  severity: number;
  match: (e: NormalizedEvent) => boolean;
}

export const MAPPING_VERSION = '2026.12.2';

const img = (e: NormalizedEvent) => (e.process?.name ?? '').toLowerCase();
const parent = (e: NormalizedEvent) => (e.process?.parent?.name ?? '').toLowerCase();
const cmd = (e: NormalizedEvent) => (e.process?.command_line ?? '').toLowerCase();
const script = (e: NormalizedEvent) => (e.script?.text ?? '').toLowerCase();
const regKey = (e: NormalizedEvent) => (e.registry?.key ?? '').toLowerCase();
const filePath = (e: NormalizedEvent) => (e.file?.path ?? '').toLowerCase();
const isStart = (e: NormalizedEvent) => e.action === 'process_start';
const startOf = (names: string[]) => (e: NormalizedEvent) => isStart(e) && names.includes(img(e));

export const OFFICE = [
  'winword.exe',
  'excel.exe',
  'powerpnt.exe',
  'outlook.exe',
  'msaccess.exe',
  'mspub.exe',
  'onenote.exe',
];
export const SCRIPT_HOSTS = [
  'powershell.exe',
  'pwsh.exe',
  'cmd.exe',
  'wscript.exe',
  'cscript.exe',
  'mshta.exe',
  'rundll32.exe',
  'regsvr32.exe',
];
export const USER_LAUNCHERS = [
  'explorer.exe',
  ...OFFICE,
  'chrome.exe',
  'msedge.exe',
  'firefox.exe',
  'iexplore.exe',
  'outlook.exe',
];
const LURE_EXT = /\.(scr|exe|js|jse|vbs|vbe|hta|lnk|bat|cmd|pif|com|iso|img)$/i;

export const MAPPINGS: TechniqueMapping[] = [
  // ---- Initial access / execution
  {
    id: 'proc.rtlo_in_name',
    technique: 'T1036.002',
    name: 'Right-to-Left Override',
    tactics: ['defense-evasion'],
    confidence: 0.95,
    severity: 75,
    match: (e) => isStart(e) && /‮/.test(e.process?.image ?? ''),
  },
  {
    id: 'proc.user_exec_lure',
    technique: 'T1204.002',
    name: 'Malicious File',
    tactics: ['execution'],
    confidence: 0.6,
    severity: 50,
    match: (e) =>
      isStart(e) &&
      parent(e) === 'explorer.exe' &&
      LURE_EXT.test(img(e)) &&
      /\\(users|programdata|temp|downloads|appdata)\\/i.test(e.process?.image ?? ''),
  },
  {
    id: 'proc.office_spawns_shell',
    technique: 'T1204.002',
    name: 'Malicious File',
    tactics: ['execution'],
    confidence: 0.85,
    severity: 70,
    match: (e) => isStart(e) && OFFICE.includes(parent(e)) && SCRIPT_HOSTS.includes(img(e)),
  },
  {
    id: 'proc.powershell',
    technique: 'T1059.001',
    name: 'PowerShell',
    tactics: ['execution'],
    confidence: 0.5,
    severity: 20,
    match: startOf(['powershell.exe', 'pwsh.exe']),
  },
  {
    id: 'proc.powershell_encoded',
    technique: 'T1059.001',
    name: 'PowerShell',
    tactics: ['execution'],
    confidence: 0.85,
    severity: 60,
    match: (e) =>
      isStart(e) &&
      ['powershell.exe', 'pwsh.exe'].includes(img(e)) &&
      /\s-(e|en|enc|enco|encod|encode|encoded|encodedcommand)\s+[a-z0-9+/=]{20,}/i.test(cmd(e)),
  },
  {
    id: 'proc.cmd_from_unusual',
    technique: 'T1059.003',
    name: 'Windows Command Shell',
    tactics: ['execution'],
    confidence: 0.5,
    severity: 30,
    match: (e) =>
      isStart(e) &&
      img(e) === 'cmd.exe' &&
      !['explorer.exe', 'cmd.exe', 'services.exe', 'svchost.exe'].includes(parent(e)),
  },
  {
    id: 'ps.script_suspicious',
    technique: 'T1059.001',
    name: 'PowerShell',
    tactics: ['execution'],
    confidence: 0.8,
    severity: 55,
    match: (e) =>
      e.action === 'script_block' &&
      /(invoke-expression|iex\s*\(|downloadstring|frombase64string|reflection\.assembly|invoke-mimikatz|invoke-shellcode|-bxor|virtualalloc)/i.test(
        script(e),
      ),
  },
  {
    id: 'proc.vbs',
    technique: 'T1059.005',
    name: 'Visual Basic',
    tactics: ['execution'],
    confidence: 0.6,
    severity: 40,
    match: (e) => isStart(e) && ['wscript.exe', 'cscript.exe'].includes(img(e)) && /\.(vbs|vbe)\b/.test(cmd(e)),
  },
  {
    id: 'proc.python',
    technique: 'T1059.006',
    name: 'Python',
    tactics: ['execution'],
    confidence: 0.4,
    severity: 30,
    match: startOf(['python.exe', 'pythonw.exe']),
  },
  {
    id: 'wmi.process_create',
    technique: 'T1047',
    name: 'Windows Management Instrumentation',
    tactics: ['execution'],
    confidence: 0.75,
    severity: 55,
    match: (e) => isStart(e) && parent(e) === 'wmiprvse.exe',
  },
  {
    id: 'proc.wmic',
    technique: 'T1047',
    name: 'Windows Management Instrumentation',
    tactics: ['execution'],
    confidence: 0.6,
    severity: 40,
    match: (e) => isStart(e) && img(e) === 'wmic.exe' && /(process\s+call\s+create|\/node:)/i.test(cmd(e)),
  },
  {
    id: 'wmi.permanent_subscription',
    technique: 'T1546.003',
    name: 'WMI Event Subscription',
    tactics: ['persistence', 'privilege-escalation'],
    confidence: 0.9,
    severity: 75,
    match: (e) =>
      e.action === 'wmi_permanent_subscription' || (e.category === 'wmi' && /^wmi_(consumer|binding)$/.test(e.action)),
  },
  {
    id: 'task.create_cli',
    technique: 'T1053.005',
    name: 'Scheduled Task',
    tactics: ['execution', 'persistence', 'privilege-escalation'],
    confidence: 0.7,
    severity: 50,
    match: (e) =>
      (isStart(e) && img(e) === 'schtasks.exe' && /\/create|\/change/i.test(cmd(e))) ||
      e.action === 'scheduled_task_created' ||
      e.action === 'scheduled_task_updated',
  },

  // ---- Proxy execution
  {
    id: 'lolbin.mshta',
    technique: 'T1218.005',
    name: 'Mshta',
    tactics: ['defense-evasion'],
    confidence: 0.8,
    severity: 60,
    match: startOf(['mshta.exe']),
  },
  {
    id: 'lolbin.regsvr32_remote',
    technique: 'T1218.010',
    name: 'Regsvr32',
    tactics: ['defense-evasion'],
    confidence: 0.8,
    severity: 60,
    match: (e) => isStart(e) && img(e) === 'regsvr32.exe' && /(\/i:|scrobj|http)/i.test(cmd(e)),
  },
  {
    id: 'lolbin.rundll32_comsvcs',
    technique: 'T1003.001',
    name: 'LSASS Memory',
    tactics: ['credential-access'],
    confidence: 0.95,
    severity: 90,
    match: (e) => isStart(e) && img(e) === 'rundll32.exe' && /comsvcs(\.dll)?[, ]+#?(minidump|24)/i.test(cmd(e)),
  },
  {
    id: 'lolbin.installutil',
    technique: 'T1218.004',
    name: 'InstallUtil',
    tactics: ['defense-evasion'],
    confidence: 0.7,
    severity: 55,
    match: startOf(['installutil.exe']),
  },
  {
    id: 'lolbin.msbuild',
    technique: 'T1127.001',
    name: 'MSBuild',
    tactics: ['defense-evasion'],
    confidence: 0.6,
    severity: 50,
    match: startOf(['msbuild.exe']),
  },
  {
    id: 'lolbin.hh',
    technique: 'T1218.001',
    name: 'Compiled HTML File',
    tactics: ['defense-evasion'],
    confidence: 0.7,
    severity: 50,
    match: startOf(['hh.exe']),
  },
  {
    id: 'lolbin.control',
    technique: 'T1218.002',
    name: 'Control Panel',
    tactics: ['defense-evasion'],
    confidence: 0.4,
    severity: 30,
    match: (e) => isStart(e) && img(e) === 'control.exe' && /\.cpl/i.test(cmd(e)),
  },
  {
    id: 'lolbin.cmstp',
    technique: 'T1218.003',
    name: 'CMSTP',
    tactics: ['defense-evasion'],
    confidence: 0.8,
    severity: 60,
    match: startOf(['cmstp.exe']),
  },
  {
    id: 'lolbin.bitsadmin',
    technique: 'T1197',
    name: 'BITS Jobs',
    tactics: ['defense-evasion', 'persistence'],
    confidence: 0.75,
    severity: 55,
    match: (e) => isStart(e) && img(e) === 'bitsadmin.exe' && /\/(transfer|addfile|create)/i.test(cmd(e)),
  },
  {
    id: 'lolbin.wmic_xsl',
    technique: 'T1220',
    name: 'XSL Script Processing',
    tactics: ['defense-evasion'],
    confidence: 0.85,
    severity: 65,
    match: (e) => isStart(e) && img(e) === 'wmic.exe' && /\/format:/i.test(cmd(e)),
  },

  // ---- Privilege escalation / defense evasion
  {
    id: 'uac.registry_hijack',
    technique: 'T1548.002',
    name: 'Bypass User Account Control',
    tactics: ['privilege-escalation', 'defense-evasion'],
    confidence: 0.9,
    severity: 75,
    match: (e) =>
      e.category === 'registry' &&
      /\\(ms-settings|folder|exefile|mscfile)\\shell\\open\\command|\\app paths\\control\.exe/i.test(regKey(e)),
  },
  {
    id: 'uac.autoelevate_child',
    technique: 'T1548.002',
    name: 'Bypass User Account Control',
    tactics: ['privilege-escalation', 'defense-evasion'],
    confidence: 0.8,
    severity: 70,
    match: (e) =>
      isStart(e) &&
      ['sdclt.exe', 'fodhelper.exe', 'eventvwr.exe', 'computerdefaults.exe'].includes(parent(e)) &&
      SCRIPT_HOSTS.concat(['control.exe']).includes(img(e)),
  },
  {
    id: 'evasion.sdelete',
    technique: 'T1070.004',
    name: 'File Deletion',
    tactics: ['defense-evasion'],
    confidence: 0.85,
    severity: 55,
    match: (e) => isStart(e) && /^sdelete(64)?\.exe$/.test(img(e)),
  },
  {
    id: 'evasion.log_cleared',
    technique: 'T1070.001',
    name: 'Clear Windows Event Logs',
    tactics: ['defense-evasion'],
    confidence: 0.95,
    severity: 85,
    match: (e) =>
      e.action === 'audit_log_cleared' ||
      e.action === 'event_log_cleared' ||
      (isStart(e) && img(e) === 'wevtutil.exe' && /\s(cl|clear-log)\s/i.test(cmd(e))),
  },
  {
    id: 'evasion.audit_policy',
    technique: 'T1562.002',
    name: 'Disable Windows Event Logging',
    tactics: ['defense-evasion'],
    confidence: 0.75,
    severity: 70,
    match: (e) =>
      e.action === 'audit_policy_changed' ||
      (isStart(e) && img(e) === 'auditpol.exe' && /\/(set|clear|remove)/i.test(cmd(e))),
  },
  {
    id: 'evasion.eventlog_registry',
    technique: 'T1562.002',
    name: 'Disable Windows Event Logging',
    tactics: ['defense-evasion'],
    confidence: 0.8,
    severity: 70,
    match: (e) =>
      e.category === 'registry' &&
      /(\\services\\eventlog\\|\\control\\wmi\\autologger\\eventlog|\\control\\minint|processcreationincludecmdline_enabled)/i.test(
        regKey(e),
      ),
  },
  {
    id: 'evasion.firewall',
    technique: 'T1562.004',
    name: 'Disable or Modify System Firewall',
    tactics: ['defense-evasion'],
    confidence: 0.7,
    severity: 55,
    match: (e) => isStart(e) && img(e) === 'netsh.exe' && /(advfirewall|firewall|portproxy)/i.test(cmd(e)),
  },
  {
    id: 'evasion.remote_thread',
    technique: 'T1055',
    name: 'Process Injection',
    tactics: ['defense-evasion', 'privilege-escalation'],
    confidence: 0.6,
    severity: 60,
    match: (e) => e.action === 'create_remote_thread',
  },
  {
    id: 'evasion.mavinject',
    technique: 'T1055.001',
    name: 'DLL Injection',
    tactics: ['defense-evasion', 'privilege-escalation'],
    confidence: 0.85,
    severity: 70,
    match: (e) => isStart(e) && img(e) === 'mavinject.exe',
  },
  {
    id: 'evasion.token_impersonation',
    technique: 'T1134.001',
    name: 'Token Impersonation/Theft',
    tactics: ['privilege-escalation', 'defense-evasion'],
    confidence: 0.5,
    severity: 50,
    match: (e) => e.action === 'pipe_created' && /\\(msagent_|postex_|status_|mojo\.5688)/i.test(e.file?.path ?? ''),
  },

  // ---- Persistence
  {
    id: 'persist.run_key',
    technique: 'T1547.001',
    name: 'Registry Run Keys / Startup Folder',
    tactics: ['persistence', 'privilege-escalation'],
    confidence: 0.85,
    severity: 60,
    match: (e) =>
      e.category === 'registry' &&
      /\\currentversion\\(run|runonce|runservices|policies\\explorer\\run)(\\|$)/i.test(regKey(e)),
  },
  {
    id: 'persist.startup_folder',
    technique: 'T1547.001',
    name: 'Registry Run Keys / Startup Folder',
    tactics: ['persistence', 'privilege-escalation'],
    confidence: 0.85,
    severity: 60,
    match: (e) => e.action === 'file_create' && /\\start menu\\programs\\startup\\/i.test(filePath(e)),
  },
  {
    id: 'persist.logon_script',
    technique: 'T1037.001',
    name: 'Logon Script (Windows)',
    tactics: ['persistence', 'privilege-escalation'],
    confidence: 0.9,
    severity: 65,
    match: (e) => e.category === 'registry' && /\\environment\\userinitmprlogonscript/i.test(regKey(e)),
  },
  {
    id: 'persist.service_install',
    technique: 'T1543.003',
    name: 'Windows Service',
    tactics: ['persistence', 'privilege-escalation'],
    confidence: 0.6,
    severity: 50,
    match: (e) => e.action === 'service_installed',
  },
  {
    id: 'persist.service_modify',
    technique: 'T1543.003',
    name: 'Windows Service',
    tactics: ['persistence', 'privilege-escalation'],
    confidence: 0.7,
    severity: 55,
    match: (e) =>
      (isStart(e) && img(e) === 'sc.exe' && /\s(create|config)\s/i.test(cmd(e))) ||
      (e.category === 'registry' && /\\services\\[^\\]+\\(imagepath|servicedll)$/i.test(regKey(e))),
  },
  {
    id: 'persist.dll_hijack',
    technique: 'T1574.001',
    name: 'DLL Search Order Hijacking',
    tactics: ['persistence', 'privilege-escalation', 'defense-evasion'],
    confidence: 0.5,
    severity: 55,
    match: (e) => e.action === 'file_create' && /\\windows\\system32\\(wbem\\)?[^\\]+\.dll$/i.test(filePath(e)),
  },
  {
    id: 'persist.webshell',
    technique: 'T1505.003',
    name: 'Web Shell',
    tactics: ['persistence'],
    confidence: 0.8,
    severity: 80,
    match: (e) =>
      (isStart(e) && parent(e) === 'w3wp.exe' && SCRIPT_HOSTS.includes(img(e))) ||
      (e.action === 'file_create' &&
        /\\inetpub\\|\\frontend\\httpproxy\\owa\\auth\\/i.test(filePath(e)) &&
        /\.aspx$/i.test(filePath(e))),
  },

  // ---- Credential access
  {
    // SOC-17 (v2026.12.2): a script host or a program in a user-writable folder reading LSASS is credential theft
    // in every train recording where it shows up (Empire, Mimikatz in PowerShell); legitimate readers are services.
    id: 'cred.lsass_access_script',
    technique: 'T1003.001',
    name: 'LSASS Memory',
    tactics: ['credential-access'],
    confidence: 0.9,
    severity: 90,
    match: (e) =>
      e.action === 'lsass_access' &&
      (SCRIPT_HOSTS.includes((e.process?.name ?? '').toLowerCase()) ||
        /\\(users|programdata|temp|windows\\temp)\\/i.test(e.process?.image ?? '')),
  },
  {
    id: 'cred.lsass_access',
    technique: 'T1003.001',
    name: 'LSASS Memory',
    tactics: ['credential-access'],
    confidence: 0.7,
    severity: 80,
    match: (e) =>
      e.action === 'lsass_access' &&
      !/\\(msmpeng|svchost|wininit|csrss|services|lsm|wmiprvse|taskmgr)\.exe$/i.test(e.process?.image ?? ''),
  },
  {
    id: 'cred.lsass_dump_file',
    technique: 'T1003.001',
    name: 'LSASS Memory',
    tactics: ['credential-access'],
    confidence: 0.85,
    severity: 85,
    match: (e) => e.action === 'file_create' && /lsass.*\.dmp$/i.test(filePath(e)),
  },
  {
    id: 'cred.mimikatz',
    technique: 'T1003.001',
    name: 'LSASS Memory',
    tactics: ['credential-access'],
    confidence: 0.9,
    severity: 90,
    match: (e) => /sekurlsa::|lsadump::|kerberos::|invoke-mimikatz|mimikatz/i.test(cmd(e) + ' ' + script(e)),
  },
  {
    id: 'cred.sam_dump',
    technique: 'T1003.002',
    name: 'Security Account Manager',
    tactics: ['credential-access'],
    confidence: 0.9,
    severity: 85,
    match: (e) =>
      (isStart(e) && img(e) === 'reg.exe' && /\ssave\s+hklm\\(sam|system|security)/i.test(cmd(e))) ||
      (isStart(e) && img(e) === 'esentutl.exe' && /\\sam\b/i.test(cmd(e))) ||
      /lsadump::sam|invoke-powerdump/i.test(script(e)),
  },
  {
    id: 'cred.ntds',
    technique: 'T1003.003',
    name: 'NTDS',
    tactics: ['credential-access'],
    confidence: 0.9,
    severity: 95,
    match: (e) =>
      /ntdsutil.*(ifm|snapshot)|ntds\.dit|invoke-ninjacopy/i.test(cmd(e) + ' ' + script(e) + ' ' + filePath(e)),
  },
  {
    id: 'cred.lsa_secrets',
    technique: 'T1003.004',
    name: 'LSA Secrets',
    tactics: ['credential-access'],
    confidence: 0.85,
    severity: 85,
    match: (e) =>
      (e.category === 'registry' && /\\security\\policy\\secrets/i.test(regKey(e))) ||
      /lsadump::secrets/i.test(cmd(e) + script(e)),
  },
  {
    id: 'cred.dcsync',
    technique: 'T1003.006',
    name: 'DCSync',
    tactics: ['credential-access'],
    confidence: 0.85,
    severity: 95,
    match: (e) =>
      (e.action === 'directory_object_access' &&
        /1131f6aa-9c07-11d1-f79f-00c04fc2dcd2|1131f6ad-9c07-11d1-f79f-00c04fc2dcd2|89e95b76-444d-4c62-991a-0facbeda640c/i.test(
          JSON.stringify(e.unmapped),
        ) &&
        e.actor.identity?.kind !== 'computer') ||
      /lsadump::dcsync/i.test(cmd(e) + script(e)),
  },
  {
    id: 'cred.kerberoast',
    technique: 'T1558.003',
    name: 'Kerberoasting',
    tactics: ['credential-access'],
    confidence: 0.6,
    severity: 65,
    match: (e) =>
      e.action === 'tgs_request' &&
      e.auth?.ticket_encryption === 'RC4-HMAC' &&
      !(e.auth?.service_name ?? '').endsWith('$') &&
      (e.auth?.service_name ?? '').toLowerCase() !== 'krbtgt',
  },
  {
    id: 'cred.asktgt',
    technique: 'T1550.003',
    name: 'Pass the Ticket',
    tactics: ['defense-evasion', 'lateral-movement'],
    confidence: 0.7,
    severity: 70,
    match: (e) => /rubeus|asktgt|\/ptt\b/i.test(cmd(e) + script(e)),
  },
  {
    id: 'cred.pth',
    technique: 'T1550.002',
    name: 'Pass the Hash',
    tactics: ['defense-evasion', 'lateral-movement'],
    confidence: 0.6,
    severity: 70,
    match: (e) =>
      (e.action === 'logon_success' &&
        e.auth?.logon_type === 9 &&
        /seclogo/i.test(String(e.unmapped.LogonProcessName ?? ''))) ||
      /sekurlsa::pth/i.test(cmd(e) + script(e)),
  },
  {
    id: 'cred.password_spray',
    technique: 'T1110.003',
    name: 'Password Spraying',
    tactics: ['credential-access'],
    confidence: 0.3,
    severity: 30,
    match: (e) => e.action === 'logon_failure' && e.auth?.failure_reason === 'bad_password',
  },
  {
    id: 'cred.prompt',
    technique: 'T1056.002',
    name: 'GUI Input Capture',
    tactics: ['collection', 'credential-access'],
    confidence: 0.7,
    severity: 55,
    match: (e) => /promptforcredential|credui|get-credential/i.test(script(e)),
  },

  // ---- Discovery
  {
    id: 'disc.net_group',
    technique: 'T1069.002',
    name: 'Domain Groups',
    tactics: ['discovery'],
    confidence: 0.7,
    severity: 30,
    match: (e) =>
      (isStart(e) && /^net1?\.exe$/.test(img(e)) && /group\s.*\/domain/i.test(cmd(e))) ||
      /get-domaingroup|get-netgroup/i.test(script(e)),
  },
  {
    id: 'disc.net_localgroup',
    technique: 'T1069.001',
    name: 'Local Groups',
    tactics: ['discovery'],
    confidence: 0.6,
    severity: 25,
    match: (e) =>
      (isStart(e) && /^net1?\.exe$/.test(img(e)) && /localgroup/i.test(cmd(e))) ||
      /get-netlocalgroup|find-localadminaccess/i.test(script(e)),
  },
  {
    id: 'disc.net_user',
    technique: 'T1087.002',
    name: 'Domain Account',
    tactics: ['discovery'],
    confidence: 0.6,
    severity: 25,
    match: (e) =>
      (isStart(e) && /^net1?\.exe$/.test(img(e)) && /\suser(s)?\b.*\/domain/i.test(cmd(e))) ||
      /get-domainuser|get-netuser/i.test(script(e)),
  },
  {
    id: 'disc.local_user',
    technique: 'T1087.001',
    name: 'Local Account',
    tactics: ['discovery'],
    confidence: 0.5,
    severity: 20,
    match: (e) => isStart(e) && /^net1?\.exe$/.test(img(e)) && /\suser(s)?\s*$/i.test(cmd(e)),
  },
  {
    id: 'disc.sessions',
    technique: 'T1049',
    name: 'System Network Connections Discovery',
    tactics: ['discovery'],
    confidence: 0.6,
    severity: 25,
    match: (e) =>
      (isStart(e) && /^(netstat|qwinsta|query)\.exe$/.test(img(e))) ||
      /get-netsession|get-netloggedon/i.test(script(e)),
  },
  {
    id: 'disc.shares',
    technique: 'T1135',
    name: 'Network Share Discovery',
    tactics: ['discovery'],
    confidence: 0.5,
    severity: 25,
    match: (e) =>
      (isStart(e) && /^net1?\.exe$/.test(img(e)) && /\s(view|share)\b/i.test(cmd(e))) ||
      /get-netshare|invoke-sharefinder/i.test(script(e)),
  },
  {
    id: 'disc.registry_query',
    technique: 'T1012',
    name: 'Query Registry',
    tactics: ['discovery'],
    confidence: 0.3,
    severity: 15,
    match: (e) => isStart(e) && img(e) === 'reg.exe' && /\squery\s/i.test(cmd(e)),
  },
  {
    id: 'disc.software',
    technique: 'T1518',
    name: 'Software Discovery',
    tactics: ['discovery'],
    confidence: 0.4,
    severity: 15,
    match: (e) => /svcversion|internet explorer\\version|get-itemproperty.*uninstall/i.test(cmd(e) + script(e)),
  },
  {
    id: 'disc.whoami',
    technique: 'T1033',
    name: 'System Owner/User Discovery',
    tactics: ['discovery'],
    confidence: 0.5,
    severity: 20,
    match: startOf(['whoami.exe']),
  },
  {
    id: 'disc.acl_change',
    technique: 'T1222.001',
    name: 'Windows File and Directory Permissions Modification',
    tactics: ['defense-evasion'],
    confidence: 0.6,
    severity: 55,
    match: (e) => e.action === 'directory_object_modified' || /add-domainobjectacl/i.test(script(e)),
  },

  // ---- Lateral movement
  {
    id: 'lat.admin_share',
    technique: 'T1021.002',
    name: 'SMB/Windows Admin Shares',
    tactics: ['lateral-movement'],
    confidence: 0.75,
    severity: 60,
    match: (e) =>
      e.category === 'share_access' &&
      /\\\\\*\\(admin|c|ipc)\$|^(admin|c)\$|\\(admin|c)\$/i.test(e.file?.path ?? e.file?.name ?? '') &&
      !!e.src?.ip,
  },
  {
    id: 'lat.psexec_service',
    technique: 'T1569.002',
    name: 'Service Execution',
    tactics: ['execution'],
    confidence: 0.85,
    severity: 70,
    match: (e) =>
      (e.action === 'service_installed' &&
        /psexesvc|\\admin\$|%comspec%|cmd\.exe \/c|powershell/i.test(
          `${e.service?.name ?? ''} ${e.service?.image ?? ''}`,
        )) ||
      (isStart(e) && parent(e) === 'psexesvc.exe'),
  },
  {
    id: 'lat.psexec_client',
    technique: 'T1021.002',
    name: 'SMB/Windows Admin Shares',
    tactics: ['lateral-movement'],
    confidence: 0.8,
    severity: 65,
    match: (e) => isStart(e) && /^psexec(64)?\.exe$/.test(img(e)),
  },
  {
    id: 'lat.dcom',
    technique: 'T1021.003',
    name: 'Distributed Component Object Model',
    tactics: ['lateral-movement'],
    confidence: 0.6,
    severity: 60,
    match: (e) =>
      (isStart(e) &&
        ['mmc.exe', 'excel.exe', 'explorer.exe'].includes(parent(e)) &&
        /-embedding/i.test(e.process?.parent?.command_line ?? '') &&
        SCRIPT_HOSTS.includes(img(e))) ||
      /shellwindows|mmc20\.application|excel\.application.*registerxll|executeexcel4macro/i.test(script(e) + cmd(e)),
  },
  {
    id: 'lat.dcom_office_automation',
    technique: 'T1021.003',
    name: 'Distributed Component Object Model',
    tactics: ['lateral-movement'],
    confidence: 0.6,
    severity: 55,
    match: (e) =>
      isStart(e) &&
      OFFICE.includes(img(e)) &&
      /\/automation\b.*-embedding/i.test(cmd(e)) &&
      parent(e) === 'svchost.exe',
  },
  {
    id: 'lat.remote_service_shell',
    technique: 'T1021.002',
    name: 'SMB/Windows Admin Shares',
    tactics: ['lateral-movement'],
    confidence: 0.75,
    severity: 70,
    match: (e) =>
      (e.action === 'service_installed' &&
        /%comspec%|cmd(\.exe)?\s+\/c|powershell.*-(e|enc|encodedcommand)\s/i.test(e.service?.image ?? '')) ||
      (isStart(e) &&
        parent(e) === 'services.exe' &&
        img(e) === 'cmd.exe' &&
        /\/c\s+start\s+\/b|powershell/i.test(cmd(e))),
  },
  {
    id: 'lolbin.wuauclt',
    technique: 'T1218',
    name: 'System Binary Proxy Execution',
    tactics: ['defense-evasion'],
    confidence: 0.85,
    severity: 60,
    match: (e) => isStart(e) && img(e) === 'wuauclt.exe' && /\/updatedeploymentprovider/i.test(cmd(e)),
  },
  {
    id: 'lolbin.register_cimprovider',
    technique: 'T1218',
    name: 'System Binary Proxy Execution',
    tactics: ['defense-evasion'],
    confidence: 0.85,
    severity: 60,
    match: (e) => isStart(e) && img(e) === 'register-cimprovider.exe' && /-path\s/i.test(cmd(e)),
  },
  {
    id: 'lat.winrm',
    technique: 'T1021.006',
    name: 'Windows Remote Management',
    tactics: ['lateral-movement'],
    confidence: 0.75,
    severity: 60,
    match: (e) =>
      (isStart(e) && parent(e) === 'wsmprovhost.exe') ||
      /invoke-command\s+-computername|enter-pssession|new-pssession/i.test(script(e)),
  },
  {
    id: 'lat.rdp_logon',
    technique: 'T1021.001',
    name: 'Remote Desktop Protocol',
    tactics: ['lateral-movement'],
    confidence: 0.5,
    severity: 40,
    match: (e) => (e.action === 'logon_success' && e.auth?.logon_type === 10) || e.action === 'rdp_auth_success',
  },
  {
    id: 'lat.explicit_creds',
    technique: 'T1078',
    name: 'Valid Accounts',
    tactics: ['defense-evasion', 'persistence', 'privilege-escalation', 'initial-access'],
    confidence: 0.5,
    severity: 45,
    match: (e) =>
      e.action === 'explicit_credential_logon' &&
      e.target_identity?.kind === 'user' &&
      !!e.dst?.hostname &&
      e.dst.hostname !== e.host.hostname &&
      e.dst.hostname !== 'LOCALHOST',
  },
  {
    id: 'lat.remote_task',
    technique: 'T1053.005',
    name: 'Scheduled Task',
    tactics: ['execution', 'persistence', 'privilege-escalation'],
    confidence: 0.75,
    severity: 60,
    match: (e) => isStart(e) && img(e) === 'schtasks.exe' && /\/s\s+\S+/i.test(cmd(e)),
  },
  {
    id: 'lat.exploit_netlogon',
    technique: 'T1210',
    name: 'Exploitation of Remote Services',
    tactics: ['lateral-movement'],
    confidence: 0.7,
    severity: 95,
    match: (e) => /zerologon|netrserverauthenticate2|lsadump::zerologon/i.test(cmd(e) + script(e)),
  },

  // ---- Collection / exfil / C2
  {
    id: 'coll.archive',
    technique: 'T1560.001',
    name: 'Archive via Utility',
    tactics: ['collection'],
    confidence: 0.7,
    severity: 50,
    match: (e) =>
      (isStart(e) && /^(rar|winrar|7z|7za|makecab)\.exe$/.test(img(e))) ||
      (isStart(e) && /compress-archive/i.test(cmd(e))),
  },
  {
    id: 'coll.audio',
    technique: 'T1123',
    name: 'Audio Capture',
    tactics: ['collection'],
    confidence: 0.6,
    severity: 50,
    match: (e) => /record_mic|waveinopen|audio\s*capture/i.test(cmd(e) + script(e)),
  },
  {
    id: 'c2.webdav',
    technique: 'T1071.001',
    name: 'Web Protocols',
    tactics: ['command-and-control'],
    confidence: 0.5,
    severity: 45,
    match: (e) =>
      (isStart(e) && /davclnt\.dll|\\\\[\d.]+@(ssl|\d+)\\davwwwroot/i.test(cmd(e))) ||
      (e.action === 'connection' &&
        e.network?.direction === 'outbound' &&
        [80, 443, 8080].includes(e.dst?.port ?? -1) &&
        SCRIPT_HOSTS.includes(img(e))),
  },
  {
    id: 'c2.ingress_tool',
    technique: 'T1105',
    name: 'Ingress Tool Transfer',
    tactics: ['command-and-control'],
    confidence: 0.6,
    severity: 45,
    match: (e) =>
      (isStart(e) && img(e) === 'certutil.exe' && /-urlcache|-split/i.test(cmd(e))) ||
      /downloadfile\(|invoke-webrequest|start-bitstransfer/i.test(cmd(e) + script(e)),
  },
  {
    id: 'c2.http_listener',
    technique: 'T1059.001',
    name: 'PowerShell',
    tactics: ['execution'],
    confidence: 0.6,
    severity: 50,
    match: (e) => /system\.net\.httplistener|http\.server|simplehttpserver/i.test(cmd(e) + script(e)),
  },

  // ---- Account manipulation
  {
    id: 'acct.created',
    technique: 'T1136.002',
    name: 'Domain Account',
    tactics: ['persistence'],
    confidence: 0.7,
    severity: 65,
    match: (e) => e.action === 'account_created',
  },
  {
    id: 'acct.net_user_add',
    technique: 'T1136',
    name: 'Create Account',
    tactics: ['persistence'],
    confidence: 0.8,
    severity: 65,
    match: (e) => isStart(e) && /^net1?\.exe$/.test(img(e)) && /\suser\s+\S+.*\/add/i.test(cmd(e)),
  },
  {
    id: 'acct.priv_group_add',
    technique: 'T1098',
    name: 'Account Manipulation',
    tactics: ['persistence', 'privilege-escalation'],
    confidence: 0.8,
    severity: 80,
    match: (e) =>
      e.action === 'member_added' &&
      /(domain admins|enterprise admins|administrators|schema admins|account operators|backup operators)/i.test(
        e.group?.name ?? '',
      ),
  },
  {
    id: 'acct.password_reset',
    technique: 'T1098',
    name: 'Account Manipulation',
    tactics: ['persistence', 'privilege-escalation'],
    confidence: 0.5,
    severity: 45,
    match: (e) => e.action === 'password_reset',
  },
];

/**
 * The mapping table as CSV (SOC-10), one row per mapping, for analysts and the report appendix. The committed copy is
 * docs/soc/mitre-mapping.csv; a test fails when it differs from this table, so a change to a mapping is always
 * released with a new MAPPING_VERSION and a regenerated file (pnpm --filter @tracea/domain mitre:csv).
 */
export function mappingCsv(table: TechniqueMapping[] = MAPPINGS, version = MAPPING_VERSION): string {
  const q = (v: string | number) => (/[",\n]/.test(String(v)) ? `"${String(v).replace(/"/g, '""')}"` : String(v));
  const rows = table.map((m) => [
    version,
    m.id,
    m.technique,
    m.technique.split('.')[0]!,
    m.name,
    m.tactics.join(';'),
    m.confidence.toFixed(2),
    m.confidence >= 0.8 ? 'high' : m.confidence >= 0.6 ? 'medium' : 'low',
    m.severity,
  ]);
  const head = [
    'mapping_version',
    'mapping_id',
    'technique_id',
    'parent_technique_id',
    'technique_name',
    'tactics',
    'confidence',
    'confidence_band',
    'event_severity',
  ];
  return [head, ...rows].map((r) => r.map(q).join(',')).join('\n') + '\n';
}
