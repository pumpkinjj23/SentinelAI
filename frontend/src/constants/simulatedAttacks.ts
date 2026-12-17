export interface SimulatedAttackPreset {
  icon: 'flame' | 'zap' | 'globe';
  label: string;
  payload: {
    id: string;
    timestamp: string;
    agent: { id: string; name: string; ip: string };
    rule: {
      id: string;
      level: number;
      description: string;
      mitre: { id: string[] };
    };
    data: {
      srcip: string;
      dstip?: string;
      srcuser: string;
      process?: string;
      command_line: string;
      file_hash?: string;
    };
    full_log: string;
  };
}

export const SIMULATED_ATTACKS: SimulatedAttackPreset[] = [
  {
    icon: 'flame',
    label: 'จำลอง Ransomware (LockBit)',
    payload: {
      id: `sim-ransom-${Date.now()}`,
      timestamp: new Date().toISOString(),
      agent: { id: '012', name: 'erp-finance-db-01', ip: '10.20.9.10' },
      rule: {
        id: '87999',
        level: 15,
        description:
          'Ransomware activity: Volume Shadow Copy deletion via vssadmin.exe and mass file encryption (.lockbit) on ERP server.',
        mitre: { id: ['T1486', 'T1490'] },
      },
      data: {
        srcip: '10.20.4.109',
        dstip: '10.20.9.10',
        srcuser: 'CORP\\admin_erp',
        process: 'vssadmin.exe',
        command_line: 'vssadmin.exe delete shadows /all /quiet && lockbit_crypt.exe -path D:\\ERP_DATA',
        file_hash: '275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f',
      },
      full_log:
        'Sysmon Event ID 1: vssadmin.exe delete shadows /all /quiet executed by CORP\\admin_erp on erp-finance-db-01',
    },
  },
  {
    icon: 'zap',
    label: 'จำลอง Mimikatz LSASS Dump',
    payload: {
      id: `sim-lsass-${Date.now()}`,
      timestamp: new Date().toISOString(),
      agent: { id: '015', name: 'ad-domain-ctrl-01', ip: '10.20.1.2' },
      rule: {
        id: '92088',
        level: 15,
        description:
          'Critical LSASS process memory dump detected (Mimikatz sekurlsa::logonpasswords signature) on Domain Controller.',
        mitre: { id: ['T1003.001'] },
      },
      data: {
        srcip: '10.20.1.2',
        srcuser: 'CORP\\svc_deploy',
        process: 'procdump64.exe',
        command_line: 'procdump64.exe -accepteula -ma lsass.exe C:\\Temp\\lsass.dmp',
        file_hash: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
      },
      full_log:
        'Sysmon Event ID 10: Process procdump64.exe accessed lsass.exe (GrantedAccess 0x1FFFFF) on ad-domain-ctrl-01',
    },
  },
  {
    icon: 'globe',
    label: 'จำลอง SQL Injection Breach',
    payload: {
      id: `sim-sqli-${Date.now()}`,
      timestamp: new Date().toISOString(),
      agent: { id: '018', name: 'api-gateway-prod-02', ip: '10.20.2.88' },
      rule: {
        id: '31199',
        level: 13,
        description:
          'SQL Injection UNION SELECT attack extracting customer credentials from /api/v2/auth/verify.',
        mitre: { id: ['T1190'] },
      },
      data: {
        srcip: '45.155.205.233',
        dstip: '10.20.2.88',
        srcuser: 'anonymous',
        command_line:
          "GET /api/v2/auth/verify?token=1' UNION SELECT email,password_hash,api_key FROM accounts-- HTTP/1.1",
      },
      full_log:
        'WAF Alert: 45.155.205.233 sent UNION SELECT SQLi payload to api-gateway-prod-02 (HTTP 200)',
    },
  },
];
