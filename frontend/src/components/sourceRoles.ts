// What each sync source contributes to Pahredar: the fields it adds, the
// pages that show them, and what goes stale when it stops. Shown on the
// per-section Sources pages so a source card explains itself.

export interface SourceRole {
  gives: string[]
  shows: [label: string, to: string][]
  down: string
}

export const SOURCE_ROLE: Record<string, SourceRole> = {
  cvelist: {
    gives: ['CVE IDs', 'descriptions', 'CNA CVSS', 'CWE', 'affected products', 'references'],
    shows: [['CVE explorer', '/cves'], ['Vendors', '/cves/vendors']],
    down: 'New CVEs stop appearing and existing records stop updating.',
  },
  nvd: {
    gives: ['NVD CVSS scores', 'CPE matches', 'CWE classification', 'analysis status'],
    shows: [['CVE explorer', '/cves'], ['Products', '/cves/products']],
    down: 'Scores and product matching lag on new CVEs.',
  },
  kev: {
    gives: ['exploited flag', 'date added', 'due date', 'ransomware use', 'required action'],
    shows: [['Known exploited CVEs', '/cves?query=is%3Akev'], ['Ransomware CVEs', '/cves?query=is%3Akev+has%3Aransomware']],
    down: 'Newly exploited CVEs are not flagged.',
  },
  epss: {
    gives: ['exploit probability', 'percentile', '7-day change'],
    shows: [['Likely exploited CVEs', '/cves?query=epss%3A%3E10+-is%3Akev']],
    down: 'Exploit-likelihood ranking freezes at the last good day.',
  },
  euvd: {
    gives: ['EU exploited flag', 'EUVD ID', 'exploited since'],
    shows: [['CVE explorer', '/cves']],
    down: 'Exploitation seen by ENISA but not CISA goes unflagged.',
  },
  vulncheck: {
    gives: ['wider exploited list', 'ransomware / botnet use', 'exploit references'],
    shows: [['CVE explorer', '/cves']],
    down: 'Only CISA and ENISA exploitation is shown.',
  },
  ghsa: {
    gives: ['package advisories', 'ecosystems', 'affected packages', 'fixed versions'],
    shows: [['Advisories', '/advisories'], ['SBOM', '/sbom']],
    down: 'Open-source package advisories and SBOM matches go stale.',
  },
  debian: {
    gives: ['per-release fix status', 'fixed versions', 'urgency'],
    shows: [['CVE explorer', '/cves']],
    down: 'Debian fix status on CVE pages goes stale.',
  },
  stats: {
    gives: ['vendor and product rollups', 'CVE counts', 'severity mix'],
    shows: [['Vendors', '/cves/vendors'], ['Products', '/cves/products']],
    down: 'Vendor and product pages show old counts.',
  },
  exploitdb: {
    gives: ['public exploits', 'exploit titles and links'],
    shows: [['CVE explorer · Exploits', '/cves']],
    down: 'New public exploits are not linked to CVEs.',
  },
  metasploit: {
    gives: ['Metasploit modules', 'check-capable flag'],
    shows: [['CVE explorer · Exploits', '/cves']],
    down: 'New Metasploit modules are not linked to CVEs.',
  },
  nuclei: {
    gives: ['Nuclei templates per CVE'],
    shows: [['CVE explorer · Detection', '/cves'], ['Scanner', '/scan']],
    down: 'New Nuclei checks are not shown or used by the scanner.',
  },
  github: {
    gives: ['proof-of-concept repositories'],
    shows: [['CVE explorer · Exploits', '/cves']],
    down: 'New GitHub PoCs are not linked to CVEs.',
  },
  trickest: {
    gives: ['exploit write-ups and references'],
    shows: [['CVE explorer · Exploits', '/cves']],
    down: 'New exploit write-ups are not linked to CVEs.',
  },
  sigma: { gives: ['SIEM rules per CVE'], shows: [['CVE explorer · Detection', '/cves']], down: 'New Sigma rules are missing from CVE detection.' },
  suricata: { gives: ['network IDS rules per CVE'], shows: [['CVE explorer · Detection', '/cves']], down: 'New ET Open rules are missing from CVE detection.' },
  snort: { gives: ['Snort rules per CVE'], shows: [['CVE explorer · Detection', '/cves']], down: 'New Snort rules are missing from CVE detection.' },
  nmap: { gives: ['NSE scripts that test a CVE'], shows: [['CVE explorer · Detection', '/cves']], down: 'New Nmap checks are missing from CVE detection.' },
  splunk: { gives: ['Splunk detections per CVE'], shows: [['CVE explorer · Detection', '/cves']], down: 'New Splunk detections are missing from CVE detection.' },
  elastic: { gives: ['Elastic rules per CVE'], shows: [['CVE explorer · Detection', '/cves']], down: 'New Elastic rules are missing from CVE detection.' },
  yara: { gives: ['YARA rules per CVE'], shows: [['CVE explorer · Detection', '/cves']], down: 'New YARA rules are missing from CVE detection.' },
  greenbone: { gives: ['vulnerability tests per CVE'], shows: [['CVE explorer · Detection', '/cves']], down: 'New Greenbone tests are missing from CVE detection.' },
  ioc: {
    gives: ['malicious IPs, domains, URLs, hashes', 'malware family', 'confidence', 'first / last seen'],
    shows: [['Threat intel', '/threats'], ['IPs', '/threats/ip'], ['Hashes', '/threats/hash']],
    down: 'New indicators stop arriving; lookups miss fresh infrastructure.',
  },
  feeds: {
    gives: ['articles and bulletins', 'readable preview', 'CVE / actor / malware / IOC tags'],
    shows: [['News', '/news'], ['Advisories', '/advisories']],
    down: 'News and advisories stop updating; CVE pages miss new coverage.',
  },
  attack: {
    gives: ['CVE → ATT&CK technique mappings'],
    shows: [['CVE explorer · Library', '/cves'], ['ATT&CK', '/attack']],
    down: 'CVE pages lose the “how it is exploited” technique narrative for new KEV entries.',
  },
  attack_matrix: {
    gives: ['tactics', 'techniques', 'groups', 'software', 'mitigations'],
    shows: [['ATT&CK', '/attack'], ['Techniques', '/attack/techniques'], ['Groups', '/attack/groups']],
    down: 'ATT&CK pages stay on the last release; news actor tagging misses new groups.',
  },
  attack_domains: {
    gives: ['ICS and Mobile techniques'],
    shows: [['ATT&CK ICS', '/attack/ics'], ['ATT&CK Mobile', '/attack/mobile']],
    down: 'ICS and Mobile pages stay on the last release.',
  },
  capec: { gives: ['attack patterns', 'execution flow', 'CWE links'], shows: [['CAPEC', '/capec']], down: 'CAPEC pages and CVE “attack patterns” stay on the last release.' },
  cwe: { gives: ['weakness definitions', 'consequences', 'mitigations'], shows: [['CWE', '/cwe']], down: 'CWE pages stay on the last release.' },
  d3fend: { gives: ['defensive techniques', 'tactics'], shows: [['D3FEND', '/d3fend']], down: 'D3FEND pages stay on the last release.' },
  d3fend_map: { gives: ['countermeasure ↔ technique links'], shows: [['D3FEND', '/d3fend'], ['ATT&CK', '/attack']], down: 'Defences suggested on technique and CVE pages go stale.' },
  car: { gives: ['analytics', 'technique coverage', 'pseudocode'], shows: [['CAR', '/car']], down: 'CAR pages stay on the last release.' },
  controls: { gives: ['NIST 800-53 ↔ ATT&CK links'], shows: [['Frameworks', '/compliance/frameworks'], ['ATT&CK', '/attack']], down: 'Controls suggested for techniques and CVEs go stale.' },
  frameworks: { gives: ['control catalogues', 'statements', 'guidance'], shows: [['Frameworks', '/compliance/frameworks']], down: 'Framework pages stay on the last version.' },
  csf: { gives: ['functions', 'categories', 'subcategories'], shows: [['NIST CSF', '/compliance/csf']], down: 'CSF pages stay on the last version.' },
  opencre: { gives: ['cross-standard topic map'], shows: [['OpenCRE', '/compliance/opencre']], down: 'Cross-standard links stay on the last version.' },
  asvs: { gives: ['verification requirements by level'], shows: [['ASVS', '/owasp/asvs']], down: 'ASVS pages stay on the last version.' },
  masvs: { gives: ['mobile security controls'], shows: [['MASVS', '/owasp/masvs']], down: 'MASVS pages stay on the last version.' },
  wstg: { gives: ['web test cases'], shows: [['WSTG', '/owasp/wstg']], down: 'WSTG pages stay on the last version.' },
}
