import type { AttackRef, RuleDef, Severity } from "./types.ts";
import { isRfc1918 } from "./format.ts";

const atk = (id: string, name: string): { id: string; name: string; url: string } => ({
  id,
  name,
  url: `https://attack.mitre.org/techniques/${id.replace(".", "/")}/`,
});

export const RULES: RuleDef[] = [
  {
    id: "AUTH-01",
    name: "SSH brute force",
    summary: "Many failed logins from one address in a short window.",
    why: "Password guessing against SSH is a common way onto an exposed bastion.",
    source: "auth",
    params: [
      {
        key: "AUTH-01.count",
        label: "Failed logins",
        default: 10,
        min: 3,
        max: 100,
        unit: "failures",
      },
      { key: "AUTH-01.window", label: "Window", default: 10, min: 1, max: 60, unit: "minutes" },
    ],
    severity: "high",
    attack: [atk("T1110.001", "Brute Force: Password Guessing")],
    falsePositive: "A user or script with a bad password and a retry loop.",
    playbook: [
      "Is the source outside the company range?",
      "Are the usernames a mix of guesses and real accounts?",
      "Did any attempt succeed later?",
      "Is the host an exposed bastion or a jump box?",
      "Should the address be blocked at the edge?",
    ],
    tactic: "Credential access",
  },
  {
    id: "AUTH-02",
    name: "Password spraying",
    summary: "One address tries many usernames, only a few times each.",
    why: "Sprays avoid lockouts while still hunting a weak password.",
    source: "auth",
    params: [
      {
        key: "AUTH-02.users",
        label: "Distinct usernames",
        default: 8,
        min: 3,
        max: 50,
        unit: "users",
      },
      {
        key: "AUTH-02.each",
        label: "Max attempts each",
        default: 3,
        min: 1,
        max: 5,
        unit: "attempts",
      },
      { key: "AUTH-02.window", label: "Window", default: 15, min: 1, max: 60, unit: "minutes" },
    ],
    severity: "high",
    attack: [atk("T1110.003", "Brute Force: Password Spraying")],
    falsePositive: "A password-reset tool touching many service accounts.",
    playbook: [
      "Is each username attempted only a few times?",
      "Are the names a directory of real accounts?",
      "Did any name succeed?",
      "Is the source a known admin workstation?",
    ],
    tactic: "Credential access",
  },
  {
    id: "AUTH-03",
    name: "Username enumeration",
    summary: "One address probes several names the host says are invalid.",
    why: "Attackers learn which accounts exist before they guess passwords.",
    source: "auth",
    params: [
      { key: "AUTH-03.count", label: "Invalid names", default: 5, min: 2, max: 30, unit: "names" },
      { key: "AUTH-03.window", label: "Window", default: 10, min: 1, max: 60, unit: "minutes" },
    ],
    severity: "medium",
    attack: [atk("T1087.001", "Account Discovery: Local Account")],
    falsePositive: "A mistyped service name from automation.",
    playbook: [
      "Are the names generic guesses such as root or admin?",
      "Did the same address later use a real account?",
      "Is this noise from a scanner you already expect?",
      "Should the source be blocked if every name is a guess?",
    ],
    tactic: "Recon",
  },
  {
    id: "AUTH-04",
    name: "Success after failures",
    summary: "Failed logins from an address are followed by an accepted login.",
    why: "A success after guessing is the moment access is actually gained.",
    source: "auth",
    params: [
      {
        key: "AUTH-04.failures",
        label: "Failures before success",
        default: 5,
        min: 1,
        max: 50,
        unit: "failures",
      },
      { key: "AUTH-04.window", label: "Window", default: 30, min: 1, max: 120, unit: "minutes" },
    ],
    severity: "critical",
    attack: [atk("T1110", "Brute Force"), atk("T1078", "Valid Accounts")],
    falsePositive: "Someone who mistyped a password a few times and then got in.",
    playbook: [
      "How many failures came before the success?",
      "Is the account a shared service account?",
      "Did the address do anything after logging in?",
      "Should the password be reset now?",
    ],
    tactic: "Credential access",
  },
  {
    id: "AUTH-05",
    name: "Off-hours login",
    summary: "A person account signed in outside the stated business hours.",
    why: "Quiet hours are when a stolen password is often used.",
    source: "auth",
    params: [
      {
        key: "AUTH-05.start",
        label: "Business start",
        default: 7,
        min: 0,
        max: 12,
        unit: "hour UTC",
      },
      {
        key: "AUTH-05.end",
        label: "Business end",
        default: 19,
        min: 12,
        max: 23,
        unit: "hour UTC",
      },
    ],
    severity: "low",
    attack: [atk("T1078", "Valid Accounts")],
    falsePositive: "A scheduled batch or an analyst working an incident.",
    playbook: [
      "Is this a service account that is expected to run at night?",
      "Has this person signed in from this address before?",
      "Is there a change ticket for the work?",
      "Would a missed on-call page explain the hour?",
    ],
    tactic: "Credential access",
  },
  {
    id: "AUTH-06",
    name: "Impossible travel",
    summary: "The same account signed in from two far-apart places too quickly.",
    why: "One person cannot cross that distance at that speed.",
    source: "auth",
    params: [
      { key: "AUTH-06.speed", label: "Speed", default: 900, min: 100, max: 2000, unit: "km/h" },
      {
        key: "AUTH-06.distance",
        label: "Minimum distance",
        default: 500,
        min: 50,
        max: 5000,
        unit: "km",
      },
    ],
    severity: "high",
    attack: [atk("T1078", "Valid Accounts")],
    falsePositive:
      "A VPN or jump host that changes the apparent city. Geolocation here is illustrative.",
    playbook: [
      "Are both addresses documentation ranges with made-up cities?",
      "Could a corporate VPN explain the second address?",
      "Did both sessions do anything sensitive?",
      "Should both sessions be reviewed with the account owner?",
    ],
    tactic: "Credential access",
  },
  {
    id: "AUTH-07",
    name: "New account and sudo after a suspicious login",
    summary: "An account that just signed in from an alerted address creates a user or uses sudo.",
    why: "New privileged accounts are how an intruder keeps access.",
    source: "auth",
    params: [
      {
        key: "AUTH-07.lookback",
        label: "Lookback",
        default: 60,
        min: 5,
        max: 240,
        unit: "minutes",
      },
    ],
    severity: "high",
    attack: [
      atk("T1136.001", "Create Account: Local Account"),
      atk("T1548.003", "Abuse Elevation Control Mechanism: Sudo and Sudo Caching"),
    ],
    falsePositive: "A planned admin task from a known workstation.",
    playbook: [
      "Who created the account?",
      "Was it added to sudo or another admin group?",
      "Did the login come from an address that was already alerting?",
      "Is the new name in any approved request?",
    ],
    tactic: "Persistence",
  },
  {
    id: "WEB-01",
    name: "Path traversal probes",
    summary: "Requests carry dot-dot path sequences, including encoded forms.",
    why: "Traversal tries to read files outside the site root.",
    source: "web",
    params: [
      { key: "WEB-01.min", label: "Minimum hits", default: 1, min: 1, max: 20, unit: "requests" },
    ],
    severity: "medium",
    attack: [atk("T1190", "Exploit Public-Facing Application")],
    cwe: { id: "CWE-22", url: "https://cwe.mitre.org/data/definitions/22.html" },
    capec: { id: "CAPEC-126", url: "https://capec.mitre.org/data/definitions/126.html" },
    falsePositive: "A broken relative link that includes encoded dots.",
    playbook: [
      "Did any response return 200 with a large body?",
      "Is the target a placeholder name rather than a real file?",
      "Is the client also scanning other paths?",
      "Is the path a known placeholder rather than a real file?",
    ],
    tactic: "Initial access",
  },
  {
    id: "WEB-02",
    name: "SQL injection probes",
    summary: "URLs contain illustrative SQL markers or quote-and-keyword patterns.",
    why: "Injection against a shop search or login can expose the database.",
    source: "web",
    params: [
      { key: "WEB-02.min", label: "Minimum hits", default: 1, min: 1, max: 20, unit: "requests" },
    ],
    severity: "medium",
    attack: [atk("T1190", "Exploit Public-Facing Application")],
    cwe: { id: "CWE-89", url: "https://cwe.mitre.org/data/definitions/89.html" },
    falsePositive: "A product name that happens to include a SQL word.",
    playbook: [
      "Did the server answer 500?",
      "Is the marker the inert sample token?",
      "Which parameter carried it?",
      "Did the same client try other parameters?",
    ],
    tactic: "Initial access",
  },
  {
    id: "WEB-03",
    name: "Cross-site scripting probes",
    summary: "URLs contain script markers or the illustrative XSS token.",
    why: "Script probes test whether the shop reflects input into a page.",
    source: "web",
    params: [
      { key: "WEB-03.min", label: "Minimum hits", default: 1, min: 1, max: 20, unit: "requests" },
    ],
    severity: "low",
    attack: [atk("T1190", "Exploit Public-Facing Application")],
    cwe: { id: "CWE-79", url: "https://cwe.mitre.org/data/definitions/79.html" },
    falsePositive: "A search for the word script in a product review.",
    playbook: [
      "Was the payload reflected?",
      "Did it use the inert sample token?",
      "Is the same client running a scanner?",
      "Was the token the inert sample rather than a working payload?",
    ],
    tactic: "Initial access",
  },
  {
    id: "WEB-04",
    name: "Scanner activity",
    summary: "A known scanner agent, or a burst of mostly-missing pages.",
    why: "Scanners map the site before they try specific flaws.",
    source: "web",
    params: [
      {
        key: "WEB-04.requests",
        label: "Requests",
        default: 100,
        min: 20,
        max: 500,
        unit: "requests",
      },
      { key: "WEB-04.rate", label: "404 rate", default: 50, min: 10, max: 100, unit: "percent" },
      { key: "WEB-04.window", label: "Window", default: 10, min: 1, max: 60, unit: "minutes" },
    ],
    severity: "medium",
    attack: [atk("T1595.002", "Active Scanning: Vulnerability Scanning")],
    falsePositive: "A CDN rechecking retired URLs, or your own uptime probe.",
    playbook: [
      "Does the user agent name a scanner?",
      "Are the misses retired catalog URLs or guessed admin paths?",
      "Is the source an internal monitor?",
      "Is the user agent a known monitor rather than a scanner?",
    ],
    tactic: "Recon",
  },
  {
    id: "WEB-05",
    name: "Sensitive-path probing",
    summary: "Many distinct requests for backup, config, or admin-style names.",
    why: "Wordlists look for files that should never be on a public shop.",
    source: "web",
    params: [
      { key: "WEB-05.count", label: "Distinct paths", default: 10, min: 3, max: 40, unit: "paths" },
      { key: "WEB-05.window", label: "Window", default: 10, min: 1, max: 60, unit: "minutes" },
    ],
    severity: "medium",
    attack: [atk("T1595.003", "Active Scanning: Wordlist Scanning")],
    falsePositive: "A migration script fetching a known list of old assets.",
    playbook: [
      "Are the names backups, env files, or admin panels?",
      "Did any return 200?",
      "Is this the same host as the port scan?",
      "Did the same source also hit the login path?",
    ],
    tactic: "Recon",
  },
  {
    id: "WEB-06",
    name: "HTTP login brute force or spray",
    summary: "Many failed posts to a login endpoint, or many usernames from one address.",
    why: "The shop and API login are on the public internet.",
    source: "web",
    params: [
      { key: "WEB-06.posts", label: "Failed posts", default: 20, min: 5, max: 100, unit: "posts" },
      {
        key: "WEB-06.users",
        label: "Distinct usernames",
        default: 8,
        min: 3,
        max: 40,
        unit: "users",
      },
      { key: "WEB-06.window", label: "Window", default: 10, min: 1, max: 60, unit: "minutes" },
    ],
    severity: "high",
    attack: [atk("T1110", "Brute Force")],
    falsePositive: "A broken mobile app retrying one account.",
    playbook: [
      "Is the path a login endpoint?",
      "Were most answers 401 or 403?",
      "Did one username get a 200?",
      "Is that username used anywhere else?",
    ],
    tactic: "Credential access",
  },
  {
    id: "FW-01",
    name: "Port scan",
    summary: "One source touches many destination ports in a few minutes.",
    why: "A port scan finds the one service that answers.",
    source: "firewall",
    params: [
      { key: "FW-01.ports", label: "Distinct ports", default: 15, min: 5, max: 100, unit: "ports" },
      { key: "FW-01.window", label: "Window", default: 5, min: 1, max: 30, unit: "minutes" },
    ],
    severity: "medium",
    attack: [atk("T1595", "Active Scanning"), atk("T1046", "Network Service Discovery")],
    falsePositive: "The internal vulnerability scanner on its schedule.",
    playbook: [
      "Is the source the known internal scanner?",
      "Were the attempts blocked?",
      "Did a later allow follow the blocks?",
      "Is the source inside RFC1918 or an external scanner?",
    ],
    tactic: "Recon",
  },
  {
    id: "FW-02",
    name: "Host sweep",
    summary: "One source touches many hosts on the same port.",
    why: "Sweeps look for one service across the whole subnet.",
    source: "firewall",
    params: [
      { key: "FW-02.hosts", label: "Distinct hosts", default: 10, min: 3, max: 100, unit: "hosts" },
      { key: "FW-02.window", label: "Window", default: 5, min: 1, max: 30, unit: "minutes" },
    ],
    severity: "medium",
    attack: [atk("T1595.001", "Active Scanning: Scanning IP Blocks")],
    falsePositive: "Inventory software checking a single agent port.",
    playbook: [
      "Is the port a management port?",
      "Is the source internal and scheduled?",
      "Did any host accept the connection?",
      "Should the source be compared with the scan schedule?",
    ],
    tactic: "Recon",
  },
  {
    id: "FW-03",
    name: "Allowed after many blocks",
    summary: "A source is blocked many times and then allowed to the same destination.",
    why: "The allow is the moment a scan finds an open door.",
    source: "firewall",
    params: [
      {
        key: "FW-03.blocks",
        label: "Blocks before allow",
        default: 20,
        min: 5,
        max: 100,
        unit: "blocks",
      },
      { key: "FW-03.window", label: "Window", default: 30, min: 1, max: 120, unit: "minutes" },
    ],
    severity: "high",
    attack: [atk("T1190", "Exploit Public-Facing Application")],
    falsePositive: "A policy change that started allowing a previously blocked admin.",
    playbook: [
      "Which port was allowed?",
      "Is that port supposed to be public?",
      "Did an auth success follow from the same address?",
      "Was the allow expected by a change ticket?",
    ],
    tactic: "Initial access",
  },
  {
    id: "FW-04",
    name: "Large outbound transfer",
    summary: "A large amount of data leaves toward one external address on an uncommon port.",
    why: "Bulk outbound bytes are a sign of files leaving the network.",
    source: "firewall",
    params: [
      { key: "FW-04.bytes", label: "Outbound bytes", default: 100, min: 10, max: 1000, unit: "MB" },
      { key: "FW-04.window", label: "Window", default: 30, min: 5, max: 180, unit: "minutes" },
    ],
    severity: "high",
    attack: [
      atk("T1041", "Exfiltration Over C2 Channel"),
      atk("T1048", "Exfiltration Over Alternative Protocol"),
    ],
    falsePositive: "A planned backup to a known partner. This lab has no such partner.",
    playbook: [
      "Which host sent the bytes?",
      "Is the port unusual for that host?",
      "Did a suspicious login happen first?",
      "Is the destination a documentation address rather than a partner?",
    ],
    tactic: "Exfiltration",
  },
  {
    id: "FW-05",
    name: "Periodic beaconing",
    summary: "Repeated outbound connections to one address on a near-constant interval.",
    why: "A steady heartbeat often means a caller checking in.",
    source: "firewall",
    params: [
      {
        key: "FW-05.count",
        label: "Connections",
        default: 20,
        min: 8,
        max: 80,
        unit: "connections",
      },
      {
        key: "FW-05.cv",
        label: "Max interval variation",
        default: 20,
        min: 5,
        max: 50,
        unit: "percent of mean",
      },
    ],
    severity: "medium",
    attack: [atk("T1071.001", "Application Layer Protocol: Web Protocols")],
    falsePositive: "A health check with a fixed schedule to a known monitor.",
    playbook: [
      "Is the interval almost exact?",
      "Is the destination external?",
      "Is the source a host that was just logged into?",
      "Does the destination match a known monitor?",
    ],
    tactic: "Exfiltration",
  },
  {
    id: "WIN-01",
    name: "Failed logon burst",
    summary: "Many Windows 4625 failures for one account or from one address.",
    why: "The same guessing seen on SSH often shows up on the domain controller.",
    source: "windows",
    params: [
      { key: "WIN-01.count", label: "Failures", default: 10, min: 3, max: 50, unit: "events" },
      { key: "WIN-01.window", label: "Window", default: 10, min: 1, max: 60, unit: "minutes" },
    ],
    severity: "medium",
    attack: [atk("T1110", "Brute Force")],
    falsePositive: "A mapped drive with an expired password.",
    playbook: [
      "Is the source external?",
      "Which account is targeted?",
      "Did a 4624 follow?",
      "Should the account be checked for a later success?",
    ],
    tactic: "Credential access",
  },
  {
    id: "WIN-02",
    name: "External RDP after failures",
    summary: "A type-10 remote desktop logon follows failures from the same external address.",
    why: "Interactive logon from outside after guessing is a hands-on-keyboard sign.",
    source: "windows",
    params: [
      {
        key: "WIN-02.failures",
        label: "Prior failures",
        default: 3,
        min: 1,
        max: 20,
        unit: "events",
      },
      { key: "WIN-02.window", label: "Window", default: 30, min: 5, max: 120, unit: "minutes" },
    ],
    severity: "critical",
    attack: [
      atk("T1078", "Valid Accounts"),
      atk("T1021.001", "Remote Services: Remote Desktop Protocol"),
    ],
    falsePositive: "An admin whose VPN address was misread. Confirm before you lock the account.",
    playbook: [
      "Is logon type 10?",
      "Is the address outside the company range?",
      "Were there 4625 events first?",
      "What did the session do next?",
    ],
    tactic: "Credential access",
  },
  {
    id: "WIN-03",
    name: "Account created and privileged",
    summary: "A 4720 account creation is followed by a 4732 group add.",
    why: "A new member of a privileged group is a backdoor.",
    source: "windows",
    params: [
      { key: "WIN-03.window", label: "Window", default: 60, min: 5, max: 240, unit: "minutes" },
    ],
    severity: "high",
    attack: [
      atk("T1136.001", "Create Account: Local Account"),
      atk("T1098", "Account Manipulation"),
    ],
    falsePositive: "A joiner ticket that created an account and added a normal group.",
    playbook: [
      "Who was the subject of the create?",
      "Which group was it?",
      "Is the group privileged?",
      "Does the name match the Linux account created the same hour?",
    ],
    tactic: "Persistence",
  },
  {
    id: "WIN-04",
    name: "Audit log cleared",
    summary: "Event 1102 says the security log was cleared.",
    why: "Clearing the audit log is an attempt to hide what just happened.",
    source: "windows",
    params: [
      { key: "WIN-04.min", label: "Minimum events", default: 1, min: 1, max: 5, unit: "events" },
    ],
    severity: "critical",
    attack: [atk("T1070.001", "Indicator Removal: Clear Windows Event Logs")],
    falsePositive: "A documented log-retention job. Those should be rare and ticketed.",
    playbook: [
      "Who cleared the log?",
      "What other alerts share that account or address?",
      "Are earlier events still in this export?",
      "Was the clear followed by a new login from the same address?",
    ],
    tactic: "Defense evasion",
  },
  {
    id: "WIN-05",
    name: "Account lockout",
    summary: "Event 4740 locks an account after bad passwords.",
    why: "A lockout is the noisy edge of a guess, or a user who forgot a password.",
    source: "windows",
    params: [{ key: "WIN-05.min", label: "Lockouts", default: 1, min: 1, max: 10, unit: "events" }],
    severity: "low",
    attack: [atk("T1110", "Brute Force")],
    falsePositive: "A person who mistyped a new password.",
    playbook: [
      "Which account locked?",
      "Was the caller address external?",
      "Did the same address succeed elsewhere?",
      "Did a success from the same address follow the lockout?",
    ],
    tactic: "Credential access",
  },
];

export const RULE_BY_ID = new Map(RULES.map((rule) => [rule.id, rule]));

export function defaultTuning(): Record<string, number> {
  const tuning: Record<string, number> = {};
  for (const rule of RULES) {
    for (const param of rule.params) tuning[param.key] = param.default;
  }
  return tuning;
}

export function defaultEnabled(): Record<string, boolean> {
  const enabled: Record<string, boolean> = {};
  for (const rule of RULES) enabled[rule.id] = true;
  return enabled;
}

export function severityBase(severity: Severity): number {
  if (severity === "critical") return 90;
  if (severity === "high") return 70;
  if (severity === "medium") return 45;
  if (severity === "low") return 20;
  return 5;
}

/** ATT&CK 16.1 tactics for each technique used by Sirenlog. */
export const TECHNIQUE_TACTICS: Record<string, readonly string[]> = {
  "T1110.001": ["Credential Access"],
  "T1110.003": ["Credential Access"],
  T1110: ["Credential Access"],
  T1078: ["Initial Access", "Persistence", "Privilege Escalation", "Defense Evasion"],
  "T1087.001": ["Discovery"],
  "T1136.001": ["Persistence"],
  "T1548.003": ["Privilege Escalation", "Defense Evasion"],
  T1190: ["Initial Access"],
  T1595: ["Reconnaissance"],
  "T1595.001": ["Reconnaissance"],
  "T1595.002": ["Reconnaissance"],
  "T1595.003": ["Reconnaissance"],
  T1046: ["Discovery"],
  T1041: ["Exfiltration"],
  T1048: ["Exfiltration"],
  "T1071.001": ["Command and Control"],
  "T1021.001": ["Lateral Movement"],
  T1098: ["Persistence", "Privilege Escalation"],
  "T1070.001": ["Defense Evasion"],
};

export const OFFICIAL_TACTICS = [
  "Reconnaissance",
  "Resource Development",
  "Initial Access",
  "Execution",
  "Persistence",
  "Privilege Escalation",
  "Defense Evasion",
  "Credential Access",
  "Discovery",
  "Lateral Movement",
  "Collection",
  "Command and Control",
  "Exfiltration",
  "Impact",
] as const;

const LEGACY_TACTIC: Record<string, string> = {
  Recon: "Reconnaissance",
  "Initial access": "Initial Access",
  "Credential access": "Credential Access",
  Persistence: "Persistence",
  "Defense evasion": "Defense Evasion",
  Exfiltration: "Exfiltration",
};

export function migrateTactic(value: string): string {
  return LEGACY_TACTIC[value] ?? value;
}

export function attacksFor(ruleId: string, primary?: string): AttackRef[] {
  const rule = RULE_BY_ID.get(ruleId);
  if (!rule) return [];
  return rule.attack.filter(
    (item) => item.id !== "T1046" || (primary ? isRfc1918(primary) : false),
  );
}

export function tacticsForRules(ruleIds: string[]): string[] {
  const found = new Set<string>();
  for (const id of ruleIds) {
    for (const attack of RULE_BY_ID.get(id)?.attack ?? []) {
      for (const tactic of TECHNIQUE_TACTICS[attack.id] ?? []) found.add(tactic);
    }
  }
  return OFFICIAL_TACTICS.filter((tactic) => found.has(tactic));
}
