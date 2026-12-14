export type SourceType = "auth" | "web" | "firewall" | "windows";

export type Severity = "critical" | "high" | "medium" | "low" | "info";

export type Confidence = "Low" | "Medium" | "High";

export type Verdict = "unreviewed" | "true_positive" | "false_positive" | "benign" | "escalate";

export type AlertStatus = "new" | "in_progress" | "escalated" | "closed";

export type EventFields = {
  ip?: string;
  src?: string;
  dst?: string;
  user?: string;
  host?: string;
  status?: number;
  method?: string;
  path?: string;
  rawPath?: string;
  ua?: string;
  port?: number;
  sport?: number;
  dport?: number;
  proto?: string;
  action?: string;
  eventId?: number;
  bytes?: number;
  bytesOut?: number;
  bytesIn?: number;
  outcome?: "failure" | "success" | "other";
  invalidUser?: boolean;
  command?: string;
  logonType?: number;
  group?: string;
  kind?: string;
  repeated?: number;
  malformed?: boolean;
  subject?: string;
};

export type NormalizedEvent = {
  id: string;
  source: SourceType;
  line: number;
  raw: string;
  timestamp: string;
  host: string;
  fields: EventFields;
  truncated?: boolean;
  imported?: boolean;
};

export type UnparsedLine = {
  line: number;
  raw: string;
  reason: string;
};

export type ParseResult = {
  events: NormalizedEvent[];
  unparsed: UnparsedLine[];
  skipped: number;
  truncated: number;
};

export type Tactic =
  | "Recon"
  | "Initial access"
  | "Credential access"
  | "Persistence"
  | "Defense evasion"
  | "Exfiltration";

export type AttackRef = {
  id: string;
  name: string;
  url: string;
};

export type RuleParam = {
  key: string;
  label: string;
  default: number;
  min: number;
  max: number;
  unit: string;
};

export type RuleDef = {
  id: string;
  name: string;
  summary: string;
  why: string;
  source: SourceType | "multi";
  params: RuleParam[];
  severity: Severity;
  attack: AttackRef[];
  cwe?: { id: string; url: string };
  capec?: { id: string; url: string };
  falsePositive: string;
  playbook: string[];
  tactic: Tactic;
};

export type Alert = {
  id: string;
  key: string;
  ruleId: string;
  title: string;
  severity: Severity;
  confidence: Confidence;
  risk: number;
  entities: { ips: string[]; users: string[]; hosts: string[] };
  primary: string;
  firstSeen: string;
  lastSeen: string;
  eventCount: number;
  evidenceIds: string[];
  success: boolean;
  source: SourceType | "multi";
  tactic: Tactic;
  manual?: boolean;
  imported?: boolean;
};

export type Incident = {
  id: string;
  alertIds: string[];
  severity: Severity;
  entities: { ips: string[]; users: string[]; hosts: string[] };
  tactics: Tactic[];
  firstSeen: string;
  lastSeen: string;
  sources: string[];
};

export type Tuning = Record<string, number>;

export type RuleToggle = Record<string, boolean>;

export const SEVERITY_RANK: Record<Severity, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  info: 0,
};

export const ATTACK_VERSION = "16.1";
