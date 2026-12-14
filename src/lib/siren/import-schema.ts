import { z } from "zod";

const forbidden = new Set(["__proto__", "constructor", "prototype"]);

function walkKeys(value: unknown, path: string, problems: string[]): void {
  if (!value || typeof value !== "object") return;
  if (Array.isArray(value)) {
    value.forEach((item, index) => walkKeys(item, `${path}[${index}]`, problems));
    return;
  }
  for (const key of Object.keys(value)) {
    if (forbidden.has(key)) problems.push(`${path}.${key} is not allowed`);
    walkKeys((value as Record<string, unknown>)[key], `${path}.${key}`, problems);
  }
}

function scanUrls(value: unknown, path: string, problems: string[], keyName = ""): void {
  if (typeof value === "string") {
    const linkField = /^(link|url|href)$/i.test(keyName);
    if (linkField && /^[a-z][a-z0-9+.-]*:/i.test(value) && !/^https?:/i.test(value)) {
      problems.push(`${path} must be an http(s) URL or plain text`);
    }
    return;
  }
  if (Array.isArray(value)) {
    value.forEach((item, index) => scanUrls(item, `${path}[${index}]`, problems));
    return;
  }
  if (value && typeof value === "object") {
    for (const [key, child] of Object.entries(value))
      scanUrls(child, `${path}.${key}`, problems, key);
  }
}

const alertSchema = z
  .object({
    id: z.string().min(1),
    key: z.string().min(1),
    ruleId: z.string().min(1),
    title: z.string(),
    severity: z.enum(["critical", "high", "medium", "low", "info"]),
    confidence: z.enum(["Low", "Medium", "High"]),
    risk: z.number().min(0).max(100),
    entities: z.object({
      ips: z.array(z.string()),
      users: z.array(z.string()),
      hosts: z.array(z.string()),
    }),
    primary: z.string(),
    firstSeen: z.string().refine((value) => !Number.isNaN(Date.parse(value)), "Invalid date"),
    lastSeen: z.string().refine((value) => !Number.isNaN(Date.parse(value)), "Invalid date"),
    eventCount: z.number(),
    evidenceIds: z.array(z.string()),
    success: z.boolean(),
    source: z.enum(["auth", "web", "firewall", "windows", "multi"]),
    tactic: z.string().transform((value) => {
      const migrated: Record<string, string> = {
        Recon: "Reconnaissance",
        "Initial access": "Initial Access",
        "Credential access": "Credential Access",
        Persistence: "Persistence",
        "Defense evasion": "Defense Evasion",
        Exfiltration: "Exfiltration",
      };
      return migrated[value] ?? value;
    }),
    imported: z.boolean().optional(),
    manual: z.boolean().optional(),
  })
  .strict();

const triageSchema = z
  .object({
    verdict: z.enum(["unreviewed", "true_positive", "false_positive", "benign", "escalate"]),
    status: z.enum(["new", "in_progress", "escalated", "closed"]),
    note: z.string(),
    confidence: z.string().optional(),
    playbook: z.record(z.string(), z.boolean()),
    history: z.array(z.object({ at: z.string(), action: z.string() }).strict()),
  })
  .strict();

const bundleSchema = z
  .object({
    schemaVersion: z.union([z.literal(1), z.literal(2)]),
    tool: z.string().optional(),
    version: z.string().optional(),
    generatedAt: z.string().optional(),
    caseId: z.string().optional(),
    case: z
      .object({
        id: z.string().optional(),
        from: z.string().optional(),
        to: z.string().optional(),
      })
      .optional(),
    alerts: z.array(alertSchema),
    incidents: z.array(z.record(z.string(), z.unknown())).optional(),
    iocs: z.array(z.record(z.string(), z.unknown())).optional(),
    triage: z.record(z.string(), triageSchema).optional(),
    timeline: z.array(z.record(z.string(), z.unknown())).optional(),
    notes: z.record(z.string(), z.string()).optional(),
  })
  .strict();

export type ImportPreview = {
  alerts: number;
  warnings: string[];
  bundle: z.infer<typeof bundleSchema>;
};

export function validateImport(
  text: string,
): { ok: true; preview: ImportPreview } | { ok: false; errors: string[] } {
  if (text.length > 1_000_000)
    return { ok: false, errors: ["File is larger than 1 MB. Nothing was changed."] };
  if (/"__proto__"|"constructor"|"prototype"/.test(text)) {
    return { ok: false, errors: ["Prototype keys are not allowed. Nothing was changed."] };
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return { ok: false, errors: ["The file is not valid JSON. Nothing was changed."] };
  }
  const problems: string[] = [];
  walkKeys(parsed, "$", problems);
  scanUrls(parsed, "$", problems);
  if (problems.length)
    return { ok: false, errors: problems.map((item) => `${item}. Nothing was changed.`) };
  if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
    const version = (parsed as { schemaVersion?: unknown }).schemaVersion;
    if (version !== 1 && version !== 2) {
      return {
        ok: false,
        errors: [
          `schemaVersion ${String(version)} is not supported. Sirenlog reads version 1 and 2. Nothing was changed.`,
        ],
      };
    }
  }
  const result = bundleSchema.safeParse(parsed);
  if (!result.success) {
    const errors = result.error.issues.map(
      (issue) => `${issue.path.join(".") || "$"}: ${issue.message}`,
    );
    return { ok: false, errors: errors.length ? errors : ["Import failed. Nothing was changed."] };
  }
  const ids = result.data.alerts.map((alert) => alert.id);
  if (new Set(ids).size !== ids.length)
    return { ok: false, errors: ["Duplicate alert IDs. Nothing was changed."] };
  const warnings: string[] = [];
  if (result.data.tool && result.data.tool !== "Sirenlog")
    warnings.push(`Tool is ${result.data.tool}, not Sirenlog.`);
  return {
    ok: true,
    preview: { alerts: result.data.alerts.length, warnings, bundle: result.data },
  };
}
