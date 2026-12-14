import { z } from "zod";

const opt = z.string().optional().catch(undefined);

export const alertSearchSchema = z.object({
  alert: opt,
  q: opt,
  severity: opt,
  status: opt,
  verdict: opt,
  tactic: opt,
  source: opt,
  noted: opt,
  technique: opt,
  view: z.enum(["alerts", "incidents"]).optional().catch(undefined),
  sort: opt,
  dir: z.enum(["asc", "desc"]).optional().catch(undefined),
});

export const logSearchSchema = z.object({
  log: opt,
  q: opt,
  source: opt,
  from: opt,
  to: opt,
  page: opt,
  evidence: opt,
});

export const iocSearchSchema = z.object({
  ioc: opt,
  q: opt,
  type: opt,
  flagged: opt,
  sort: opt,
  dir: z.enum(["asc", "desc"]).optional().catch(undefined),
  page: opt,
});

export type AlertSearch = z.infer<typeof alertSearchSchema>;
export type LogSearch = z.infer<typeof logSearchSchema>;
export type IocSearch = z.infer<typeof iocSearchSchema>;

export function readSearch<T extends z.ZodType>(
  schema: T,
  search: Record<string, unknown>,
): z.infer<T> {
  const result = schema.safeParse(search);
  return result.success ? result.data : schema.parse({});
}
