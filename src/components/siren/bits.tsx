import { AlertTriangle, CircleAlert, Info, Shield, ShieldAlert } from "lucide-react";
import type { Severity } from "@/lib/siren/types";

const ICONS = {
  critical: ShieldAlert,
  high: AlertTriangle,
  medium: CircleAlert,
  low: Shield,
  info: Info,
} as const;

export function SeverityBadge({ severity }: { severity: Severity | string }) {
  const key = (severity in ICONS ? severity : "info") as keyof typeof ICONS;
  const Icon = ICONS[key];
  return (
    <span className={`sev sev-${key}`}>
      <Icon aria-hidden="true" className="size-3.5" />
      <span className="capitalize">{key}</span>
    </span>
  );
}
