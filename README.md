# Sirenlog

Triage a fictional company's security alerts in your browser. No install, no login, no upload.

Sirenlog opens on one scripted day at Larkspur Outfitters Co. (case LS-2026-0042). Detection rules turn Linux auth, web access, firewall, and Windows Security JSON lines into alerts with a severity, a 0–100 risk score, and an ATT&CK label. You decide true positive, false positive, benign, or escalate, then export a report.

## How detection works

Rules are data plus pure functions. A hit needs a count inside a time window. The risk score starts at Critical 90, High 70, Medium 45, Low 20, or Info 5. It adds 5 for each extra source that shares an IP or user (maximum +10), adds 5 when a success is observed, and subtracts 10 for the allowlisted internal scanner. The result is clamped to 0–100.

Thresholds on the Detections page recompute the queue. A Tuned badge appears only when a number differs from its default.

## Data and ethics

All logs are fictional. Hosts use the `.example` TLD. Addresses are RFC 5737 documentation ranges, RFC 1918, loopback, or link-local. Probe strings are inert placeholders. Geolocation is illustrative. Nothing leaves the browser: no cookies, no analytics, no third-party requests. Analyze only logs you are authorized to analyze.

## Run

```bash
npm run dev
npm run typecheck
npm test
npm run qa
```

`seed:check` regenerates the lab files in memory and fails if they differ from `data/seed` and `data/scenario-truth.json`.
