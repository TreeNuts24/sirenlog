# Benchmark notes

Sirenlog borrows jobs, not branding or wording, from tools a SOC already knows.

## Splunk search and BOTS

Taken: field:value search, pivot from a value, time presets, a field sidebar with counts, an events-over-time chart, and a scored case with an answer key.

Improved: a tiny documented language with inline errors and no eval.

## Elastic Security

Taken: an alert table with severity and risk, a timeline, rule pages that show the threshold and the ATT&CK label, and enable or disable per rule.

Improved: a slider that says how many alerts would fire, plus a diff of what appeared and disappeared.

## Microsoft Sentinel

Taken: incidents that group related alerts, entities as first-class objects, and a classification of true positive, benign, false positive, or undetermined.

Improved: one readable chain from recon to exfiltration, with decoys left in their own incidents.

## LetsDefend, CyberDefenders, and Blue Team Labs

Taken: a queue, a short playbook, a required note before close, a story, and a hidden reference scorecard.

Improved: no virtual machine and no signup. The scorecard stays hidden until you ask.

## Wazuh and Security Onion

Taken: a rule id on every alert, parsers you can see, and a hunt-style pivot between sources.

Improved: every raw line shows its parsed fields, and unparsed lines are counted.

## What none of them combine

Zero install, nothing uploaded, bring-your-own logs with a visible unparsed count, tunable detections with a Tuned marker, a guided case, deterministic ground truth, and a print-ready report from any page.
