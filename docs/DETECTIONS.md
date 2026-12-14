# Detections

ATT&CK content version used by the links: 16.1. Mappings are educational.

Risk: base Critical 90 / High 70 / Medium 45 / Low 20 / Info 5, plus 5 per extra corroborating source up to 10, plus 5 if a success is observed, minus 10 for an allowlisted internal scanner, clamped to 0–100.

| ID      | Name                   | Default idea                                                   |
| ------- | ---------------------- | -------------------------------------------------------------- |
| AUTH-01 | SSH brute force        | 10 failures / 10 minutes. T1110.001                            |
| AUTH-02 | Password spraying      | 8 users, at most 3 tries each, 15 minutes. T1110.003           |
| AUTH-03 | Username enumeration   | 5 invalid names / 10 minutes. T1087.001                        |
| AUTH-04 | Success after failures | 5 failures then a success / 30 minutes. T1110 and T1078        |
| AUTH-05 | Off-hours login        | Outside Mon–Fri 07:00–19:00 UTC. T1078                         |
| AUTH-06 | Impossible travel      | Over 500 km and faster than 900 km/h. T1078                    |
| AUTH-07 | New account and sudo   | After a login from an alerted address. T1136.001 and T1548.003 |
| WEB-01  | Path traversal         | Encoded dot-dot sequences. T1190, CWE-22, CAPEC-126            |
| WEB-02  | SQL probe              | Inert marker or quote-and-keyword heuristic. T1190, CWE-89     |
| WEB-03  | Script probe           | Inert marker. T1190, CWE-79                                    |
| WEB-04  | Scanner activity       | Scanner agent, or 100 requests with a 50% 404 rate. T1595.002  |
| WEB-05  | Sensitive paths        | 10 distinct backup or admin-style names. T1595.003             |
| WEB-06  | HTTP login attack      | 20 failed posts or 8 usernames. T1110                          |
| FW-01   | Port scan              | 15 ports / 5 minutes. T1595 and T1046                          |
| FW-02   | Host sweep             | 10 hosts on one port / 5 minutes. T1595.001                    |
| FW-03   | Allow after blocks     | 20 blocks then an allow. T1190                                 |
| FW-04   | Large outbound         | 100 MB to an uncommon port. T1041 and T1048                    |
| FW-05   | Beacon                 | 20 connections, interval variation at most 20%. T1071.001      |
| WIN-01  | Failed logon burst     | 10 events 4625 / 10 minutes. T1110                             |
| WIN-02  | External RDP           | 4624 type 10 after 4625s. T1078 and T1021.001                  |
| WIN-03  | Privileged account     | 4720 then 4732. T1136.001 and T1098                            |
| WIN-04  | Audit log cleared      | Event 1102. T1070.001                                          |
| WIN-05  | Account lockout        | Event 4740. T1110                                              |

Correlation CORR-01 is the shared risk bonus and the 6-hour incident grouping. It does not emit a separate alert id.
