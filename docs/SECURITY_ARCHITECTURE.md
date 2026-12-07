# Security Architecture: Sentinel Log Analyzer

## 1. Purpose and scope
Sentinel is a blue-team log triage tool. It performs **read-only analysis** of logs supplied by the operator. It does not scan networks, send traffic to targets or modify any system. Authorized scope: logs from systems owned by, or explicitly approved for review by, the operator.

## 2. Data flow
```
 Log source (auth.log / access.log)
        |  operator pastes or opens file
        v
 Parser (regex) --> Detection rules --> Alert objects --> Severity sort
        |                                                        |
        |                                       Report: browser UI  or  CLI + JSON
        v
 No network egress: data stays in the browser tab / local machine
```

## 3. Trust boundaries
| Boundary | Risk | Control |
|---|---|---|
| Untrusted log content -> parser | Attacker-controlled strings (URLs, user-agents) inside logs | Strict regexes, no `eval`, no dynamic code from log data |
| Parser -> HTML output | Stored/reflected XSS from malicious log lines (e.g. `<script>` in a URL) | All values pass through an `esc()` HTML-escaper; UI built from escaped strings only |
| Browser -> internet | Data leakage | No fetch/XHR, no analytics; only Google Fonts CSS is loaded |
| CLI -> filesystem | Path abuse | Opens only paths given by the operator, read-only |

## 4. Detection logic
- **SSH brute force:** 5+ `Failed password` events from one source IP (threshold configurable). Records distinct usernames targeted.
- **Compromise indicator:** `Accepted` login from an IP that already crossed the brute-force threshold, rated Critical.
- **Web attacks:** URL is double-URL-decoded, then matched against SQLi, XSS and traversal signatures. Double decoding catches `%252e` style evasion.
- **Reconnaissance:** scanner user-agents (Nikto, Nmap, sqlmap...) or 8+ HTTP 404 responses from one IP.

## 5. Threat model (STRIDE applied to the tool itself)
| Threat | Example | Mitigation |
|---|---|---|
| Spoofing | Forged log lines to frame an IP | Documented limitation: logs are only as trustworthy as their source; recommend centralized, integrity-protected logging |
| Tampering | Attacker edits logs before analysis | Analyze copies; store logs write-once / forward to remote syslog |
| Repudiation | No record of analysis | CLI can export JSON report with findings for audit |
| Information disclosure | Logs contain usernames and IPs | Client-side only processing, no upload |
| Denial of service | Huge log file freezes browser | Single linear pass, regex without nested quantifiers (no catastrophic backtracking) |
| Elevation of privilege | Malicious log line executes code | No eval, escaped rendering, CLI needs no privileges |

## 6. Defensive recommendations produced by the tool
Each alert carries a concrete response: block IP, fail2ban, key-only SSH, parameterized queries, WAF rules, CSP, least privilege for service accounts, remove exposed files (`.env`, `.git`, backups).

## 7. Incident response mapping (NIST SP 800-61)
Detection and Analysis -> Sentinel alerts and MITRE mapping. Containment -> recommended block / disable-account actions. Eradication and Recovery -> credential rotation, patching. Post-incident -> JSON report feeds lessons learned.

## 8. Known limitations and future work
Signature-based only; no time-window correlation across hosts; IPv6 and JSON log formats not yet supported. Roadmap: sliding time windows, GeoIP enrichment (offline DB), Sigma rule import, alert export to SIEM.
