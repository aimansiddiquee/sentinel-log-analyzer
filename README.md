# Sentinel Log Analyzer

A defensive security tool that reads **SSH auth logs** and **web access logs**, detects attacks, maps every finding to **MITRE ATT&CK**, and recommends a response. Built as the Cybersecurity Capstone for the Codomax Digital internship.

- **Live demo:** `https://<your-github-username>.github.io/sentinel-log-analyzer/`
- **Runs in the browser** (no uploads, no backend) and as a **Python CLI**.

## What it detects

| Detection | Source | MITRE ATT&CK | Severity |
|---|---|---|---|
| Successful login after brute force | auth.log | T1110 / T1078 | Critical |
| SSH brute force (5+ failures from one IP) | auth.log | T1110 | High |
| Unauthorized sudo attempt | auth.log | T1548 | High |
| SQL injection patterns | web log | T1190 | High |
| Path traversal patterns | web log | T1083 | High |
| Cross-site scripting patterns | web log | T1190 | Medium |
| Scanner / reconnaissance (Nikto, Nmap, 404 bursts) | web log | T1595 | Medium |

## Quick start

```bash
# CLI
python3 log_analyzer.py --auth sample_logs/auth.log --web sample_logs/web_access.log --json report.json

# Regenerate the synthetic sample logs
python3 generate_sample_logs.py

# Website: open index.html in any browser (or enable GitHub Pages)
```

Python 3.8+, standard library only.

## Project layout

```
index.html                  Live website (browser analyzer)
log_analyzer.py             CLI analyzer
generate_sample_logs.py     Creates synthetic logs for testing
sample_logs/                auth.log, web_access.log, report.json
docs/SECURITY_ARCHITECTURE.md
docs/TEST_REPORT.md
docs/DEMO_VIDEO_SCRIPT.md
```

## Scope and ethics

This is a **defensive** tool: it only reads logs. The sample logs are fully **synthetic** and use RFC 5737 documentation IP ranges. Analyze only logs from systems you own or are explicitly authorized to review.

## Limitations

Rule-based detection: it will miss novel or heavily obfuscated attacks and can produce false positives (for example a user mistyping a password 5 times). Use it for triage, not as a replacement for a SIEM.

## License

MIT
