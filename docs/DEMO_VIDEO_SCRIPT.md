# Demo Video Script (about 3 minutes)

Record with OBS or Windows Game Bar (Win + G). Show the browser and a terminal.

**0:00 - Intro (15s)**  "Hi, I'm <your name>. This is Sentinel Log Analyzer, my cybersecurity capstone for Codomax Digital. It helps defenders spot attacks in their logs."

**0:15 - The problem (20s)**  "Servers produce thousands of log lines. Attacks hide inside them. Sentinel turns raw logs into a prioritized list of incidents with MITRE ATT&CK mapping and response steps."

**0:35 - Live website (60s)**  Open the live link. Click "Load sample logs". Point at the summary counts. Open the Critical alert: "9 failed logins, then a success for user deploy. That means likely compromise." Open SSH brute force: "46 attempts across 6 usernames." Open SQL injection and path traversal and read the example payload and the recommended fix.

**1:35 - CLI (40s)**  In the terminal run `python3 log_analyzer.py --auth sample_logs/auth.log --web sample_logs/web_access.log`. "Same engine, same 8 alerts, and it can export JSON for reporting."

**2:15 - Security design (25s)**  "The tool is read-only, runs fully in the browser, escapes all log content so a malicious log line cannot attack the analyst, and uses synthetic data only. Everything was tested on systems I own."

**2:40 - Close (20s)**  "Next steps are time-window correlation and Sigma rule support. Code and docs are on GitHub, link below. Thank you."
