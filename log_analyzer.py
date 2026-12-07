#!/usr/bin/env python3
"""Sentinel Log Analyzer - defensive log analysis for SSH auth logs and web access logs.
Detects brute force, suspicious logins, web attack patterns and scanners, maps to MITRE ATT&CK.
Usage: python3 log_analyzer.py --auth sample_logs/auth.log --web sample_logs/web_access.log [--json out.json]
Only analyze logs from systems you own or are authorized to review."""
import argparse, json, re, sys
from collections import defaultdict, Counter
from urllib.parse import unquote

BRUTE_THRESHOLD = 5   # failed logins from one IP to raise an alert
SCAN_404_THRESHOLD = 8

FAILED = re.compile(r"Failed password for (?:invalid user )?(\S+) from (\S+) port")
ACCEPTED = re.compile(r"Accepted (?:password|publickey) for (\S+) from (\S+) port")
SUDO_FAIL = re.compile(r"sudo:\s+(\S+) : user NOT in sudoers")
WEB = re.compile(r'^(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) (\S+) [^"]*" (\d{3}) (\S+) "[^"]*" "([^"]*)"')

WEB_RULES = [
    ("SQL Injection attempt", "T1190", "High", re.compile(r"(union\s+select|or\s+'?1'?='?1|drop\s+table|--\s*$|'\s*or\s|;\s*drop)", re.I)),
    ("Cross-Site Scripting (XSS) attempt", "T1190", "Medium", re.compile(r"(<script|onerror\s*=|document\.cookie|javascript:)", re.I)),
    ("Path traversal attempt", "T1083", "High", re.compile(r"(\.\./|\.\.%2f|\.\.\\|etc/passwd|etc/shadow|win\.ini|\.\.\.\.//)", re.I)),
]
SCANNER_UA = re.compile(r"(nikto|nmap|sqlmap|masscan|dirbuster|gobuster|acunetix)", re.I)

def analyze_auth(path):
    alerts, fails, users = [], defaultdict(int), defaultdict(set)
    first_fail_then_ok = {}
    for line in open(path, errors="ignore"):
        m = FAILED.search(line)
        if m:
            u, ip = m.groups(); fails[ip] += 1; users[ip].add(u); continue
        m = ACCEPTED.search(line)
        if m:
            u, ip = m.groups()
            if fails[ip] >= BRUTE_THRESHOLD:
                alerts.append(dict(severity="Critical", type="Successful login after brute force", ip=ip, mitre="T1110 / T1078",
                    detail=f"{fails[ip]} failed attempts then SUCCESS for user '{u}'. Treat account as compromised.",
                    response="Disable account, kill sessions, rotate credentials, review activity after login, block IP."))
            continue
        m = SUDO_FAIL.search(line)
        if m:
            alerts.append(dict(severity="High", type="Unauthorized sudo attempt", ip="-", mitre="T1548",
                detail=f"User '{m.group(1)}' attempted root command without sudo rights (service account abuse?).",
                response="Investigate the process that spawned the shell; check web app for RCE; review file integrity."))
    for ip, n in fails.items():
        if n >= BRUTE_THRESHOLD:
            alerts.append(dict(severity="High", type="SSH brute force", ip=ip, mitre="T1110",
                detail=f"{n} failed logins across {len(users[ip])} username(s) ({', '.join(sorted(users[ip]))}).",
                response="Block IP at firewall, enable fail2ban, disable password auth (keys only), restrict SSH by IP."))
    return alerts, sum(fails.values())

def analyze_web(path):
    alerts, per_ip_404, per_ip_scan, hits = [], Counter(), Counter(), defaultdict(list)
    total = 0
    for line in open(path, errors="ignore"):
        m = WEB.match(line)
        if not m: continue
        total += 1
        ip, ts, method, url, status, size, ua = m.groups()
        decoded = unquote(unquote(url))
        for name, mitre, sev, rx in WEB_RULES:
            if rx.search(decoded): hits[(name, mitre, sev, ip)].append(url)
        if status == "404": per_ip_404[ip] += 1
        if SCANNER_UA.search(ua): per_ip_scan[ip] += 1
    for (name, mitre, sev, ip), urls in hits.items():
        alerts.append(dict(severity=sev, type=name, ip=ip, mitre=mitre,
            detail=f"{len(urls)} malicious requests. Example: {urls[0][:90]}",
            response="Use parameterized queries / output encoding, deploy WAF rule, block IP, validate input server-side."
                     if "SQL" in name or "XSS" in name else "Canonicalize paths, deny '..' sequences, run app with least privilege, block IP."))
    for ip, n in per_ip_404.items():
        if n >= SCAN_404_THRESHOLD or per_ip_scan[ip]:
            alerts.append(dict(severity="Medium", type="Web reconnaissance / scanner", ip=ip, mitre="T1595",
                detail=f"{n} x 404 responses; scanner user-agent hits: {per_ip_scan[ip]}.",
                response="Rate-limit and block IP, hide admin paths, remove exposed files (.env, .git, backups)."))
    return alerts, total

def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--auth"); ap.add_argument("--web"); ap.add_argument("--json")
    a = ap.parse_args()
    if not (a.auth or a.web): ap.error("provide --auth and/or --web")
    alerts, stats = [], {}
    if a.auth:
        r, n = analyze_auth(a.auth); alerts += r; stats["failed_ssh_logins"] = n
    if a.web:
        r, n = analyze_web(a.web); alerts += r; stats["web_requests"] = n
    order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
    alerts.sort(key=lambda x: order[x["severity"]])
    print("=" * 70); print(" SENTINEL LOG ANALYZER - INCIDENT REPORT"); print("=" * 70)
    print(" Stats:", stats, "| Alerts:", len(alerts), dict(Counter(x["severity"] for x in alerts)))
    for i, al in enumerate(alerts, 1):
        print(f"\n[{i}] [{al['severity'].upper()}] {al['type']}  (IP {al['ip']}, MITRE {al['mitre']})")
        print("    Finding :", al["detail"]); print("    Response:", al["response"])
    if a.json:
        json.dump({"stats": stats, "alerts": alerts}, open(a.json, "w"), indent=2)
        print("\nJSON report written to", a.json)
if __name__ == "__main__":
    main()
