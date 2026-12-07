"""Generates SYNTHETIC log files for demo/testing. No real systems or users involved.
IPs use RFC 5737 documentation ranges (203.0.113.0/24, 198.51.100.0/24, 192.0.2.0/24)."""
import random
random.seed(7)
MON = "Dec"

def ts(day, h, m, s):
    return f"{MON} {day:>2} {h:02d}:{m:02d}:{s:02d}"

auth = []
# 1) Normal activity
for i in range(40):
    u = random.choice(["alice", "bob", "deploy"])
    ip = random.choice(["192.0.2.10", "192.0.2.11", "192.0.2.25"])
    auth.append((3, random.randint(8, 18), random.randint(0, 59), random.randint(0, 59),
        f"sshd[{random.randint(1000,9999)}]: Accepted publickey for {u} from {ip} port {random.randint(40000,60000)} ssh2"))
# 2) SSH brute force from one IP (root + common names)
for i in range(46):
    u = random.choice(["root", "admin", "ubuntu", "test", "oracle", "user"])
    auth.append((3, 2, 14 + i // 20, (i * 3) % 60,
        f"sshd[{random.randint(1000,9999)}]: Failed password for {'invalid user ' if u!='root' else ''}{u} from 203.0.113.45 port {random.randint(40000,60000)} ssh2"))
# 3) Brute force then SUCCESS (possible compromise)
for i in range(9):
    auth.append((4, 3, 40, i * 5, f"sshd[{random.randint(1000,9999)}]: Failed password for deploy from 198.51.100.77 port {random.randint(40000,60000)} ssh2"))
auth.append((4, 3, 41, 2, "sshd[4411]: Accepted password for deploy from 198.51.100.77 port 52311 ssh2"))
# 4) Low-and-slow noise (below threshold)
for i in range(3):
    auth.append((5, 11, i * 10, 5, f"sshd[{random.randint(1000,9999)}]: Failed password for bob from 192.0.2.99 port {random.randint(40000,60000)} ssh2"))
# 5) Privilege escalation signal
auth.append((5, 4, 12, 9, "sudo:    www-data : user NOT in sudoers ; TTY=pts/0 ; PWD=/var/www ; USER=root ; COMMAND=/bin/bash"))
auth.sort(key=lambda x: (x[0], x[1], x[2], x[3]))
with open("sample_logs/auth.log", "w") as f:
    for d, h, m, s, msg in auth:
        f.write(f"{ts(d,h,m,s)} srv01 {msg}\n")

def web(ip, d, h, m, s, method, path, status, size, ua):
    return f'{ip} - - [0{d}/Dec/2026:{h:02d}:{m:02d}:{s:02d} +0000] "{method} {path} HTTP/1.1" {status} {size} "-" "{ua}"'

BROWSER = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0 Safari/537.36"
lines = []
for i in range(120):
    lines.append(web(random.choice(["192.0.2.10", "192.0.2.11", "192.0.2.25"]), 3, random.randint(8, 20), random.randint(0, 59),
        random.randint(0, 59), "GET", random.choice(["/", "/index.html", "/products", "/about", "/css/site.css"]), 200, random.randint(500, 9000), BROWSER))
sqli = ["/products?id=1' OR '1'='1", "/products?id=1 UNION SELECT username,password FROM users--", "/login?user=admin'--", "/search?q=1;DROP TABLE users"]
for i, p in enumerate(sqli * 3):
    lines.append(web("203.0.113.88", 4, 1, 5 + i, 10, "GET", p.replace(" ", "%20"), 403 if i % 2 else 500, 312, "python-requests/2.31"))
xss = ["/search?q=<script>alert(1)</script>", "/comment?text=<img src=x onerror=alert(1)>", "/search?q=%3Cscript%3Edocument.cookie%3C/script%3E"]
for i, p in enumerate(xss * 2):
    lines.append(web("203.0.113.90", 4, 2, 10 + i, 3, "GET", p.replace(" ", "%20"), 200, 640, BROWSER))
trav = ["/download?file=../../../../etc/passwd", "/static/..%2f..%2f..%2fetc/shadow", "/view?page=....//....//windows/win.ini"]
for i, p in enumerate(trav * 2):
    lines.append(web("198.51.100.23", 4, 3, 20 + i, 1, "GET", p, 404, 210, "curl/8.4.0"))
for i, p in enumerate(["/admin", "/wp-login.php", "/.env", "/.git/config", "/phpmyadmin/", "/backup.zip", "/config.php", "/server-status", "/api/v1/users", "/administrator"]*3):
    lines.append(web("198.51.100.150", 4, 5, i % 60, i, "GET", p, 404, 196, "Nikto/2.5.0" if i % 2 else "Mozilla/5.0 (compatible; Nmap Scripting Engine)"))
random.shuffle(lines)
lines.sort(key=lambda l: l.split("[")[1].split(" ")[0])
with open("sample_logs/web_access.log", "w") as f:
    f.write("\n".join(lines) + "\n")
print("auth.log:", len(auth), "lines | web_access.log:", len(lines), "lines")
