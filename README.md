# Custom WAF — Web Application Firewall

A lightweight reverse-proxy WAF written in Python from scratch, built as part of an academic cybersecurity project. It intercepts HTTP traffic, inspects requests for malicious payloads (SQLi, XSS), blocks detected attacks, and logs every incident.

---

## Table of Contents

- [How It Works](#how-it-works)
- [Project Structure](#project-structure)
- [Requirements](#requirements)
- [Quick Start](#quick-start)
- [Configuration](#configuration)
- [Detection Rules](#detection-rules)
- [Logging](#logging)
- [Testing](#testing)
- [Limitations](#limitations)

---

## How It Works

```
Browser ──► Custom WAF (port 8090) ──► DVWA Backend (port 8081)
```

1. The client sends an HTTP request to the WAF on port **8090**.
2. The WAF extracts the **URI**, **HTTP headers**, and **POST body**.
3. **Whitelisted paths** (CSS, images, login page) are forwarded immediately without inspection.
4. The URI is **URL-decoded** before inspection to prevent encoding-based bypasses (`%27` → `'`).
5. Each component is matched against all regex signatures defined in `rules.py`.
6. **If a match is found:**
   - The request is dropped.
   - A `403 Forbidden` HTML page is returned to the client.
   - The incident is written to `waf.log`.
7. **If no match is found:**
   - The request is forwarded to the backend on port **8081** using a persistent `requests.Session`.
   - The backend response is relayed back to the client with hop-by-hop headers stripped.

---

## Project Structure

```
custom-waf/
├── waf.py       # Core reverse proxy and WAF logic
├── rules.py     # SQLi and XSS detection signatures
├── logger.py    # Incident logging
└── waf.log      # Generated at runtime — one entry per blocked request
```

---

## Requirements

- Python 3.8+
- `requests` library

Install the dependency:

```bash
pip install requests
```

You also need a backend to protect. Start DVWA with Docker:

```bash
docker run -d -p 8081:80 --name dvwa vulnerables/web-dvwa
```

Then go to `http://localhost:8081/setup.php` and click **"Create / Reset Database"** before using DVWA.

---

## Quick Start

```bash
cd custom-waf
python waf.py
```

Expected output:
```
[*] Custom WAF listening on port 8090...
```

Open your browser at `http://localhost:8090`. All traffic now passes through the WAF before reaching DVWA.

> Never access port 8081 directly during testing — that bypasses the WAF entirely.

---

## Configuration

All configuration is at the top of `waf.py`.

### Backend URL

```python
BACKEND = "http://localhost:8081"
```

Change this if your backend runs on a different host or port.

### WAF Port

```python
server = HTTPServer(("0.0.0.0", 8090), WAFHandler)
```

Change `8090` to any available port.

### Whitelisted Paths

Paths listed here are forwarded without inspection:

```python
WHITELIST_PATHS = ["/login.php", "/dvwa/css/", "/dvwa/images/", "/favicon.ico"]
```

Add any path that should always pass through without being checked.

---

## Detection Rules

Rules are defined in `rules.py` as Python regular expressions. The WAF inspects three parts of every request: the **URI**, the **HTTP headers**, and the **POST body**.

### SQL Injection Signatures

| Pattern | Catches |
|---------|---------|
| `(?i)(\bor\b\s+\d+=\d+)` | `OR 1=1` style conditions |
| `(?i)union(\s|/\*.*?\*/)+select` | `UNION SELECT` including comment obfuscation (`UNION/**/SELECT`) |
| `(?i)'\s*or\s*'` | `' OR '` quote injection |
| `(?i)--\s*$` | SQL line comment `--` |
| `(?i);\s*drop\s+table` | `DROP TABLE` destructive queries |
| `(?i)'\s*;\s*` | Statement terminator `';` |
| `(?i)'\s*=\s*'` | Always-true condition `'='` |
| `(?i)select\s+.*\s+from\s+` | Generic `SELECT ... FROM` queries |
| `(?i)insert\s+into\s+` | `INSERT INTO` data injection |
| `(?i)delete\s+from\s+` | `DELETE FROM` destructive queries |
| `(?i)update\s+\w+\s+set\s+` | `UPDATE ... SET` data tampering |
| `(?i)sleep\s*\(\s*\d+\s*\)` | `sleep()` — time-based blind SQLi |
| `(?i)benchmark\s*\(` | `benchmark()` — time-based blind SQLi (MySQL) |
| `(?i)waitfor\s+delay` | `WAITFOR DELAY` — time-based blind SQLi (MSSQL) |
| `(?i)(\bxp_cmdshell\b)` | `xp_cmdshell` — remote code execution (MSSQL) |
| `(?i)information_schema` | Schema enumeration |
| `(?i)load_file\s*\(` | `LOAD_FILE()` — server-side file read |
| `(?i)into\s+(out\|dump)file` | `INTO OUTFILE` / `DUMPFILE` — server-side file write |

### XSS Signatures

| Pattern | Catches |
|---------|---------|
| `(?i)<script.*?>` | `<script>` tags |
| `(?i)javascript\s*:` | `javascript:` URI scheme |
| `(?i)<[^>]+\son\w+\s*=` | Inline event handlers (`onerror=`, `onload=`, etc.) |
| `(?i)<iframe.*?>` | `<iframe>` injection |
| `(?i)<img[^>]+src\s*=\s*['\"]?javascript` | `<img src=javascript:>` |
| `(?i)<svg.*?onload` | `<svg onload=>` — SVG-based XSS |
| `(?i)document\s*\.\s*cookie` | Cookie theft via JavaScript |
| `(?i)document\s*\.\s*write\s*\(` | DOM manipulation via `document.write()` |
| `(?i)eval\s*\(` | `eval()` — arbitrary JS execution |
| `(?i)<object.*?>` | `<object>` tag injection |
| `(?i)<embed.*?>` | `<embed>` tag injection |
| `(?i)vbscript\s*:` | `vbscript:` URI scheme (IE-based XSS) |

### Path Traversal Signatures

| Pattern | Catches |
|---------|---------|
| `(\.\./){2,}` | `../../` directory traversal |
| `(?i)%2e%2e[%2f\|/]` | URL-encoded `../` (`%2e%2e%2f`) |
| `(?i)/etc/passwd` | Linux password file access |
| `(?i)/etc/shadow` | Linux shadow file access |
| `(?i)c:\\windows\\` | Windows system path traversal |
| `(?i)boot\.ini` | Windows boot config access |

### Command Injection Signatures

| Pattern | Catches |
|---------|---------|
| `(?i);\s*(ls\|cat\|whoami\|id\|uname\|pwd\|wget\|curl)\b` | `;command` chaining |
| `(?i)\|\s*(ls\|cat\|whoami\|id\|uname\|pwd\|wget\|curl)\b` | `\|command` piping |
| `` (?i)`[^`]+` `` | Backtick command execution |
| `(?i)\$\([^)]+\)` | `$(command)` subshell execution |

### Adding Custom Rules

Open `rules.py` and append your pattern to the relevant list:

```python
SQLI_PATTERNS = [
    # existing rules...
    r"(?i)char\s*\(",          # CHAR() encoding bypass
]

XSS_PATTERNS = [
    # existing rules...
    r"(?i)alert\s*\(",         # alert() calls
]

TRAVERSAL_PATTERNS = [
    # existing rules...
    r"(?i)/proc/self/environ", # Linux process environment
]

CMDI_PATTERNS = [
    # existing rules...
    r"(?i);\s*nc\s+",          # netcat reverse shell
]
```

Restart `waf.py` after editing for changes to take effect.

---

## Logging

Every blocked request is appended to `waf.log` in the same directory.

### Log Format

```
[TIMESTAMP] IP: <attacker_ip> | Rule: <triggered_regex> | Payload: <malicious_input>
```

### Example Entries

```
[2026-04-27 18:11:16] IP: 127.0.0.1 | Rule: (?i)'\s*or\s*' | Payload: /vulnerabilities/sqli/?id=' OR '1'='1&Submit=Submit
[2026-04-27 18:11:29] IP: 127.0.0.1 | Rule: (?i)<script.*?> | Payload: /vulnerabilities/xss_r/?name=<script>alert('XSS')</script>
```

| Field | Description |
|-------|-------------|
| `TIMESTAMP` | Date and time of the blocked request |
| `IP` | Source IP address of the attacker |
| `Rule` | The regex pattern that triggered the block |
| `Payload` | The exact malicious input that was detected |

---

## Testing

Set DVWA security level to **Low** via the Security menu, then test the following payloads through each port.

### SQL Injection

Go to `/vulnerabilities/sqli/` and submit:
```
' OR '1'='1
```

### XSS (Reflected)

Go to `/vulnerabilities/xss_r/` and submit:
```html
<script>alert('XSS')</script>
```

### Expected Results

| Port | Result |
|------|--------|
| `8081` (direct) | Attack succeeds — no protection |
| `8090` (WAF) | `Access Denied` — request blocked, entry written to `waf.log` |

### Verify the Logs

```bash
cat waf.log
```

---

## Limitations

| Limitation | Description |
|------------|-------------|
| **Single-threaded** | `http.server` processes one request at a time — not suitable for production |
| **Regex-based only** | Cannot detect obfuscated or encoded attacks that bypass the signatures |
| **No HTTPS** | Operates over plain HTTP only |
| **No response inspection** | Only incoming requests are inspected; backend responses are not analysed |
| **No header sanitisation** | Sensitive response headers (e.g. server version) are not stripped |
| **No rate limiting** | No protection against brute-force or DDoS attacks |
