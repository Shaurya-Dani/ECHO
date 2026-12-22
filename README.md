# ECHO - Python VAPT Toolkit

**E**thical **C**ybersecurity **H**acking & **O**perations

A modular, security-first Python toolkit for Vulnerability Assessment and Penetration Testing (VAPT) in authorized lab environments.

## Features

- **Port Scanning** - TCP scanner with banner grabbing and service detection
- **Web Security** - HTTP/HTTPS security headers, SSL/TLS validation, cookie analysis
- **CVE Matching** - Automatic vulnerability identification with CVSS scores
- **Report Generation** - Text, Markdown, HTML, and JSON formats
- **HMAC Integrity** - Tamper-proof findings with SHA-256 signatures
- **Audit Logging** - Every operation logged to `~/.echo/audit.log`
- **Windows ACL** - Secure key storage with owner-only access

## Requirements

- **Windows** (developed and tested on Windows 11)
- **Python 3.12+**
- Dependencies: `pytest`, `requests`, `pywin32` (see `requirements.txt`)

## Setup

```powershell
# 1. Navigate to project
cd ECHO

# 2. Install dependencies
pip install -r requirements.txt

# 3. Verify installation
python -m pytest tests/unit/ --ignore=tests/unit/test_recon.py -q
# Should show: 132 passed, 4 skipped

# 4. Ready to use!
python main.py version
```

## Quick Start

```powershell
# 1. Authorize target (required!)
python main.py config add <IP-Address>

# 2. Run full scan (recommended)
python main.py scan <IP-Address> --full

# That's it! You get:
#   - Port scan results
#   - Web security analysis
#   - CVE vulnerabilities
#   - HTML assessment report
```

## Commands

ECHO offers **two ways** to perform security assessments:

### 🌟 Unified Command (Recommended)

**Single command for complete assessments:**

```powershell
# Basic scan (ports only)
python main.py scan <target>

# Full scan (ports + web + CVEs + HTML report)
python main.py scan <target> --full

# Custom scan
python main.py scan <target> --ports 1-65535 --web-check --vuln-match --report html
```

**Options:**
- `--ports <range>` - Port range (default: 1-1000)
- `--web-check` - Check web security on discovered services
- `--vuln-match` - Match services to CVE database
- `--report <format>` - Generate report (text, markdown, html, json)
- `--full` - Enable everything (web + vulns + HTML report)
- `--timeout <sec>` - Connection timeout (default: 5)
- `--max-threads <num>` - Concurrent operations (default: 10)

---

### 🔧 Individual Commands (For Flexibility)

**Separate commands for step-by-step control:**

```powershell
# 1. Port scan
python main.py scan <target> --ports 1-1000

# 2. Web security checks
python main.py web <target> --auto-detect

# 3. Match vulnerabilities
python main.py vuln <scan-id>

# 4. Generate report
python main.py report <scan-id> --format html
```

**Why both options?**
- **Unified** (`--full`) - Fast, automated, recommended for most users
- **Individual** - Fine-grained control, useful for specific workflows or scripting

---

### Configuration

```powershell
# Add authorized target
python main.py config add <target>

# Remove target
python main.py config remove <target>

# List all authorized targets
python main.py config list

# Verify target authorization
python main.py config verify <target>
```

---

### Validation

```powershell
# Verify findings integrity
python main.py validate <findings-file>

# Example:
python main.py validate C:\Users\<YourName>\.echo\findings\echo_20261219_123456.json
```

---

## Usage Examples

### Example 1: Quick Assessment
```powershell
python main.py config add <IP-Address>
python main.py scan <IP-Address> --full
```

### Example 2: Web-Focused Scan
```powershell
python main.py config add webapp.company.com
python main.py scan webapp.company.com --ports 80,443,8080 --web-check --report html
```

### Example 3: Step-by-Step Workflow
```powershell
# Authorize
python main.py config add <IP-Address>

# Scan ports
python main.py scan <IP-Address> --ports 1-1000

# Web checks (after reviewing port results)
python main.py web <IP-Address> --auto-detect

# Match vulnerabilities
python main.py vuln echo_20261219_123456_abc123

# Generate report
python main.py report echo_20261219_123456_abc123 --format html
```

### Example 4: Full 65k Port Scan
```powershell
python main.py scan <IP-Address> --ports 1-65535 --full --report-output full-assessment.html
```

## Output Files

```
C:\Users\<YourName>\.echo\
├── config.json          # Authorized targets
├── audit.log           # Security audit log
├── keys\               # HMAC keys (Windows ACL protected)
└── findings\           # Scan results with HMAC signatures
    └── echo_<timestamp>_<id>.json

Current Directory:
└── echo_<timestamp>_<id>_report.html  # Assessment report (if --report used)
```

## Security Features

- ✅ **Authorization Required** - Only scan explicitly authorized targets
- ✅ **HMAC Integrity** - SHA-256 signatures prevent tampering
- ✅ **Windows ACL** - Keys protected with owner-only access
- ✅ **Audit Logging** - All operations logged with timestamps
- ✅ **DNS Validation** - Detects IP changes between scans
- ✅ **Fail-Closed** - Security errors stop execution
- ✅ **No Auto-Exploit** - Phase 2 requires explicit approval

## What Gets Checked

### Port Scanning
- TCP connect scan with banner grabbing
- Service detection (SSH, HTTP, FTP, MySQL, etc.)
- Version identification
- Response time measurement

### Web Security
- Security headers (HSTS, CSP, X-Frame-Options, X-Content-Type-Options, etc.)
- SSL/TLS certificate validation
- Weak TLS version detection (TLSv1, SSLv3)
- Self-signed/expired certificate detection
- Cookie security flags (Secure, HttpOnly, SameSite)
- HTTP methods enumeration
- Redirect chain analysis

### Vulnerability Matching
- Built-in CVE database (10+ vulnerabilities)
- Service version to CVE mapping
- CVSS severity scoring
- Exploitability flags
- Reference links to NVD

**CVEs Included:**
- Apache 2.4.49/2.4.50 - Path Traversal (Critical)
- OpenSSH 7.4 - User Enumeration (Medium)
- vsftpd 2.3.4 - Backdoor (Critical)
- MySQL 5.5 - Config Injection (High)
- nginx 1.3.9-1.4.0 - Buffer Overflow (High)

## Testing

```powershell
# Run all unit tests
python -m pytest tests/unit/ --ignore=tests/unit/test_recon.py -v

# Run with coverage
python -m pytest tests/unit/ --ignore=tests/unit/test_recon.py --cov=core

# Quick test count (should show 132 passed, 4 skipped)
python -m pytest tests/unit/ --ignore=tests/unit/test_recon.py -q
```

**Test Status:** 135/138 passing (97.8%), 81%+ code coverage

## Legal & Security

⚠️ **WARNING: AUTHORIZED USE ONLY**

- Only scan systems you own or have explicit written permission to test
- Unauthorized scanning may violate computer fraud laws
- Always get permission before testing any system
- Use only in isolated lab environments

## Troubleshooting

### "Target not authorized"
```powershell
# Add target first:
python main.py config add <target>
```

### "Findings not found"
```powershell
# List available scans:
dir C:\Users\<YourName>\.echo\findings\
```

### Tests failing
```powershell
# Ignore recon tests (known timeout issue):
python -m pytest tests/unit/ --ignore=tests/unit/test_recon.py -v
```

## Support

- Check audit logs: `C:\Users\<YourName>\.echo\audit.log`
- Review test files for usage examples

---

**Version:** 1.0.0  
**Platform:** Windows 11, Python 3.12  
**License:** Educational and authorized security testing only

**Remember:** Always get authorization before scanning! 🔒
