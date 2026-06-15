# CMS Security Scanner

A minimal Python-based security scanner for CMS platforms that detects common vulnerabilities. Includes both CLI and web UI.

## Features

✓ **SQL Injection Detection** - Tests endpoints for SQL injection vulnerabilities  
✓ **XSS (Cross-Site Scripting)** - Detects reflected and stored XSS vulnerabilities  
✓ **Weak Password Policies** - Checks authentication weaknesses  
✓ **Misconfiguration Detection** - Scans for exposed sensitive files  
✓ **File Upload Vulnerabilities** - Tests unrestricted file upload endpoints  
✓ **Open Ports Scanning** - Detects exposed services (SSH, MySQL, MongoDB, Redis, etc.)  
✓ **Outdated Version Detection** - Identifies CMS and framework versions  
✓ **Plugin/Theme Directory Exposure** - Finds accessible plugin directories  
✓ **Security Headers Check** - Verifies presence of security headers  
✓ **Directory Traversal** - Tests for path traversal vulnerabilities  

## Installation

```bash
pip install -r requirements.txt
```

## Usage

### Web UI (Minimal Flask Interface)
```bash
# Install dependencies
pip install -r requirements.txt

# Run the web app
python app.py
```
Then open your browser and navigate to: **http://localhost:5000**

### CLI Mode

**Interactive:**
```bash
python run.py
```

**Command Line:**
```bash
python run.py http://example.com
python cms_scanner.py https://target.com
```

## Output

The scanner generates:
- **Console Report** - Formatted vulnerability list with risk levels and suggestions
- **JSON Report** - `scan_report.json` for automated processing

## Risk Levels

- 🔴 **CRITICAL** - Immediate exploitation possible, complete system compromise
- 🟠 **HIGH** - Likely exploitable, significant data/system compromise
- 🟡 **MEDIUM** - May be exploitable, limited impact
- 🟢 **LOW** - Difficult to exploit, minor impact
- 🔵 **INFO** - Informational finding, no direct security impact

## Example Output

```
============================================================
CMS Security Scanner - http://example.com
============================================================

Scanning for vulnerabilities...

============================================================
SCAN RESULTS - 5 Issue(s) Found
============================================================

Risk Summary:
  CRITICAL: 1
  HIGH: 2
  MEDIUM: 2

============================================================
DETAILED FINDINGS
============================================================

1. [CRITICAL] Misconfiguration - Sensitive File Exposure
   file: /.env
   status: 200
   suggestion: Remove or restrict access to sensitive files. Use .htaccess or firewall rules.

2. [HIGH] Missing Security Headers
   headers: Strict-Transport-Security, Content-Security-Policy
   suggestion: Add missing headers: Strict-Transport-Security, Content-Security-Policy
...
```

## Notes

- Scanner uses reasonable timeouts (5 seconds per request)
- Does NOT perform destructive testing
- Respects rate limiting
- Requires network access to target
- For localhost testing, ensure services are running

## Disclaimer

Use only on systems you own or have explicit permission to test. Unauthorized security testing is illegal.
