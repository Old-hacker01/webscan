# WEBSCAN - Advanced Website Security Scanner

Version: 4.0.0  
Author: iamfaz0  
Platform: Linux, Termux (Python 3.9+)

WEBSCAN is a non-destructive web reconnaissance and security assessment tool for
authorized penetration testing, bug bounty scoping and defensive security reviews.
It combines DNS/WHOIS enumeration, TLS and HTTP security analysis, modern technology
fingerprinting, exposure checks, JavaScript secret hunting, subdomain discovery and
risk-scored reporting in a single Python script.

## Legal Disclaimer

> For authorized security testing only. You must have explicit written permission to test
> any system you scan. The authors are not responsible for misuse or damage caused by this
> tool. Passive and active checks in this tool generate HTTP, DNS and TCP traffic against
> the target.

## What Is New In v4.0

- New modular scan engine with thread-local HTTP sessions, retries, bounded response
  sizes and timeouts.
- Modern technology detection: Next.js, Nuxt, SvelteKit, Astro, Remix, React, Vue,
  Angular, Vite, Webpack, Tailwind, Laravel, Django, Rails, ASP.NET, Spring, Cloudflare,
  CloudFront, Akamai, Fastly, Vercel, Netlify, WordPress, Drupal, Shopify and more.
- HTTP security analysis: HSTS, CSP, clickjacking protection, X-Content-Type-Options,
  Referrer-Policy, Permissions-Policy, cookie flags, CORS reflection/misconfiguration,
  dangerous HTTP methods, HTTP-to-HTTPS redirect behaviour and server banner disclosure.
- TLS certificate inspection: protocol version, cipher, issuer, expiration warning,
  hostname match and chain trust validation.
- Exposure checks with soft-404 baseline comparison and content signatures:
  `.env` files, `.git` metadata, WordPress config backups, SQL dumps, backup archives,
  AWS/Docker/npm credentials, phpinfo, Apache server-status, Spring Boot Actuator,
  Swagger/OpenAPI documentation, Docker Compose/Dockerfile and directory listing.
- Admin/login panel discovery with soft-404 filtering and login-page validation.
- Modern JavaScript reconnaissance: AWS, Google, GitHub, GitLab, Slack, Stripe, Twilio,
  SendGrid, OpenAI, Anthropic, Mapbox, Firebase, JWT, Bearer tokens, database URLs,
  basic-auth URLs, generic high-entropy secrets, API endpoint discovery and source map
  exposure (including embedded `sourcesContent`).
- Subdomain enumeration from Certificate Transparency (crt.sh), AlienVault OTX,
  HackerTarget and DNS brute force with wildcard DNS filtering.
- Potential subdomain takeover detection for dangling CNAME records pointing to common
  cloud/SaaS providers.
- GraphQL introspection detection and WordPress user enumeration checks (REST API,
  author enumeration, readme.html version disclosure, XML-RPC).
- DNS security checks: SPF, DMARC and CAA record analysis.
- Port scanning through nmap XML output (`-sT`, no root required) with a pure-Python
  TCP connect fallback when nmap is missing or fails.
- Structured findings stored in SQLite with deduplication, severity, confidence,
  evidence, remediation and CWE identifiers.
- JSON and Markdown report export with executive summary, findings, technology stack,
  subdomains, JavaScript reconnaissance and reconnaissance metadata.
- Works without `python-nmap` and `jsbeautifier`; both are optional. `jsbeautifier` is
  used automatically if installed, and nmap is invoked as an external binary.

## Features

- CMS and technology stack fingerprinting
- JavaScript reconnaissance for secrets and API endpoints
- Subdomain enumeration and passive DNS collection
- Port scanning and service identification (nmap or socket fallback)
- Admin panel and login interface discovery
- Sensitive file and configuration exposure checks
- HTTP headers, cookies, CORS, TLS and redirect security checks
- DNS records (A, AAAA, CNAME, MX, NS, TXT, SOA, CAA) plus SPF/DMARC/CAA analysis
- Risk scoring from 0 to 100 with severity-based grading
- JSON and Markdown reports
- Scan history stored in SQLite

## Installation

### Linux / Kali / Debian

```bash
git clone https://github.com/iamfaz0/webscan.git
cd webscan

python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# Optional but recommended
sudo apt-get install nmap -y
```

If your Python environment already has the dependencies installed system-wide you can
run `python3 webscan.py` directly. If `pip` reports an externally managed environment
error (PEP 668), use the virtual environment commands above or install the packages
with your distribution package manager.

### Termux

```bash
pkg update && pkg upgrade -y
pkg install python nmap -y
pip install -r requirements.txt
python webscan.py
```

## Usage

```bash
# Quick scan (DEFAULT): recon, TLS, headers, exposure probes, admin discovery, ports
python3 webscan.py -u https://example.com

# Full scan: adds JavaScript recon, subdomains, Wayback, GraphQL and WordPress checks
python3 webscan.py -u https://example.com --full

# Passive recon only (no port scan, DNS brute force, file/admin probes)
python3 webscan.py -u https://example.com --passive

# Skip individual modules
python3 webscan.py -u https://example.com --full --skip-subdomains --skip-wayback
python3 webscan.py -u https://example.com --skip-ports
python3 webscan.py -u https://example.com --full --skip-js

# Custom ports, threads and timeout
python3 webscan.py -u https://example.com --ports 80,443,8080,8443 --threads 20 --timeout 8

# View scan history
python3 webscan.py --history

# Generate reports from a stored scan ID (JSON + Markdown by default)
python3 webscan.py --scan-id 1 --format both --output reports/target1

# JSON only
python3 webscan.py --scan-id 1 --format json

# Interactive mode
python3 webscan.py
```

URLs without a scheme are automatically normalized to HTTPS:
`python3 webscan.py -u example.com` is equivalent to `https://example.com`.

## Command Line Options

| Option | Description |
| --- | --- |
| `-u, --url URL` | Target URL to scan |
| `-f, --full` | Full assessment including JS recon, subdomain enumeration, Wayback and extra checks |
| `-s, --scan-id ID` | Generate a report for a stored scan ID |
| `--format {json,md,both}` | Report format for `--scan-id` (default: `both`) |
| `-o, --output PATH` | Output path or prefix for generated reports |
| `--passive` | Passive reconnaissance only; skips port scan, DNS brute force, exposure/admin/GraphQL/WordPress active checks |
| `--skip-ports` | Skip port scanning |
| `--skip-subdomains` | Skip subdomain enumeration in full mode |
| `--skip-wayback` | Skip Wayback Machine lookup in full mode |
| `--skip-js` | Skip JavaScript reconnaissance in full mode |
| `--ports PORTS` | Comma-separated TCP ports to scan |
| `--threads N` | Worker threads (default: 15) |
| `--timeout SECONDS` | HTTP timeout in seconds (default: 10) |
| `--no-color` | Disable colored output |
| `--version` | Show version |
| `--history` | Show recent scans |

## Example Output

```text
============================================================
 SCANNING: https://example.com
============================================================
[+] IP Address: 93.184.216.34
[+] HTTP Status: 200
[+] TLS: TLSv1.3 | cipher: TLS_AES_256_GCM_SHA384
[!] Risk Score: 23/100 - MEDIUM RISK
    [MEDIUM] Missing Content-Security-Policy (CSP) header
    [MEDIUM] Missing clickjacking protection
    [LOW] Missing X-Content-Type-Options header
[+] Report ID: 1 | Generate report: python webscan.py --scan-id 1
```

## Detection Coverage

- **Reconnaissance**: IP resolution, DNS records, WHOIS summary, reverse metadata,
  robots.txt, sitemap entries, Wayback Machine historical URLs.
- **Transport and HTTP**: TLS protocol/cipher/certificate checks, HSTS, CSP,
  clickjacking, MIME sniffing, referrer policy, permissions policy, cookie flags,
  CORS, HTTP methods, HTTPS redirect enforcement, server banner disclosure.
- **Technologies**: frontend frameworks, backend frameworks, web servers, CMS/site
  builders, CDNs/WAFs, cloud hosting, analytics, payment providers and captcha widgets.
- **Exposure**: `.env` variants, Git/SVN metadata, WordPress config backups, SQL dumps,
  ZIP backups, AWS/Docker/npm configuration, phpinfo, Apache server-status/server-info,
  Spring Boot Actuator, Swagger/OpenAPI, Docker Compose, Dockerfile, directory listings.
- **JavaScript**: hardcoded cloud/API/payment/AI tokens, JWT and bearer tokens,
  database URLs, credentials embedded in URLs, generic high-entropy secrets, API
  endpoints and exposed source maps.
- **Subdomains**: crt.sh, AlienVault OTX, HackerTarget, DNS brute force, wildcard DNS
  filtering and dangling CNAME takeover heuristics.
- **Platform checks**: GraphQL introspection, WordPress REST user enumeration, author
  enumeration, readme version disclosure, XML-RPC.

## Reports

Reports are stored in the current working directory as:

```text
scan_report_<scan_id>_<timestamp>.json
scan_report_<scan_id>_<timestamp>.md
```

Use `--output PATH` to choose a custom path/prefix. The JSON report contains all
findings, technologies, subdomains, JavaScript findings and reconnaissance metadata.
The Markdown report includes an executive summary, findings with evidence and
remediation, technology stack, subdomains, JavaScript summary and metadata.

## Requirements

Python packages (see `requirements.txt`):

- requests
- beautifulsoup4
- python-whois
- dnspython
- colorama
- tldextract
- urllib3

Optional:

- nmap binary (recommended; falls back to a pure-Python TCP connect scan)
- jsbeautifier (improves JavaScript readability before regex analysis)

## Project Structure

```text
webscan/
|-- webscan.py          # Main tool
|-- requirements.txt    # Python dependencies
|-- webscan.db          # SQLite database (created next to webscan.py)
`-- scan_report_*.json  # Generated reports
`-- scan_report_*.md
```

The database location can be overridden with the `WEBSCAN_DB` environment variable.
The database stores scans, findings, JS findings, subdomains, technologies and scan
metadata. Existing v3 databases are upgraded in place automatically.

## Notes and Limitations

- This tool performs non-destructive reconnaissance and signature-based checks only.
  It does not exploit vulnerabilities or verify exploitability; all findings should be
  manually validated before reporting.
- Soft-404 baselines are used to reduce false positives on SPA/catch-all servers.
- Subdomain brute force is intentionally conservative and respects wildcard DNS.
- Some checks require external services (crt.sh, AlienVault OTX, HackerTarget, Wayback
  Machine, WHOIS); unavailable services are skipped without aborting the scan.
- Only scan systems you own or have explicit written authorization to test.

## License

MIT License - Free for educational and authorized testing.

## Contact

- Author: iamfaz0
- GitHub: @iamfaz0
