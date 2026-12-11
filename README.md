# ReconX — Automated Web Reconnaissance Toolkit

**ReconX** is a modular, Python-based automated reconnaissance utility built for authorized penetration testing, blue-team asset auditing, and security assessments. It combines DNS enumeration, conservative TCP port connectivity checks, HTTP/HTTPS response inspection, security header evaluation, strict SSL/TLS certificate validation, and multi-format reporting in a clean Rich-powered CLI.

---

## Features

- **DNS Reconnaissance**: Queries `A`, `AAAA`, `MX`, `NS`, `TXT`, and `CNAME` records via `dnspython` and extracts resolved IP addresses with granular error handling (`NXDOMAIN`, timeouts, missing records).
- **Lightweight TCP Port Scanner**: Performs standard TCP `connect()` checks on common ports or user-specified ranges with configurable timeouts, concurrency caps, rate pacing, and service name identification.
- **HTTP/HTTPS Analyzer**: Inspects HTTP and HTTPS availability, status codes, redirect chains (scoped to the target domain/subdomains), response times, `Server` and `Content-Type` headers, and safe read-only HTTP methods (`GET`, `HEAD`, `OPTIONS`).
- **HTTP Security Header Analyzer**: Evaluates `Strict-Transport-Security`, `Content-Security-Policy`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`, and `Cross-Origin-Resource-Policy`, providing contextual explanations without labeling every missing header as a confirmed vulnerability.
- **SSL/TLS Certificate Analyzer**: Connects with strict certificate verification (`ssl.CERT_REQUIRED` + hostname checking) to inspect Subject, Issuer, validity dates, days remaining until expiration, SANs, TLS version, and cipher suite.
- **Multi-Format Reporting**: Exports structured findings to **JSON**, **HTML** (XSS-safe escaped template), and **TXT** reports.
- **Authorization & Safety Controls**: Validates target domain inputs, blocks localhost/private/restricted IP scanning, restricts redirects to target scope, and requires explicit operator authorization confirmation before scanning.

---

## Technology Stack

- **Python 3.11+** (tested on Python 3.13)
- **[Requests](https://pypi.org/project/requests/)** — HTTP/HTTPS client
- **[dnspython](https://pypi.org/project/dnspython/)** — DNS record resolution
- **[Rich](https://pypi.org/project/rich/)** — Terminal tables, progress bars, panels, and prompts
- **Standard Library (`socket`, `ssl`, `argparse`, `json`, `html`)** — TCP connectivity, TLS verification, CLI parsing, and report rendering
- **[Pytest](https://pypi.org/project/pytest/)** — Automated unit testing

---

## Architecture

```text
reconx/
│
├── reconx.py                    # CLI entrypoint, Rich UI, module orchestration
├── requirements.txt             # Pinned Python dependencies
├── README.md                    # Project documentation
├── LICENSE                      # MIT License
├── .gitignore                   # Git exclusion rules
│
├── modules/
│   ├── __init__.py              # Shared exceptions, config loader, target validation
│   ├── dns_lookup.py            # DNS record reconnaissance
│   ├── port_scanner.py          # Safe TCP port connectivity checks
│   ├── http_analyzer.py         # HTTP/HTTPS response & redirect analysis
│   ├── header_analyzer.py       # Security header evaluation
│   ├── ssl_checker.py           # Strict SSL/TLS certificate inspection
│   └── report_generator.py      # JSON, HTML, and TXT report builders
│
├── config/
│   └── settings.json            # Default timeouts, ports, and safety limits
│
├── reports/
│   └── .gitkeep                 # Output directory for generated reports
│
├── tests/
│   ├── test_dns.py              # Target validation & DNS lookup tests
│   ├── test_http.py             # HTTP analyzer & scope-safety tests
│   ├── test_headers.py          # Security header inspection tests
│   ├── test_reports.py          # JSON/HTML/TXT report tests
│   └── test_ports_and_ssl.py    # Port range, SSL parsing, & CLI tests
│
└── screenshots/
    └── .gitkeep                 # Directory for CLI screenshots
```

---

## Installation

### 1. Clone the Repository

```bash
git clone git@github.com:maharanajitendra1996/ReconX.git
cd ReconX
```

Or via HTTPS:

```bash
git clone https://github.com/maharanajitendra1996/ReconX.git
cd ReconX
```

### 2. Virtual Environment Setup

**Windows (PowerShell):**

```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
```

**Linux / macOS:**

```bash
python3 -m venv venv
source venv/bin/activate
```

### 3. Dependency Installation

```bash
pip install -r requirements.txt
```

---

## Usage Examples

Show CLI options and help:

```bash
python reconx.py --help
```

Run all reconnaissance modules against an authorized domain (prompts interactively for authorization confirmation):

```bash
python reconx.py -d example.com
python reconx.py -d example.com --all
```

Run individual modules:

```bash
python reconx.py -d example.com --dns
python reconx.py -d example.com --ports
python reconx.py -d example.com --http
python reconx.py -d example.com --headers
python reconx.py -d example.com --ssl
```

Scan a custom TCP port range (up to 1024 ports per scan):

```bash
python reconx.py -d example.com --ports --port-range 1-100
```

Generate a JSON, HTML, or TXT report in `reports/`:

```bash
python reconx.py -d example.com --all --output html
python reconx.py -d example.com --all --output json
python reconx.py -d example.com --all --output txt
```

For non-interactive authorized workflows, pass `--confirm-authorization` explicitly:

```bash
python reconx.py -d example.com --all --output html --confirm-authorization
```

---

## CLI Screenshots

Place terminal capture images in `screenshots/` and link them here:

- `screenshots/cli_banner_and_dns.png` *(Pending capture from your assessment environment)*
- `screenshots/cli_headers_and_ssl.png` *(Pending capture from your assessment environment)*

---

## Sample Report

When `--output txt` or `--output json` / `--output html` is specified, ReconX writes a timestamped report under `reports/`:

```text
========================================================================
ReconX v1.0.0 - Security Reconnaissance Report
========================================================================
Target Domain   : example.com
Scan Timestamp  : 2026-12-12T00:00:00+00:00
Modules Executed: dns, ports, http, headers, ssl

------------------------------------------------------------------------
1. DNS INFORMATION
------------------------------------------------------------------------
Status: completed
Resolved IPs: 93.184.216.34
  A     : 93.184.216.34
  NS    : a.iana-servers.net, b.iana-servers.net

------------------------------------------------------------------------
4. SECURITY HEADER FINDINGS
------------------------------------------------------------------------
Summary: 1 present, 6 missing
  * X-Content-Type-Options [PRESENT]
    Value         : nosniff
  * Strict-Transport-Security [MISSING]
    Value         : Not Set
Note: Missing headers are informational observations, not confirmed
vulnerabilities; applicability depends on application architecture.
```

---

## Testing Instructions

All unit tests use mocks and do not contact public targets:

```bash
pytest -v
```

---

## Limitations

- ReconX performs **non-intrusive, passive/lightweight connectivity checks** only; it does not perform vulnerability exploitation, brute-forcing, stealth/SYN scanning, or authenticated crawling.
- Port scanning is intentionally capped at `1024` ports per run with conservative concurrency (`max_workers <= 25`) and connection pacing to avoid disruptive network load.
- Localhost, `.local`, raw IP literals, and domains resolving to private/loopback/reserved IP ranges are blocked by design.
- Missing HTTP security headers are reported as informational observations whose relevance depends on the application architecture (e.g., browser-rendered app vs. backend JSON API).

---

## Responsible Disclosure & Authorization Disclaimer

**ReconX is intended solely for authorized security testing, educational research, and defensive auditing.**

- You must own the target domain or possess explicit, documented permission from the asset owner before running any scan.
- Unauthorized scanning of networks or web applications may violate applicable laws and service agreements.
- The authors and contributors assume no liability for misuse or damage caused by unauthorized operation of this tool.

---

## License

This project is licensed under the **MIT License** — see [LICENSE](LICENSE) for details.
