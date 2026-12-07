# NetScope

NetScope is a Python command-line tool built around Nmap. Instead of leaving you with raw Nmap output, it parses scan results into structured data, checks for common network exposures and scan gaps, and exports clean JSON or HTML reports.

You can use NetScope in two ways:
- **Offline mode:** Parse, analyze, and report on an existing Nmap XML file (works on Windows without Nmap installed).
- **Live scan mode:** Run a controlled Nmap scan against an authorized IP address, hostname, or HTTP/HTTPS URL.

> **Authorized use only:** NetScope requires an explicit `--scope` for every live scan so targets cannot be scanned accidentally without declared authorization.

---

## What It Does

- **Parses Nmap XML (`parser.py`, `models.py`):** Extracts hosts, IPv4/IPv6/MAC addresses, hostnames, TCP/UDP port states, service details, OS matches, and scan metadata.
- **Runs Controlled Nmap Scans (`scanner.py`, `target_resolver.py`):**
  - Accepts IPv4, IPv6, bare hostnames, or `http://` / `https://` URLs.
  - Resolves DNS once, checks the target against your declared `--scope` (CIDR range or exact hostname), and pins the validated IP when calling Nmap.
  - If a hostname has multiple DNS addresses, asks you to pick one with `--resolved-ip`.
  - Uses a safe, fixed Nmap profile (`-sT -sV -n` with `-p 22,80,443,8000` by default) and never runs shell commands.
- **Analyzes Results (`analysis/`):** Runs deterministic, evidence-based checks for:
  - Open cleartext services (such as Telnet and FTP)
  - Network-reachable database services (MySQL, PostgreSQL, MSSQL, Oracle, MongoDB, Redis, Elasticsearch)
  - Remote administration services (SSH, RDP, VNC)
  - Unencrypted HTTP services
  - Filtered ports (recorded as visibility observations, not false vulnerabilities)
  - Missing service, version, or OS identification coverage gaps
- **Builds Reports (`reporting/`):** Prioritizes findings by severity and confidence, summarizes each host, documents scan visibility limits, and exports standalone HTML or JSON reports.
- **Keeps Outputs Organized:** Any relative output filename you pass to `--output`, `--analysis-output`, or `--report-output` is automatically saved inside `reports_generated/` (which is ignored by Git).

---

## Project Structure

```text
netscope/
├── main.py                # CLI entry point
├── scanner.py             # Nmap discovery, command building, and execution
├── target_resolver.py     # IP/hostname/URL normalization, DNS resolution, and scope checks
├── parser.py              # Nmap XML parser
├── models.py              # Core scan dataclasses
├── analysis/              # Rule-based security analysis engine
├── reporting/             # Prioritization, JSON/HTML report generators, output path handling
├── tests/                 # Pytest unit and integration tests
├── sample_scan.xml        # Sample Nmap XML file for testing without Nmap
└── requirements.txt       # Python dependencies
```

---

## Setup

1. Make sure you have **Python 3.10+** installed.
2. Install the test dependency (all core features use Python's standard library):

```bash
pip install -r requirements.txt
```

3. For live scanning (`--target`), install **Nmap** and make sure `nmap` is available on your system `PATH` (or pass `--nmap-path`). You do not need Nmap to parse XML files, run analysis, generate reports, or run the test suite.

---

## Usage Examples

### 1. Parse an Nmap XML file

```bash
python main.py --xml sample_scan.xml
```

Save the parsed scan data as JSON (`reports_generated/results.json`):

```bash
python main.py --xml sample_scan.xml --output results.json
```

### 2. Run security analysis

Print the security findings summary in the terminal:

```bash
python main.py --xml sample_scan.xml --analyze
```

Save the analysis output separately (`reports_generated/analysis.json`):

```bash
python main.py --xml sample_scan.xml --analyze --analysis-output analysis.json
```

### 3. Generate HTML or JSON reports

Generate a standalone HTML report (`reports_generated/report.html`):

```bash
python main.py --xml sample_scan.xml --analyze --report-output report.html --report-format html
```

Generate a full JSON report (`reports_generated/report.json`):

```bash
python main.py --xml sample_scan.xml --analyze --report-output report.json --report-format json
```

### 4. Run a live Nmap scan

Scan an IP address inside an authorized CIDR range:

```bash
python main.py --target 127.0.0.1 --scope 127.0.0.1/32 --analyze
```

Scan a hostname or URL using an exact hostname scope:

```bash
python main.py --target scanme.nmap.org --scope scanme.nmap.org --analyze
python main.py --target https://scanme.nmap.org/example/path --scope scanme.nmap.org --analyze --report-output report.html
```

Scan a hostname verified against a CIDR scope:

```bash
python main.py --target scanme.nmap.org --scope 45.33.32.156/32
```

If a hostname resolves to more than one IP address, pick one explicitly with `--resolved-ip`:

```bash
python main.py --target example.com --scope example.com --resolved-ip 203.0.113.10
```

---

## Common CLI Options

| Flag | Description |
|---|---|
| `--xml` | Path to an existing Nmap XML file (defaults to `sample_scan.xml` if `--target` is omitted) |
| `--target` | Single authorized IPv4/IPv6 address, hostname, or `http`/`https` URL to scan |
| `--scope` | Required for `--target`: authorized CIDR network or exact hostname |
| `--resolved-ip` | IP to use when a hostname resolves to multiple DNS addresses |
| `--ports` | Comma-separated ports or ranges to scan (default: `22,80,443,8000`) |
| `--timeout` | Scan timeout in seconds (default: `120`) |
| `--os-detect` | Enable Nmap OS detection (`-O`) during a live scan |
| `--nmap-path` | Explicit path to the `nmap` executable |
| `-o`, `--output` | Export parsed scan data as JSON |
| `--json` | Print parsed scan JSON to stdout |
| `--analyze` | Run the security analysis engine |
| `--analysis-output` | Export analysis findings as JSON |
| `--report-output` | Export a full security report (requires `--analyze`) |
| `--report-format` | `html` or `json` (guessed from file extension if omitted) |

---

## Running Tests

The test suite uses mocked DNS and mocked Nmap subprocess calls, so everything runs offline without Nmap installed:

```bash
pytest -v
```
