# NetScope

NetScope is a network security assessment platform built around Nmap. It can run either as a **local full-stack web application** (React + FastAPI) or directly from the **Python CLI**. Instead of leaving you with raw Nmap output, NetScope parses scan results into structured data, runs deterministic security checks, prioritizes findings, and exports standalone JSON and HTML reports.

You can use NetScope in two ways:
- **Offline mode:** Parse, analyze, and report on an existing Nmap XML file (works on Windows without Nmap installed).
- **Live scan mode:** Run a controlled Nmap scan against an authorized IP address, hostname, or HTTP/HTTPS URL.

> **Authorized use only:** NetScope requires an explicit `--scope` / `scope` for every live scan so targets cannot be scanned accidentally without declared authorization.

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
- **Keeps Outputs Organized:** Saved files go into `reports_generated/<target>/<YYYYMMDD_HHMMSS_IST>/` (ignored by Git) so scans of the same target stay grouped by time without overwriting older runs.

---

## Monorepo Structure

```text
netscope/
├── frontend/              # React + TypeScript + Vite + Material UI web dashboard
│   ├── src/
│   │   ├── components/    # Reusable UI components, layout, and execution cards
│   │   ├── hooks/         # Backend health polling hook
│   │   ├── layouts/       # Responsive sidebar + header shell
│   │   ├── pages/         # Dashboard, NewScan, Hosts, Findings, Reports, Settings
│   │   ├── routes/        # React Router routes
│   │   ├── services/      # Typed API client modules
│   │   ├── theme/         # Centralized MUI theme & severity colors
│   │   └── types/         # TypeScript API interfaces
│   └── package.json
├── backend/               # FastAPI adapter wrapping the existing NetScope engine
│   ├── api/routes/        # /api/health, /api/scans, /api/reports endpoints
│   ├── jobs/              # Thread-safe in-memory scan job manager & bounded worker pool
│   ├── schemas/           # Pydantic request/response schemas
│   ├── services/          # Scan, result, and report adapters
│   ├── tests/             # FastAPI TestClient API tests
│   ├── app.py             # FastAPI app entrypoint
│   └── config.py          # Local-only backend configuration
├── main.py                # CLI entry point
├── scanner.py             # Nmap discovery, command building, and execution
├── target_resolver.py     # IP/hostname/URL normalization, DNS resolution, and scope checks
├── parser.py              # Nmap XML parser
├── models.py              # Core scan dataclasses
├── analysis/              # Rule-based security analysis engine
├── reporting/             # Prioritization, JSON/HTML report generators, output path handling
├── tests/                 # Core engine and CLI pytest suite
├── sample_scan.xml        # Sample Nmap XML file for testing without Nmap
└── requirements.txt       # Python dependencies
```

---

## Architecture & Tech Stack

- **Frontend (`frontend/`):** React 18, TypeScript (strict), Vite, Material UI, React Router. Communicates with `/api/*` via a Vite dev proxy.
- **Backend (`backend/`):** Python, FastAPI, Uvicorn, Pydantic. Reuses `target_resolver.py`, `scanner.py`, `parser.py`, `analysis/`, and `reporting/` without duplicating scanning or analysis logic.
- **Core Engine (root):** Standard-library Python modules (`tzdata` on Windows for `Asia/Kolkata` timestamps).

---

## Setup & Running Locally

### Prerequisites

- **Python 3.10+**
- **Node.js 20+** and **npm** (for the web frontend)
- **Nmap** on `PATH` (optional; only needed for live scans — XML imports, analysis, reporting, and all automated tests work without Nmap)

### 1. Install Python dependencies

```bash
pip install -r requirements.txt
```

### 2. Run the Full-Stack Web Application

Open two terminals from the repository root:

**Terminal 1 — FastAPI backend (`http://127.0.0.1:8000`):**

```bash
python -m uvicorn backend.app:app --host 127.0.0.1 --port 8000
```

FastAPI interactive API documentation is available at `http://127.0.0.1:8000/docs`.

**Terminal 2 — React + Vite frontend (`http://127.0.0.1:5173`):**

```bash
cd frontend
npm install
npm run dev
```

Open `http://127.0.0.1:5173` in your browser. From the web UI you can:
1. Check backend and Nmap readiness in the header badge.
2. Start an authorized live scan or import an existing `.xml` Nmap file on **New Scan**.
3. Track real-time job status and stage (`queued` → `nmap_scanning` → `parsing_xml` → `analyzing_findings` → `generating_reports` → `completed`).
4. Inspect hosts, ports, services, and OS matches in **Hosts & Services**.
5. Filter evidence-backed findings in **Security Findings**.
6. View or download generated HTML/JSON reports in **Reports**.

### Limitations & Security Notes

- **Local-only defaults:** The backend binds to `127.0.0.1` by default (`CORS` restricted to `localhost:5173` / `127.0.0.1:5173`) and does not include user authentication. Do not expose it directly on untrusted networks.
- **In-memory job state:** Scan job status and results live in backend memory for the current session and clear on backend restart. Files saved in `reports_generated/` remain on disk and stay available in the **Reports** page.
- **Controlled Nmap profile:** Live scans enforce explicit `--scope` / `scope` validation, pin DNS once to the validated IP, and never execute `shell=True`.

---

## CLI Usage Examples

### 1. Parse an Nmap XML file

```bash
python main.py --xml sample_scan.xml
```

Save the parsed scan data as JSON (`reports_generated/sample-scan/<timestamp>_IST/scan-results.json`):

```bash
python main.py --xml sample_scan.xml --output
```

Or pass your own filename (saved inside the same run folder as `custom.json`):

```bash
python main.py --xml sample_scan.xml --output custom.json
```

### 2. Run security analysis

Print the security findings summary in the terminal:

```bash
python main.py --xml sample_scan.xml --analyze
```

Save the analysis output separately (`reports_generated/sample-scan/<timestamp>_IST/analysis-results.json`):

```bash
python main.py --xml sample_scan.xml --analyze --analysis-output
```

### 3. Generate HTML or JSON reports

Generate a standalone HTML report (`reports_generated/sample-scan/<timestamp>_IST/security-report.html`):

```bash
python main.py --xml sample_scan.xml --analyze --report-output
```

Generate a full JSON report (`reports_generated/sample-scan/<timestamp>_IST/security-report.json`):

```bash
python main.py --xml sample_scan.xml --analyze --report-output --report-format json
```

Save all three files together in one run folder:

```bash
python main.py --xml sample_scan.xml --output --analyze --analysis-output --report-output
```

### 4. Run a live Nmap scan

Scan an IP address inside an authorized CIDR range:

```bash
python main.py --target 127.0.0.1 --scope 127.0.0.1/32 --analyze
```

Scan a hostname or URL using an exact hostname scope:

```bash
python main.py --target scanme.nmap.org --scope scanme.nmap.org --analyze
python main.py --target https://scanme.nmap.org/example/path --scope scanme.nmap.org --analyze --report-output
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

## Output Folder Layout

Whenever you use `--output`, `--analysis-output`, or `--report-output` with a relative path (or no filename), NetScope creates one timestamped folder for that run inside `reports_generated/`:

```text
reports_generated/
├── 192-168-29-27/
│   └── 20261208_001845_IST/
│       ├── scan-results.json
│       ├── analysis-results.json
│       └── security-report.html
├── scanme-nmap-org/
│   └── 20261208_023010_IST/
│       ├── scan-results.json
│       ├── analysis-results.json
│       └── security-report.html
└── sample-scan/
    └── 20261208_031500_IST/
        └── security-report.json
```

- **Folder name:** Taken from the target IP, normalized hostname (ignoring URL paths/queries), or XML filename stem (`sample_scan.xml` becomes `sample-scan`).
- **Timestamp:** Uses `Asia/Kolkata` (`YYYYMMDD_HHMMSS_IST`). If two runs happen in the same second, `_2`, `_3`, etc. is appended automatically.
- **Custom and absolute paths:** Passing a relative filename like `--output custom.json` keeps that filename inside the run folder. Passing an absolute path (such as `/tmp/custom.json` or `C:\temp\custom.json`) writes to that exact location instead.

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
| `-o`, `--output` | Export parsed scan data as JSON (defaults to `scan-results.json` if no name is given) |
| `--json` | Print parsed scan JSON to stdout |
| `--analyze` | Run the security analysis engine |
| `--analysis-output` | Export analysis findings as JSON (defaults to `analysis-results.json` if no name is given) |
| `--report-output` | Export a full security report (requires `--analyze`; defaults to `security-report.html` or `security-report.json`) |
| `--report-format` | `html` or `json` (guessed from file extension if omitted) |

---

## Running Tests

The test suite uses mocked DNS and mocked Nmap subprocess calls, so everything runs offline without Nmap installed:

```bash
pytest -v
```
