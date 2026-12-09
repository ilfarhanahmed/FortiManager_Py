# FortiGuard License and Database Status

A read-only Python tool for collecting FortiGuard license and database status from FortiGates managed by FortiManager, across all ADOMs accessible to the API administrator. Authentication uses an API key only; no username/password login, session ID or logout is required.

## Postman Collection

The corresponding FortiManager API Postman collection is available here:
[View FortiManager Postman Collection](https://www.postman.com/ilfarhanahmed/workspace/fortimanager-public/collection/30322334-4fb4664e-83de-4c02-800c-6e04b89e2e0c)

## 1. Requirements

- Python 3.9 or later and pip.
- HTTPS connectivity to FortiManager.
- A valid FortiManager API key with permissions to read device inventory and execute proxy API queries across the relevant ADOMs.
- Managed FortiGates reachable through FortiManager.

## 2. Project structure

```text
fortiguard_python/
├── fortiguard_monitor.py   # Main script: discovery, collection and reporting
├── pdf_report.py          # PDF generation module
├── config.ini             # FMG connection and report settings
├── requirements.txt       # Python dependencies
├── README.md
├── .gitignore
└── reports/               # Created automatically
```

## 3. Installation

Extract the package and open a terminal in the directory containing `fortiguard_monitor.py`.

### Windows (PowerShell)

```powershell
python --version
python -m pip install -r requirements.txt
```

### Linux / macOS

```bash
python3 --version
python3 -m pip install -r requirements.txt
```

The dependencies are `requests` (2.31 or later, below 3) and `reportlab` (4.x). No web server, browser automation or SMTP configuration is required.

## 4. Configure FortiManager

Edit `config.ini`:

```ini
[fortimanager]
host = https://FMG-IP-OR-FQDN
api_key = REPLACE_WITH_API_KEY
verify_tls = true
ca_bundle =
request_timeout = 180
batch_size = 25

[report]
output_dir = reports
expiry_warning_days = 30
pdf_enabled = true
```

| Setting | Description |
| --- | --- |
| `host` | FortiManager HTTPS address. Replace the placeholder with the actual IP or FQDN. |
| `api_key` | FortiManager administrator API key, sent as a Bearer token. |
| `verify_tls` | Verify the HTTPS server certificate. Keep enabled for production. |
| `ca_bundle` | Optional path to a trusted CA certificate bundle in PEM format. Relative paths resolve against the configuration file directory. |
| `request_timeout` | HTTP request timeout in seconds. |
| `batch_size` | Number of FortiGates per proxy request. Reduce for slow or large deployments. |
| `output_dir` | Base report directory, relative to the configuration file unless absolute. |
| `expiry_warning_days` | Number of days before expiry to highlight a license warning. |
| `pdf_enabled` | Set to `false` to generate only HTML and CSV reports. |

Ensure the API administrator has JSON API access and appropriate ADOM/device permissions. If trusted hosts are configured, allow the IP of the machine running the script. Keep `config.ini` private and out of version control. For private or self-signed certificates, configure a trusted CA bundle; disabling verification is suitable only for controlled lab testing.

## 5. Run the tool

### Windows (PowerShell)

```powershell
python fortiguard_monitor.py
```

### Linux / macOS

```bash
python3 fortiguard_monitor.py
```

To use another configuration file:

```powershell
python fortiguard_monitor.py --config path/to/config.ini
```

On Linux / macOS, use `python3` instead of `python`.

By default, the script reads `config.ini` from the script directory. It prints progress during inventory retrieval and batch queries, followed by the report output path.

## 6. View the reports

| File | Contents |
| --- | --- |
| `fortiguard_dashboard.html` | Interactive fleet dashboard with summary counters, search, filters, sorting and filtered CSV export. Open directly in a browser. |
| `fortiguard_report.pdf` | Printable A3 landscape report with fleet summary, attention items, device query status, detailed database records, repeated table headers and page numbers. |
| `fortiguard_databases.csv` | Full database and license records, suitable for analysis in Excel or other tools. |
| `fortiguard_devices.csv` | Device inventory and query outcomes, including failed or missing responses. |

The PDF and CSV files contain the full collected dataset, not the current interactive HTML filter selection. The PDF is optional; the other three reports are generated for every completed collection run.

## 7. How it works

1. Read the FMG address and API key from the configuration file.
2. Retrieve the device inventory using `/dvmdb/device` with `verbose: 1`.
3. Identify FortiGate inventory entries with `os_type = fos` and construct `device/<name>` targets.
4. Query devices in configurable batches using `sys/proxy/json`, forwarding GET requests to `/api/v2/monitor/license/status?vdom=root`.
5. Include only entries whose `type` is `downloaded_fds_object`.
6. Calculate license expiry warnings, process update status and reconcile returned devices against inventory.
7. Generate HTML, CSV and optional PDF reports from the collected data.

Database records include device, ADOM (when available), serial number, FortiOS version, database name, entitlement, installed version, license status, expiry date, remaining days, last update, last attempt, update method and update result.

## 9. Limitations and security

- ADOM information depends on the inventory response. The tool queries the root VDOM, not every VDOM separately.
- Update failure classification is heuristic, based on returned status strings. A successful query does not establish that every database is current or licensed.
- Reports contain potentially sensitive infrastructure and license information; restrict access to the report directory.
