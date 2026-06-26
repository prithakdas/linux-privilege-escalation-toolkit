# Linux Privilege Escalation Toolkit

**Version:** 2.0

**Developed by:** Prithak Das

**Language:** Python

**Platform:** Kali Linux / Linux

A modular Python-based Linux privilege escalation enumeration toolkit designed for educational purposes, Capture The Flag (CTF) competitions, and authorized security assessments. Intended for authorized penetration testing and CTF use only.

---

## Features

| Module | What it checks |
|---|---|
| **System Info** | User, UID/EUID, hostname, kernel, arch, groups, shell |
| **SUID Scan** | SUID binaries matched against an expanded GTFOBins database (80+ entries) |
| **Sudo Scan** | NOPASSWD entries, full sudo, dangerous NOPASSWD binaries |
| **Permission Scan** | Writable sensitive files (`/etc/shadow`, `/etc/sudoers`, SSH keys, crontab, etc.) and world-writable directories |
| **SSH Key Scan** | Readable private SSH keys in user home directories |
| **Cron Scan** | Writable cron files/dirs, writable scripts referenced by cron, PATH hijacking |
| **Service Scan** | Running services with risk notes, writable systemd unit files |
| **Reports** | Full-detail HTML report + JSON report saved to `reports/` |

---

## Requirements

- Python 3.8+ or later
- Linux (Tested on Kali Linux)

No third-party packages are required to run the tool. `colorama` and `jinja2` in `requirements.txt` are optional extras.

---

## Usage

```bash
# Run all modules (default)
python main.py

# Run a specific module only
python main.py --suid
python main.py --sudo
python main.py --permissions
python main.py --cron
python main.py --services

# Skip report generation
python main.py --no-report

# Help
python main.py --help
```

Reports are saved to the `reports/` directory:
- `reports/report.html` — rich HTML report with colour-coded risk badges
- `reports/report.json` — structured JSON for scripting or SIEM ingestion

---

## Project Structure

```
Linux_Privesc_Toolkit/
├── main.py                   # Entry point with CLI argument support
├── config.py                 # Shared constants (version, paths)
├── requirements.txt
├── data/
│   └── gtfobins.json         # GTFOBins database (80+ binaries)
├── modules/
│   ├── __init__.py
│   ├── system_info.py
│   ├── suid_scan.py
│   ├── sudo_scan.py
│   ├── permission_scan.py
│   ├── cron_scan.py
│   ├── service_scan.py
│   └── report_generator.py
└── reports/                  # Generated reports land here
    ├── report.html
    └── report.json
```

---

## Legal Notice

This tool is for **authorized use only**. Only run it on systems you own or have explicit written permission to test. This toolkit is intended for educational purposes, Capture The Flag (CTF) competitions, and authorized penetration testing only.

Only use this tool on systems you own or have explicit permission to assess.

The developer assumes no responsibility for misuse or unauthorized use of this software.