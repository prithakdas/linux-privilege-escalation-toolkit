import json
import os
from datetime import datetime

from config import TOOL_NAME, VERSION, REPORTS_DIR


RISK_COLOR = {
    "CRITICAL": "#c62828",
    "HIGH":     "#e65100",
    "MEDIUM":   "#f9a825",
    "LOW":      "#2e7d32",
    "INFO":     "#1565c0",
    "UNKNOWN":  "#616161",
}


class ReportGenerator:

    def __init__(self):
        os.makedirs(REPORTS_DIR, exist_ok=True)

    def generate_json_report(self, data):
        report = {
            "tool": TOOL_NAME,
            "version": VERSION,
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "results": data,
        }
        path = os.path.join(REPORTS_DIR, "report.json")
        try:
            with open(path, "w") as f:
                json.dump(report, f, indent=4)
            print(f"[+] JSON report saved: {path}")
        except Exception as e:
            print(f"[ERROR] JSON report failed: {e}")

    def generate_html_report(self, data):
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        sys_info = data.get("system_info", {})
        summary = data.get("summary", {})
        findings = data.get("findings", {})

        def risk_badge(risk):
            color = RISK_COLOR.get(risk, "#616161")
            return f'<span style="background:{color};color:white;padding:2px 8px;border-radius:4px;font-size:12px;font-weight:bold;">{risk}</span>'

        def findings_table(items, columns):
            if not items:
                return '<p style="color:#888;font-style:italic;">No findings.</p>'
            rows = ""
            for item in items:
                cells = "".join(f"<td>{item.get(col, '')}</td>" for col in columns)
                # Replace risk cell with badge
                risk_val = item.get("risk", "")
                cells = cells.replace(
                    f"<td>{risk_val}</td>",
                    f"<td>{risk_badge(risk_val)}</td>",
                    1
                )
                rows += f"<tr>{cells}</tr>"
            headers = "".join(f"<th>{c.replace('_',' ').title()}</th>" for c in columns)
            return f"<table><thead><tr>{headers}</tr></thead><tbody>{rows}</tbody></table>"

        # Build sections
        suid_section = findings_table(
            findings.get("suid", []), ["path", "risk", "description"])
        sudo_section = findings_table(
            findings.get("sudo", []), ["finding", "risk", "description"])
        perm_section = findings_table(
            findings.get("permissions", []), ["path", "risk", "description"])
        cron_section = findings_table(
            findings.get("cron", []), ["path", "risk", "description"])
        svc_section = findings_table(
            findings.get("services", []), ["service", "risk", "note"])
        writable_svc_section = findings_table(
            findings.get("writable_services", []), ["path", "risk", "description"])
        ssh_key_section = findings_table(
            findings.get("ssh_keys", []), ["path", "risk", "description"])

        # Summary cards
        total_critical = sum(
            1 for cat in findings.values()
            for f in cat if isinstance(f, dict) and f.get("risk") == "CRITICAL"
        )
        total_high = sum(
            1 for cat in findings.values()
            for f in cat if isinstance(f, dict) and f.get("risk") == "HIGH"
        )

        html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>{TOOL_NAME} Report</title>
<style>
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{ font-family: 'Segoe UI', Arial, sans-serif; background: #f0f2f5; color: #212121; }}
  .header {{ background: linear-gradient(135deg, #b71c1c, #1a237e); color: white; padding: 32px 40px; }}
  .header h1 {{ font-size: 28px; margin-bottom: 6px; }}
  .header p {{ opacity: 0.85; font-size: 14px; }}
  .container {{ max-width: 1100px; margin: 30px auto; padding: 0 20px; }}
  .cards {{ display: flex; gap: 16px; flex-wrap: wrap; margin-bottom: 30px; }}
  .card {{ background: white; border-radius: 10px; padding: 20px 26px; flex: 1;
           min-width: 140px; box-shadow: 0 2px 8px rgba(0,0,0,.1); text-align: center; }}
  .card .num {{ font-size: 36px; font-weight: bold; }}
  .card .label {{ font-size: 12px; color: #666; margin-top: 4px; text-transform: uppercase; letter-spacing: .5px; }}
  .card.critical .num {{ color: #c62828; }}
  .card.high .num {{ color: #e65100; }}
  .card.medium .num {{ color: #f9a825; }}
  .section {{ background: white; border-radius: 10px; padding: 24px 28px;
              margin-bottom: 24px; box-shadow: 0 2px 8px rgba(0,0,0,.1); }}
  .section h2 {{ font-size: 18px; margin-bottom: 16px; color: #1a237e;
                 border-bottom: 2px solid #e8eaf6; padding-bottom: 8px; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  th {{ background: #1a237e; color: white; padding: 10px 12px; text-align: left; }}
  td {{ padding: 9px 12px; border-bottom: 1px solid #e0e0e0; vertical-align: top; word-break: break-word; }}
  tr:last-child td {{ border-bottom: none; }}
  tr:nth-child(even) {{ background: #f5f5f5; }}
  .sysinfo td:first-child {{ font-weight: bold; color: #333; width: 180px; }}
  .footer {{ text-align: center; color: #999; font-size: 12px; padding: 20px; }}
</style>
</head>
<body>

<div class="header">
  <h1>&#128274; {TOOL_NAME}</h1>
  <p>Version {VERSION} &nbsp;|&nbsp; Generated: {timestamp} &nbsp;|&nbsp;
     Host: {sys_info.get('hostname', 'Unknown')} &nbsp;|&nbsp;
     User: {sys_info.get('user', 'Unknown')} (UID {sys_info.get('uid', '?')})</p>
</div>

<div class="container">

  <div class="cards">
    <div class="card critical">
      <div class="num">{total_critical}</div>
      <div class="label">Critical</div>
    </div>
    <div class="card high">
      <div class="num">{total_high}</div>
      <div class="label">High</div>
    </div>
    <div class="card">
      <div class="num">{summary.get('suid_findings', 0)}</div>
      <div class="label">SUID Findings</div>
    </div>
    <div class="card">
      <div class="num">{summary.get('sudo_findings', 0)}</div>
      <div class="label">Sudo Findings</div>
    </div>
    <div class="card">
      <div class="num">{summary.get('permission_findings', 0)}</div>
      <div class="label">Permission Issues</div>
    </div>
    <div class="card">
      <div class="num">{summary.get('cron_findings', 0)}</div>
      <div class="label">Cron Findings</div>
    </div>
    <div class="card">
      <div class="num">{summary.get('running_services', 0)}</div>
      <div class="label">Services</div>
    </div>
  </div>

  <div class="section">
    <h2>System Information</h2>
    <table class="sysinfo">
      {''.join(f"<tr><td>{k.replace('_',' ').title()}</td><td>{v}</td></tr>" for k, v in sys_info.items())}
    </table>
  </div>

  <div class="section">
    <h2>SUID Binaries</h2>
    {suid_section}
  </div>

  <div class="section">
    <h2>Sudo Analysis</h2>
    {sudo_section}
  </div>

  <div class="section">
    <h2>Sensitive File Permissions</h2>
    {perm_section}
  </div>

  <div class="section">
    <h2>SSH Private Keys</h2>
    {ssh_key_section}
  </div>

  <div class="section">
    <h2>Cron Analysis</h2>
    {cron_section}
  </div>

  <div class="section">
    <h2>Running Services</h2>
    {svc_section}
  </div>

  <div class="section">
    <h2>Writable Systemd Unit Files</h2>
    {writable_svc_section}
  </div>

  <div class="section">
    <h2>Risk Legend</h2>
    <table>
      <thead><tr><th>Level</th><th>Meaning</th></tr></thead>
      <tbody>
        <tr><td>{risk_badge('CRITICAL')}</td><td>Direct or near-certain path to privilege escalation</td></tr>
        <tr><td>{risk_badge('HIGH')}</td><td>Serious misconfiguration or known exploitation technique</td></tr>
        <tr><td>{risk_badge('MEDIUM')}</td><td>Potential issue depending on context; investigate further</td></tr>
        <tr><td>{risk_badge('LOW')}</td><td>Expected or low-impact finding</td></tr>
        <tr><td>{risk_badge('INFO')}</td><td>Informational only</td></tr>
        <tr><td>{risk_badge('UNKNOWN')}</td><td>Not in GTFOBins database — review manually</td></tr>
      </tbody>
    </table>
  </div>

</div>

<div class="footer">
  <p>Generated by {TOOL_NAME} v{VERSION}</p>
  <p>Developed by Prithak Das</p>
</div>

</body>
</html>"""

        path = os.path.join(REPORTS_DIR, "report.html")
        try:
            with open(path, "w") as f:
                f.write(html)
            print(f"[+] HTML report saved: {path}")
        except Exception as e:
            print(f"[ERROR] HTML report failed: {e}")
