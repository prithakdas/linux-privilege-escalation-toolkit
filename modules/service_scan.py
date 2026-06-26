import os
import subprocess


# Services known to run as root and have had historical CVEs or common misconfigs
SUSPICIOUS_SERVICES = {
    "docker.service":     ("HIGH",   "Docker daemon runs as root; container escape can give host root"),
    "lxd.service":        ("HIGH",   "LXD daemon; container escape can give host root"),
    "libvirtd.service":   ("MEDIUM", "Libvirt daemon; may expose privileged VM management"),
    "snapd.service":      ("MEDIUM", "Snap daemon has had multiple privilege escalation CVEs"),
    "polkit.service":     ("MEDIUM", "Polkit (pkexec) has had critical CVEs e.g. CVE-2021-4034"),
    "atd.service":        ("MEDIUM", "Job scheduler daemon; check for writable at-job directories"),
    "crond.service":      ("MEDIUM", "Cron daemon; combined with writable cron files = privesc"),
    "cron.service":       ("MEDIUM", "Cron daemon; combined with writable cron files = privesc"),
    "nfs-server.service": ("MEDIUM", "NFS server; check exports for no_root_squash"),
    "rpcbind.service":    ("MEDIUM", "RPC portmapper; exposed to network attacks"),
    "avahi-daemon.service":("LOW",   "mDNS daemon; information disclosure risk"),
    "cups.service":       ("LOW",    "Print daemon; has had historical CVEs"),
    "mysql.service":      ("MEDIUM", "MySQL server; check for UDF injection or writable plugin dir"),
    "mariadb.service":    ("MEDIUM", "MariaDB server; check for UDF injection or writable plugin dir"),
    "postgresql.service": ("MEDIUM", "PostgreSQL server; check COPY TO/FROM PROGRAM privilege"),
    "redis.service":      ("HIGH",   "Redis; often runs as root and may allow config write to crontab"),
    "mongodb.service":    ("MEDIUM", "MongoDB; check for unauthenticated access"),
    "apache2.service":    ("LOW",    "Apache web server; check for writable web root"),
    "nginx.service":      ("LOW",    "Nginx web server; check for writable config/web root"),
    "ssh.service":        ("INFO",   "SSH daemon running"),
    "sshd.service":       ("INFO",   "SSH daemon running"),
}


class ServiceScanner:

    def get_running_services(self):
        findings = []
        try:
            result = subprocess.run(
                ["systemctl", "list-units", "--type=service",
                 "--state=running", "--no-pager", "--no-legend"],
                capture_output=True,
                text=True
            )
            for line in result.stdout.splitlines():
                parts = line.split()
                if not parts:
                    continue
                service_name = parts[0]
                if not service_name.endswith(".service"):
                    continue

                risk, note = SUSPICIOUS_SERVICES.get(service_name, ("INFO", "Running service"))
                findings.append({
                    "service": service_name,
                    "status": "RUNNING",
                    "risk": risk,
                    "note": note,
                })

            # Sort: highest risk first
            risk_order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "INFO": 3}
            findings.sort(key=lambda x: risk_order.get(x["risk"], 99))

        except Exception as e:
            print(f"[ERROR] Service scan failed: {e}")

        return findings

    def check_writable_service_files(self):
        """
        Find systemd unit files that are writable by the current user.
        A writable unit file for a root service = privesc via ExecStart.
        """
        findings = []
        unit_dirs = [
            "/etc/systemd/system",
            "/lib/systemd/system",
            "/usr/lib/systemd/system",
        ]
        for unit_dir in unit_dirs:
            if not os.path.isdir(unit_dir):
                continue
            try:
                for fname in os.listdir(unit_dir):
                    fpath = os.path.join(unit_dir, fname)
                    if os.path.isfile(fpath) and os.access(fpath, os.W_OK):
                        findings.append({
                            "risk": "CRITICAL",
                            "path": fpath,
                            "description": "Writable systemd unit file — modify ExecStart for root command execution",
                        })
            except Exception:
                pass
        return findings
