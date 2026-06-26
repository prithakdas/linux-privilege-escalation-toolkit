import os
import stat


CRON_DIRS = [
    "/etc/cron.d",
    "/etc/cron.daily",
    "/etc/cron.hourly",
    "/etc/cron.weekly",
    "/etc/cron.monthly",
]

CRON_FILES = [
    "/etc/crontab",
    "/var/spool/cron/crontabs",
]


class CronScanner:

    def scan_cron_locations(self):
        """Report all cron locations that exist, and flag writable ones immediately."""
        findings = []

        for path in CRON_FILES + CRON_DIRS:
            if not os.path.exists(path):
                continue
            if os.access(path, os.W_OK):
                findings.append({
                    "risk": "CRITICAL",
                    "path": path,
                    "description": "Writable cron file/directory — can inject commands executed as root",
                })
            else:
                findings.append({
                    "risk": "INFO",
                    "path": path,
                    "description": "Cron location exists (not writable by current user)",
                })

        return findings

    def check_writable_cron_scripts(self):
        """
        Find scripts referenced inside cron configs that are writable.
        A writable script called by root's cron = privesc.
        """
        findings = []
        cron_sources = CRON_FILES + CRON_DIRS

        for source in cron_sources:
            try:
                if os.path.isfile(source):
                    self._check_scripts_in_file(source, findings)
                elif os.path.isdir(source):
                    for fname in os.listdir(source):
                        fpath = os.path.join(source, fname)
                        if os.path.isfile(fpath):
                            self._check_scripts_in_file(fpath, findings)
            except Exception:
                pass

        return findings

    def _check_scripts_in_file(self, filepath, findings):
        try:
            with open(filepath, "r", errors="ignore") as f:
                for line in f:
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    # Extract potential script paths from cron lines
                    tokens = line.split()
                    for token in tokens:
                        if token.startswith("/") and os.path.isfile(token):
                            if os.access(token, os.W_OK):
                                findings.append({
                                    "risk": "CRITICAL",
                                    "path": token,
                                    "description": f"Writable script referenced in {filepath} — likely executed by cron as root",
                                })
        except Exception:
            pass

    def check_path_hijacking(self):
        """
        Check if cron jobs use relative commands in a PATH that includes
        writable directories — classic PATH hijacking vector.
        """
        findings = []
        try:
            with open("/etc/crontab", "r", errors="ignore") as f:
                for line in f:
                    if line.upper().startswith("PATH="):
                        cron_path = line.split("=", 1)[1].strip()
                        for directory in cron_path.split(":"):
                            if directory and os.path.isdir(directory) and os.access(directory, os.W_OK):
                                findings.append({
                                    "risk": "HIGH",
                                    "path": directory,
                                    "description": f"Writable directory '{directory}' in crontab PATH — PATH hijacking possible",
                                })
        except Exception:
            pass
        return findings
