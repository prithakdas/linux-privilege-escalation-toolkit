import json
import os
import subprocess

from config import DATA_DIR


class SUIDScanner:

    def __init__(self):
        self.gtfobins = self._load_gtfobins()

    def _load_gtfobins(self):
        path = os.path.join(DATA_DIR, "gtfobins.json")
        try:
            with open(path, "r") as f:
                return json.load(f)
        except FileNotFoundError:
            print(f"[WARN] gtfobins.json not found at {path}. SUID matching disabled.")
            return {}
        except json.JSONDecodeError as e:
            print(f"[WARN] gtfobins.json is malformed: {e}. SUID matching disabled.")
            return {}

    def find_suid_binaries(self):
        try:
            result = subprocess.run(
                ["find", "/", "-perm", "-4000"],
                capture_output=True,
                text=True
            )
            suid_files = [f for f in result.stdout.strip().split("\n") if f]
        except Exception as e:
            print(f"[ERROR] SUID scan failed: {e}")
            return []

        findings = []
        for binary in suid_files:
            binary_name = os.path.basename(binary)
            if binary_name in self.gtfobins:
                entry = self.gtfobins[binary_name]
                findings.append({
                    "path": binary,
                    "risk": entry["risk"],
                    "description": entry["description"],
                    "in_gtfobins": True,
                })
            else:
                findings.append({
                    "path": binary,
                    "risk": "UNKNOWN",
                    "description": "Not in GTFOBins database — review manually",
                    "in_gtfobins": False,
                })

        # Sort: CRITICAL first, then HIGH, MEDIUM, LOW, UNKNOWN
        risk_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "UNKNOWN": 4}
        findings.sort(key=lambda x: risk_order.get(x["risk"], 99))
        return findings
