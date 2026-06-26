import subprocess


class SudoScanner:

    def get_sudo_permissions(self):
        try:
            result = subprocess.run(
                ["sudo", "-n", "-l"],
                capture_output=True,
                text=True
            )
            output = result.stdout + result.stderr
        except Exception as e:
            print(f"[ERROR] sudo scan failed: {e}")
            return []

        findings = []

        # Full unrestricted sudo — CRITICAL, not MEDIUM
        if "(ALL : ALL) ALL" in output or "(ALL) ALL" in output:
            findings.append({
                "risk": "CRITICAL",
                "finding": "Full unrestricted sudo privileges detected",
                "description": "User can run any command as root with sudo — equivalent to root access",
            })

        if "NOPASSWD" in output:
            findings.append({
                "risk": "HIGH",
                "finding": "NOPASSWD sudo entry detected",
                "description": "One or more commands can be executed via sudo without a password prompt",
            })

        # Check for specific dangerous NOPASSWD binaries
        dangerous = [
            "bash", "sh", "python", "python3", "perl", "ruby", "php",
            "find", "vim", "vi", "awk", "env", "tee", "cp", "mv",
            "chmod", "chown", "dd", "nmap", "less", "more", "man",
            "node", "gcc", "make", "git", "docker", "systemctl",
        ]
        for binary in dangerous:
            if binary in output and "NOPASSWD" in output:
                findings.append({
                    "risk": "CRITICAL",
                    "finding": f"NOPASSWD sudo access to '{binary}'",
                    "description": f"'{binary}' can be run as root without password — trivial shell escape",
                })

        if not findings and result.returncode == 0 and output.strip():
            findings.append({
                "risk": "INFO",
                "finding": "sudo access detected (password required)",
                "description": "User has some sudo rights but they require a password",
            })

        if result.returncode != 0 and not output.strip():
            findings.append({
                "risk": "INFO",
                "finding": "No sudo access or sudo not available",
                "description": "sudo -n -l returned no output or non-zero exit",
            })

        return findings
