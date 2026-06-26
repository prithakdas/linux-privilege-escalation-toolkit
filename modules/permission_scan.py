import os
import subprocess


class PermissionScanner:

    SENSITIVE_FILES = [
        ("/etc/passwd",         "MEDIUM",   "World-readable password file — readable, but writable is critical"),
        ("/etc/shadow",         "CRITICAL", "Shadow password file contains hashed passwords"),
        ("/etc/sudoers",        "CRITICAL", "Sudoers file controls privilege escalation rules"),
        ("/etc/sudoers.d",      "CRITICAL", "Sudoers drop-in directory"),
        ("/etc/ssh/sshd_config","HIGH",     "SSH daemon configuration file"),
        ("/etc/crontab",        "HIGH",     "System-wide cron schedule"),
        ("/etc/hosts",          "MEDIUM",   "Host resolution file — writable allows DNS spoofing"),
        ("/etc/ld.so.conf",     "HIGH",     "Dynamic linker config — writable allows library hijacking"),
        ("/etc/environment",    "HIGH",     "System-wide environment variables"),
        ("/etc/profile",        "HIGH",     "System-wide shell profile — executed at login"),
        ("/etc/bashrc",         "HIGH",     "System-wide bash config — executed for bash shells"),
        ("/root/.ssh/authorized_keys", "CRITICAL", "Root SSH authorized keys"),
        ("/root/.bashrc",       "HIGH",     "Root's bash config"),
        ("/root/.profile",      "HIGH",     "Root's profile script"),
    ]

    def check_sensitive_files(self):
        findings = []
        for file_path, risk, description in self.SENSITIVE_FILES:
            try:
                if not os.path.exists(file_path):
                    continue
                if os.access(file_path, os.W_OK):
                    findings.append({
                        "risk": risk,
                        "path": file_path,
                        "description": f"WRITABLE: {description}",
                    })
                elif os.path.isfile(file_path) and file_path in ("/etc/shadow",):
                    # shadow readable by non-root is already suspicious
                    if os.access(file_path, os.R_OK):
                        findings.append({
                            "risk": "HIGH",
                            "path": file_path,
                            "description": "Readable by current user — may expose password hashes",
                        })
            except Exception:
                pass
        return findings

    def find_world_writable_directories(self):
        findings = []
        try:
            result = subprocess.run(
                ["find", "/", "-type", "d", "-perm", "-0002",
                 "-not", "-path", "/proc/*", "-not", "-path", "/sys/*"],
                capture_output=True,
                text=True
            )
            directories = [d for d in result.stdout.strip().split("\n") if d]
            for directory in directories[:30]:
                # Flag /tmp and /var/tmp as INFO; everything else as MEDIUM
                risk = "INFO" if directory in ("/tmp", "/var/tmp", "/dev/shm") else "MEDIUM"
                findings.append({
                    "risk": risk,
                    "path": directory,
                    "description": "World-writable directory",
                })
        except Exception:
            pass
        return findings

    def check_home_ssh_keys(self):
        """Check for readable private SSH keys in user home directories."""
        findings = []
        try:
            home_base = "/home"
            for user_dir in os.listdir(home_base):
                ssh_dir = os.path.join(home_base, user_dir, ".ssh")
                if not os.path.isdir(ssh_dir):
                    continue
                for fname in os.listdir(ssh_dir):
                    fpath = os.path.join(ssh_dir, fname)
                    if fname in ("id_rsa", "id_ecdsa", "id_ed25519", "id_dsa"):
                        if os.access(fpath, os.R_OK):
                            findings.append({
                                "risk": "CRITICAL",
                                "path": fpath,
                                "description": "Readable private SSH key — can be used for lateral movement",
                            })
        except Exception:
            pass
        return findings
