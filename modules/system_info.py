import getpass
import os
import platform
import socket
import subprocess


class SystemInfo:

    def get_info(self):
        info = {}

        try:
            info["user"] = getpass.getuser()
        except Exception:
            info["user"] = "Unknown"

        try:
            info["uid"] = str(os.getuid())
            info["gid"] = str(os.getgid())
            info["euid"] = str(os.geteuid())
        except Exception:
            info["uid"] = info["gid"] = info["euid"] = "Unknown"

        try:
            info["hostname"] = socket.gethostname()
        except Exception:
            info["hostname"] = "Unknown"

        try:
            info["kernel"] = platform.release()
        except Exception:
            info["kernel"] = "Unknown"

        try:
            info["os"] = platform.platform()
        except Exception:
            info["os"] = "Unknown"

        try:
            info["architecture"] = platform.machine()
        except Exception:
            info["architecture"] = "Unknown"

        try:
            info["groups"] = subprocess.check_output(["groups"], text=True).strip()
        except Exception:
            info["groups"] = "Unknown"

        try:
            info["ip_address"] = subprocess.check_output(
                ["hostname", "-I"], text=True
            ).strip()
        except Exception:
            info["ip_address"] = "Unknown"

        try:
            info["shell"] = os.environ.get("SHELL", "Unknown")
        except Exception:
            info["shell"] = "Unknown"

        # Flag if running as root or with effective root
        try:
            info["is_root"] = "YES" if os.geteuid() == 0 else "No"
        except Exception:
            info["is_root"] = "Unknown"

        return info
