"""
Shared constants for Linux Privilege Escalation Toolkit.
Update version here and it propagates everywhere.
"""

TOOL_NAME = "Linux Privilege Escalation Toolkit"
VERSION = "2.0"

# Absolute base directory of the project (wherever this file lives)
import os
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(BASE_DIR, "data")
REPORTS_DIR = os.path.join(BASE_DIR, "reports")
