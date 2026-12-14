"""Detection configuration: every threshold and watch-list the rules use.

Nothing is hidden inside the rule code - change a value here (or in the
Settings page) and the rules behave differently.
"""
from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from typing import Any

SEVERITY_CHOICES = ("low", "medium", "high")

DEFAULT_PRIVILEGED_GROUPS = [
    "administrators", "domain admins", "enterprise admins", "schema admins",
    "account operators", "backup operators", "server operators", "print operators",
]

# Process-name watch-list. A name match alone is only an *indicator*; it never proves malware.
DEFAULT_SUSPICIOUS_PROCESSES = [
    {"name": "mimikatz.exe", "severity": "medium", "description": "Name of a well-known credential-dumping tool"},
    {"name": "pwdump.exe", "severity": "medium", "description": "Name of a password-hash dumping tool"},
    {"name": "wce.exe", "severity": "medium", "description": "Name of the Windows Credential Editor tool"},
    {"name": "lazagne.exe", "severity": "medium", "description": "Name of a credential-recovery tool"},
    {"name": "rubeus.exe", "severity": "medium", "description": "Name of a Kerberos abuse toolkit"},
    {"name": "sharphound.exe", "severity": "medium", "description": "Name of an Active Directory enumeration collector"},
    {"name": "nc.exe", "severity": "medium", "description": "Netcat - can create reverse shells / data transfer"},
    {"name": "ncat.exe", "severity": "medium", "description": "Ncat - can create reverse shells / data transfer"},
    {"name": "psexec.exe", "severity": "low", "description": "Sysinternals remote execution tool (also used legitimately by admins)"},
    {"name": "psexec64.exe", "severity": "low", "description": "Sysinternals remote execution tool (also used legitimately by admins)"},
    {"name": "procdump.exe", "severity": "low", "description": "Sysinternals memory dump tool (also used legitimately)"},
    {"name": "procdump64.exe", "severity": "low", "description": "Sysinternals memory dump tool (also used legitimately)"},
]

# Command-line patterns (regular expressions, case-insensitive).
DEFAULT_COMMAND_PATTERNS = [
    {"id": "ps_encoded", "name": "PowerShell encoded command", "severity": "medium",
     "regex": r"\s-(?:e|ec|en|enc|enco|encod|encode|encoded|encodedcommand)\s+[A-Za-z0-9+/=]{16,}",
     "description": "Base64-encoded PowerShell hides the real command from casual inspection"},
    {"id": "ps_hidden", "name": "PowerShell hidden window", "severity": "medium",
     "regex": r"\s-(?:w|win|window|windowstyle)\s+hidden",
     "description": "Runs PowerShell without a visible window"},
    {"id": "ps_bypass", "name": "PowerShell execution-policy bypass", "severity": "low",
     "regex": r"\s-(?:ep|exec|executionpolicy)\s+bypass",
     "description": "Bypasses the script execution policy (common in admin scripts too)"},
    {"id": "download_cradle", "name": "Download cradle", "severity": "medium",
     "regex": r"downloadstring|downloadfile|invoke-webrequest|\biwr\s|invoke-expression|\biex\b|net\.webclient|start-bitstransfer",
     "description": "Downloads and/or executes remote content from the command line"},
    {"id": "certutil_download", "name": "certutil used to download a file", "severity": "medium",
     "regex": r"certutil(?:\.exe)?\b.*-urlcache",
     "description": "certutil is a certificate tool that can also fetch files over HTTP"},
    {"id": "bitsadmin_transfer", "name": "bitsadmin transfer", "severity": "medium",
     "regex": r"bitsadmin(?:\.exe)?\b.*\/transfer",
     "description": "BITS can be used to download files in the background"},
    {"id": "shadow_delete", "name": "Shadow copy deletion", "severity": "high",
     "regex": r"vssadmin(?:\.exe)?\s+delete\s+shadows|wmic\s+shadowcopy\s+delete|bcdedit.*recoveryenabled\s+no",
     "description": "Removes recovery points - a common step before ransomware encryption"},
    {"id": "credential_hive_save", "name": "Registry hive export (SAM/SECURITY/SYSTEM)", "severity": "high",
     "regex": r"reg(?:\.exe)?\s+save\s+hklm\\(?:sam|security|system)",
     "description": "Exports registry hives that contain credential material"},
    {"id": "lsass_dump", "name": "LSASS memory dump via comsvcs", "severity": "high",
     "regex": r"rundll32.*comsvcs.*minidump",
     "description": "Dumps process memory (often LSASS) to extract credentials"},
    {"id": "net_user_add", "name": "Local account created from command line", "severity": "medium",
     "regex": r"\bnet1?(?:\.exe)?\s+user\s+\S+\s+.*\/add",
     "description": "Creates a user account using the net command"},
    {"id": "net_admin_add", "name": "Account added to local Administrators from command line", "severity": "high",
     "regex": r"\bnet1?(?:\.exe)?\s+localgroup\s+administrators\s+.*\/add",
     "description": "Grants administrator rights using the net command"},
    {"id": "lolbin_remote", "name": "Script host / LOLBin fetching remote content", "severity": "medium",
     "regex": r"(?:mshta|regsvr32|rundll32)(?:\.exe)?\s+.*(?:https?:\/\/|javascript:|vbscript:)",
     "description": "Signed Windows binaries abused to run remote or inline script"},
    {"id": "schtasks_create", "name": "Scheduled task created", "severity": "low",
     "regex": r"schtasks(?:\.exe)?\s+.*\/create",
     "description": "Scheduled tasks are a common persistence mechanism (also used by admins)"},
    {"id": "whoami_recon", "name": "Privilege reconnaissance", "severity": "low",
     "regex": r"whoami(?:\.exe)?\s+\/(?:all|priv|groups)",
     "description": "Lists the current user's privileges and groups"},
]

DEFAULT_OFFICE_PARENTS = ["winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "onenote.exe", "msaccess.exe"]
DEFAULT_SHELL_CHILDREN = ["cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe",
                          "mshta.exe", "rundll32.exe", "regsvr32.exe"]


@dataclass
class DetectionConfig:
    # Rule 1 - repeated failed logins
    failed_login_threshold: int = 5
    failed_login_window_minutes: int = 5
    failed_login_high_count: int = 8
    spray_min_accounts: int = 3
    # Rule 2 - success after failures
    success_after_failure_minutes: int = 10
    # Rule 3 - suspicious processes
    process_group_minutes: int = 10
    suspicious_processes: list[dict] = field(default_factory=lambda: [dict(p) for p in DEFAULT_SUSPICIOUS_PROCESSES])
    command_patterns: list[dict] = field(default_factory=lambda: [dict(p) for p in DEFAULT_COMMAND_PATTERNS])
    office_parents: list[str] = field(default_factory=lambda: list(DEFAULT_OFFICE_PARENTS))
    shell_children: list[str] = field(default_factory=lambda: list(DEFAULT_SHELL_CHILDREN))
    # Rule 4 - account / privilege changes
    privileged_groups: list[str] = field(default_factory=lambda: list(DEFAULT_PRIVILEGED_GROUPS))
    account_correlation_minutes: int = 30

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


_INT_LIMITS = {
    "failed_login_threshold": (2, 1000),
    "failed_login_window_minutes": (1, 1440),
    "failed_login_high_count": (2, 100000),
    "spray_min_accounts": (2, 1000),
    "success_after_failure_minutes": (1, 1440),
    "process_group_minutes": (1, 1440),
    "account_correlation_minutes": (1, 10080),
}
_STR_LISTS = ("office_parents", "shell_children", "privileged_groups")


def _clean_str_list(name: str, value: Any) -> list[str]:
    if not isinstance(value, list) or len(value) > 200:
        raise ValueError(f"'{name}' must be a list of at most 200 strings.")
    out = []
    for item in value:
        if not isinstance(item, str) or not item.strip() or len(item) > 100:
            raise ValueError(f"'{name}' contains an invalid entry.")
        out.append(item.strip().lower())
    return out


def config_from_dict(data: dict[str, Any] | None) -> DetectionConfig:
    """Build a validated config; unknown keys are ignored, missing keys use defaults."""
    cfg = DetectionConfig()
    data = data or {}
    for key, (lo, hi) in _INT_LIMITS.items():
        if key in data:
            v = data[key]
            if isinstance(v, bool) or not isinstance(v, int) or not lo <= v <= hi:
                raise ValueError(f"'{key}' must be a whole number between {lo} and {hi}.")
            setattr(cfg, key, v)
    for key in _STR_LISTS:
        if key in data:
            setattr(cfg, key, _clean_str_list(key, data[key]))
    if "suspicious_processes" in data:
        procs = data["suspicious_processes"]
        if not isinstance(procs, list) or len(procs) > 300:
            raise ValueError("'suspicious_processes' must be a list of at most 300 entries.")
        clean = []
        for p in procs:
            if not isinstance(p, dict) or not isinstance(p.get("name"), str) or not p["name"].strip():
                raise ValueError("Each suspicious process needs a 'name'.")
            sev = p.get("severity", "medium")
            if sev not in SEVERITY_CHOICES:
                raise ValueError("Process severity must be low, medium or high.")
            clean.append({"name": p["name"].strip().lower()[:100], "severity": sev,
                          "description": str(p.get("description", ""))[:300]})
        cfg.suspicious_processes = clean
    if "command_patterns" in data:
        pats = data["command_patterns"]
        if not isinstance(pats, list) or len(pats) > 100:
            raise ValueError("'command_patterns' must be a list of at most 100 entries.")
        clean = []
        for i, p in enumerate(pats):
            if not isinstance(p, dict) or not isinstance(p.get("regex"), str) or not p["regex"]:
                raise ValueError("Each command pattern needs a 'regex'.")
            if len(p["regex"]) > 300:
                raise ValueError("Regular expressions are limited to 300 characters.")
            try:
                re.compile(p["regex"], re.IGNORECASE)
            except re.error as exc:
                raise ValueError(f"Invalid regular expression in pattern {i + 1}: {exc}") from exc
            sev = p.get("severity", "medium")
            if sev not in SEVERITY_CHOICES:
                raise ValueError("Pattern severity must be low, medium or high.")
            clean.append({"id": str(p.get("id") or f"custom_{i + 1}")[:50],
                          "name": str(p.get("name") or p["regex"])[:100],
                          "severity": sev, "regex": p["regex"],
                          "description": str(p.get("description", ""))[:300]})
        cfg.command_patterns = clean
    if cfg.failed_login_high_count < cfg.failed_login_threshold:
        raise ValueError("'failed_login_high_count' must be at least 'failed_login_threshold'.")
    return cfg
