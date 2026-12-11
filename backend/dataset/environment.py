"""SentinelBank - fictional banking IT environment definition.

Everything here is SYNTHETIC: the bank, hosts, IPs (RFC1918 + documentation
ranges), users and departments are invented for this educational project.
"""
from __future__ import annotations

from dataclasses import dataclass

BANK_NAME = "SentinelBank"
SYNTHETIC_BANNER = "SYNTHETIC DATA - fictional bank, not real records"


@dataclass(frozen=True)
class AssetSpec:
    hostname: str
    ip: str
    asset_type: str
    zone: str          # DMZ | INTERNAL | CORE | MANAGEMENT | EXTERNAL
    criticality: str   # LOW..CRITICAL
    department: str
    os_platform: str


# 12 internal assets + 1 external (attacker) range
ASSETS: list[AssetSpec] = [
    AssetSpec("web-ib-01",  "10.20.1.10", "Internet Banking Server", "DMZ",       "CRITICAL", "Digital Banking", "RHEL 9"),
    AssetSpec("web-ib-02",  "10.20.1.11", "Internet Banking Server", "DMZ",       "CRITICAL", "Digital Banking", "RHEL 9"),
    AssetSpec("mob-01",     "10.20.1.20", "Mobile Banking Server",   "DMZ",       "CRITICAL", "Digital Banking", "RHEL 9"),
    AssetSpec("paygw-01",  "10.20.2.10", "Payment Gateway",          "DMZ",       "CRITICAL", "Payments",        "Ubuntu 22.04"),
    AssetSpec("custdb-01",  "10.30.1.10", "Customer Database Server","CORE",      "CRITICAL", "IT Operations",    "RHEL 9"),
    AssetSpec("custdb-02",  "10.30.1.11", "Customer Database Server","CORE",      "CRITICAL", "IT Operations",    "RHEL 9"),
    AssetSpec("auth-01",    "10.30.2.10", "Authentication Server",   "CORE",      "CRITICAL", "Identity & Access","RHEL 9"),
    AssetSpec("adm-01",     "10.40.1.10", "Admin Server",            "MANAGEMENT","HIGH",     "IT Operations",    "Windows Server 2022"),
    AssetSpec("fw-core-01", "10.10.1.1",  "Firewall",                "INTERNAL",  "CRITICAL", "Network Security", "FortiOS"),
    AssetSpec("sw-core-01", "10.10.1.2",  "Internal Network Core",   "INTERNAL",  "HIGH",     "Network Security", "Cisco IOS"),
    AssetSpec("ws-fin-01",  "10.50.5.21", "Employee Workstation",    "INTERNAL",  "MEDIUM",   "Finance",          "Windows 11"),
    AssetSpec("ws-fin-02",  "10.50.5.22", "Employee Workstation",    "INTERNAL",  "MEDIUM",   "Finance",          "Windows 11"),
    AssetSpec("ws-ops-01",  "10.50.6.31", "Employee Workstation",    "INTERNAL",  "MEDIUM",   "Operations",       "Windows 11"),
    AssetSpec("ws-ops-02",  "10.50.6.32", "Employee Workstation",    "INTERNAL",  "MEDIUM",   "Operations",       "Windows 11"),
    AssetSpec("ws-it-01",    "10.50.7.41", "Employee Workstation",    "INTERNAL",  "MEDIUM",   "IT Operations",    "Windows 11"),
    AssetSpec("ws-hr-01",   "10.50.8.51", "Employee Workstation",    "INTERNAL",  "MEDIUM",   "HR",               "Windows 11"),
    AssetSpec("ws-cs-01",   "10.50.9.61", "Employee Workstation",    "INTERNAL",  "MEDIUM",   "Customer Service", "Windows 11"),
    AssetSpec("ws-cs-02",   "10.50.9.62", "Employee Workstation",    "INTERNAL",  "MEDIUM",   "Customer Service", "Windows 11"),
]

# External attacker pool (synthetic RFC ranges reserved for documentation)
ATTACKER_IPS = [
    "203.0.113.7", "203.0.113.19", "203.0.113.42", "203.0.113.77",
    "198.51.100.14", "198.51.100.33", "198.51.100.58",
]

# Jump host used in lateral movement
JUMP_HOST = ASSETS[7]  # adm-01

@dataclass(frozen=True)
class UserSpec:
    username: str
    full_name: str
    department: str
    role: str
    is_admin: bool


USERS: list[UserSpec] = [
    UserSpec("a.mehta",     "Ananya Mehta",     "Finance",         "analyst",  False),
    UserSpec("r.iyer",      "Rahul Iyer",       "Finance",         "manager",  False),
    UserSpec("s.nair",      "Sanjay Nair",      "Operations",      "operator", False),
    UserSpec("p.rao",       "Priya Rao",       "Operations",      "operator", False),
    UserSpec("v.menon",    "Vikram Menon",    "IT Operations",   "sysadmin", True),
    UserSpec("k.das",       "Kavya Das",        "IT Operations",   "sysadmin", True),
    UserSpec("d.sharma",    "Dev Sharma",      "HR",              "specialist", False),
    UserSpec("m.fernandes","Meera Fernandes",  "Customer Service","agent",    False),
    UserSpec("n.bhatt",    "Nikhil Bhatt",     "Customer Service","agent",    False),
    UserSpec("t.kulkarni", "Tanvi Kulkarni",    "Digital Banking","engineer", False),
    UserSpec("svc_backup",  "Backup Service",   "IT Operations",   "service",  False),
    UserSpec("svc_monitor", "Monitoring Probe", "IT Operations",   "service",  False),
]

DEPARTMENTS = sorted({u.department for u in USERS})

# Typical service ports per asset type (for realistic event fields)
SERVICE_PORTS = {
    "Internet Banking Server": [443, 8443],
    "Mobile Banking Server": [443, 5000],
    "Payment Gateway": [443, 8447],
    "Customer Database Server": [5432, 1521],
    "Authentication Server": [389, 636, 1812],
    "Admin Server": [3389, 5985],
    "Firewall": [22, 443],
    "Internal Network Core": [22],
    "Employee Workstation": [445, 3389, 139],
}

# Processes per platform (for suspicious process / priv-esc events)
LINUX_PROCESSES = ["sshd", "nginx", "postgres", "systemd", "cron", "bash", "python3", "curl", "wget", "nc"]
WINDOWS_PROCESSES = ["chrome.exe", "outlook.exe", "excel.exe", "powershell.exe", "cmd.exe",
                     "mimikatz.exe", "psexec.exe", "wmiexec.py", "rundll32.exe", "svchost.exe"]

SUSPICIOUS_PROCESSES = ["mimikatz.exe", "nc", "hydra", "nmap", "sqlmap", "wmiexec.py", "psexec.exe"]
