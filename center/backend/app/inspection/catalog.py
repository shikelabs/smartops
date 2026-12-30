"""Versioned evidence registry shared by preview, collector, reports and the dashboard."""
from dataclasses import dataclass


@dataclass(frozen=True)
class Tier:
    interval_minutes: int
    checks: tuple[str, ...]
    requires: tuple[str, ...]

    def schedule(self, offset: int) -> str:
        # Anchor the fast job to UTC boundaries. Stagger the other tiers by
        # profile and keep the two package jobs on different minute slots.
        if self.interval_minutes == 5:
            return "*/5 * * * *"
        if self.interval_minutes == 30:
            minute = 1 + 5 * (offset % 6)
            return f"{minute},{minute + 30} * * * *"
        if self.interval_minutes == 360:
            return f"{2 + 5 * (offset % 12)} */6 * * *"
        return f"{4 + 5 * (offset % 12)} {offset % 6} * * *"


VERSION = 1
TIERS = {
    "fast": Tier(5, ("resources", "services", "processes", "system_events"),
                 ("procfs", "df", "systemctl", "ps", "journal_or_syslog")),
    "security": Tier(30, ("accounts", "ssh_policy", "file_policy", "bindings", "network_policy", "authentication"),
                     ("local_accounts", "ssh_config", "stat", "ss", "firewall_summary", "auth_log")),
    "software": Tier(360, ("platform", "packages", "components"), ("os_release", "dpkg_or_rpm", "procfs")),
    "daily": Tier(1440, ("platform", "packages", "components", "reboot"), ("os_release", "dpkg_or_rpm", "procfs")),
}
FLEET = {f"linux_fleet_{name}": name for name in TIERS}


def output_limit(check: str) -> int:
    """Maximum accepted stdout bytes per read, before decoding or parsing."""
    return 12_000_000 if check == "packages" else 1_000_000


# Only local, compiled predicates. Signed policy may adjust a subset of their severities.
RULES = {
    "resources": ("cpu_high", "memory_high", "iowait_high", "swap_high", "disk_high", "inode_high", "host_restart"),
    "services": ("service_down", "service_restarts", "service_change"),
    "processes": ("process_high",),
    "system_events": ("log_oom", "log_io", "log_readonly", "log_kernel", "log_crash", "log_service", "log_clock",
                      "log_restart"),
    "authentication": ("auth_failure", "auth_root", "auth_privilege"),
    "accounts": ("account_change", "privilege_change", "authorized_keys_change", "extra_uid_zero", "file_writable"),
    "file_policy": ("file_change", "file_writable"),
    "ssh_policy": ("ssh_root", "ssh_empty", "ssh_config_change"),
    "network_policy": ("connection_surge", "firewall_change"),
    "bindings": ("listener_change",),
    "platform": ("platform_eol",),
    "packages": ("vendor_advisory",),
    "components": ("component_mismatch",),
    "reboot": ("reboot_required",),
}
