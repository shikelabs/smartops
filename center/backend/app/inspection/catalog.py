"""Versioned evidence registry shared by preview, collector, reports and the dashboard."""
from dataclasses import dataclass


@dataclass(frozen=True)
class Tier:
    interval_minutes: int
    checks: tuple[str, ...]
    requires: tuple[str, ...]

    def schedule(self, offset: int) -> str:
        # Reserve minutes 0/2/3/4 of every UTC window for health and Web.
        # Slower jobs use minute 1 in distinct five-minute slots modulo 30.
        if self.interval_minutes == 5:
            if self.checks[0] == "resources":
                return "*/5 * * * *"
            minute = WEB_MINUTES[self.checks[0].removesuffix("_access")]
            return f"{minute}-59/5 * * * *"
        if self.interval_minutes == 30:
            minute = 1 + 5 * (offset % 6)
            return f"{minute},{minute + 30} * * * *"
        if self.interval_minutes == 360:
            return f"{1 + 5 * ((offset + 2) % 12)} */6 * * *"
        return f"{1 + 5 * ((offset + 4) % 12)} {offset % 6} * * *"


VERSION = 1
DEFAULT_TIERS = ("fast", "security", "software", "daily")
WEB_MINUTES = {"nginx": 3, "caddy": 2, "apache": 4}
WEB_SERVERS = tuple(WEB_MINUTES)
WEB_RULES = ("web_denials", "web_missing_paths", "web_rate_limited", "web_server_errors")
TIERS = {
    "fast": Tier(5, ("resources", "services", "processes", "system_events"),
                 ("procfs", "df", "systemctl", "ps", "journal_or_syslog")),
    "security": Tier(30, ("accounts", "ssh_policy", "file_policy", "bindings", "network_policy", "authentication"),
                     ("local_accounts", "ssh_config", "stat", "ss", "firewall_summary", "auth_log")),
    "software": Tier(360, ("platform", "packages", "components"), ("os_release", "dpkg_or_rpm", "procfs")),
    "daily": Tier(1440, ("platform", "packages", "components", "reboot"), ("os_release", "dpkg_or_rpm", "procfs")),
    **{server: Tier(5, (server + "_access",), ("python3", server + "_log")) for server in WEB_SERVERS},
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
    "packages": ("vendor_advisory", "package_eol"),
    "components": ("component_mismatch",),
    "reboot": ("reboot_required",),
    **{server + "_access": WEB_RULES for server in WEB_SERVERS},
}
