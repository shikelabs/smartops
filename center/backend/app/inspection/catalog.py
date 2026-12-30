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
