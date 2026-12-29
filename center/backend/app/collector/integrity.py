"""Fixed file list for the explicitly scheduled, read-only Linux integrity check."""
from __future__ import annotations

import re

TEMPLATE_ID = "linux_file_integrity"
SOURCE = "file_integrity_v1"
FILES = ("/etc/hosts", "/etc/ssh/sshd_config")
TEMPLATE = {
    "id": TEMPLATE_ID,
    "target_asset_types": ["host_linux"],
    "requires_explicit_job": True,
    "commands": [{
        "id": "read_file_digests",
        "command": "sha256sum -- " + " ".join(FILES),
        "source_type": SOURCE,
        "timeout": 10,
    }],
}


def parse_digests(lines: list[str]) -> dict[str, str] | None:
    """Only the exact set of fixed filenames and digests can become evidence."""
    if len(lines) != len(FILES):
        return None
    values: dict[str, str] = {}
    for line in lines:
        match = re.fullmatch(r"([0-9a-f]{64})  (/\S+)", line)
        if not match or match[2] not in FILES or match[2] in values:
            return None
        values[match[2]] = match[1]
    return values


def valid_baseline(values: object) -> bool:
    """Stored JSON must describe the same fixed file set as the live check."""
    return isinstance(values, dict) and values.keys() == set(FILES) and all(
        isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value)
        for value in values.values()
    )
