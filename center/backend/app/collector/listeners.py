"""Count TCP bind scopes on an explicitly enrolled Linux host. Never retain socket addresses."""
from __future__ import annotations

import re

TEMPLATE_ID = "linux_tcp_listeners"
SOURCE = "tcp_listener_counts_v1"

# Aggregate on the enrolled host. Reject unknown layouts and failed reads.
# Never pass a socket listing or an error message back to Center.
_COMMAND = r"""
sample=$(LC_ALL=C ss -H -lnt 2>&1) || exit 1
printf '%s\n' "$sample" | LC_ALL=C awk '
NF == 0 { next }
{
    if ($1 != "LISTEN" || NF != 5 || $2 !~ /^[0-9]+$/ || $3 !~ /^[0-9]+$/ || $4 !~ /:[0-9]+$/) {
        invalid=1
        next
    }
    a=$4
    sub(/:[0-9]+$/, "", a)
    sub(/%[[:alnum:]_.-]+/, "", a)
    if (a == "*" || a == "0.0.0.0" || a == "[::]" || a == "::") wildcard++
    else if (a == "[::1]" || a == "::1" || a ~ /^127[.][0-9]+[.][0-9]+[.][0-9]+$/ ||
             a ~ /^\[::ffff:127[.][0-9]+[.][0-9]+[.][0-9]+\]$/) loopback++
    else if (a ~ /^[0-9]+[.][0-9]+[.][0-9]+[.][0-9]+$/ || a ~ /^\[[0-9a-fA-F:.]+\]$/) specific++
    else invalid=1
}
END {
    if (invalid) exit 1
    printf "wf_tcp_v1 %d %d %d\n", loopback, specific, wildcard
}' 2>/dev/null
""".strip()

TEMPLATE = {
    "id": TEMPLATE_ID,
    "target_asset_types": ["host_linux"],
    "requires_explicit_job": True,
    "commands": [{
        "id": "count_tcp_bind_scopes", "command": _COMMAND, "source_type": SOURCE, "timeout": 10,
    }],
}


def parse_counts(value: str) -> dict[str, int] | None:
    match = re.fullmatch(r"wf_tcp_v1 ([0-9]{1,7}) ([0-9]{1,7}) ([0-9]{1,7})\n?", value)
    if not match:
        return None
    return {name: int(count) for name, count in zip(("loopback", "specific", "wildcard"), match.groups(), strict=True)}
