"""Local, read-only host posture. Never transfer account lists, public keys or firewall rules."""
from __future__ import annotations

import re

from center.backend.app.collector import listeners
from center.backend.app.inspection.health import integer, previous_checks
from center.backend.app.inspection.signals import Signal

_DIGEST = re.compile(r"[0-9a-f]{64}")
_FILES = ("hosts", "passwd", "group", "sshd")
_COMMON = r"""
command -v sha256sum >/dev/null || exit 44
summarize_file() {
    if ! test -e "$2"; then
        printf '%s\tmissing\t-\t-\n' "$1"
    elif ! test -f "$2" || ! test -r "$2" || test -L "$2"; then
        printf '%s\tdenied\t-\t-\n' "$1"
    else
        mode=$(stat -c '%a' -- "$2") || exit 43
        hash=$(sha256sum <"$2") || exit 43
        printf '%s\tok\t%s\t%s\n' "$1" "$mode" "${hash%% *}"
    fi
}
"""
# Only local users and the two conventional local administrative groups. The SSH
# authorization evidence is deliberately scoped to the account doing this read.
ACCOUNTS = _COMMON + r"""
test -r /etc/passwd && test -r /etc/group || exit 43
summarize() {
    count=$(printf '%s\n' "$2" | awk 'NF {n++} END{print n+0}') || exit 1
    hash=$(printf '%s\n' "$2" | sort -u | sha256sum) || exit 1
    printf '%s\t%s\t%s\n' "$1" "$count" "${hash%% *}"
}
users=$(awk -F: 'NF==7 {print $1":"$3":"$4":"$7}' /etc/passwd) || exit 1
admins=$(awk -F: '($1=="sudo" || $1=="wheel") && NF==4 {
    n=split($4,a,","); for(i=1;i<=n;i++) if (a[i]!="") print $1":"a[i]
}' /etc/group) || exit 1
summarize users "$users"
summarize admins "$admins"
awk -F: 'NF==7 && $3=="0" {n++} END {print "uid_zero\t"n+0}' /etc/passwd || exit 1
case "$HOME" in
    /*) summarize_file keys "$HOME/.ssh/authorized_keys";;
    *) printf 'keys\tdenied\t-\t-\n';;
esac
"""
FILE_POLICY = _COMMON + r"""
summarize_file hosts /etc/hosts
summarize_file passwd /etc/passwd
summarize_file group /etc/group
summarize_file sshd /etc/ssh/sshd_config
"""
SSH_POLICY = r"""
test -e /etc/ssh/sshd_config || exit 44
test -r /etc/ssh/sshd_config && test -f /etc/ssh/sshd_config || exit 43
awk '
BEGIN {split("permitrootlogin passwordauthentication pubkeyauthentication permitemptypasswords",k)
       split("root password publickey empty",a)}
{ sub(/#.*/,""); gsub(/=/," "); directive=tolower($1)
  if (directive=="include" || directive=="match") complex=1
  if (directive=="match") scope=1
  if (!scope) for(i=1;i<=4;i++) if (directive==k[i] && v[i]=="") v[i]=tolower($2)
}
END { for(i=1;i<=4;i++) print a[i]"\t"(v[i]==""?"unknown":v[i])
      print "complex\t"complex+0 }' /etc/ssh/sshd_config
"""
NETWORK = r"""
command -v ss >/dev/null || exit 44
connections=$(ss -Hnt state established) || exit 43
printf '%s\n' "$connections" | awk 'NF {n++} END {print "connections\t"n+0}'
kind=unsupported
if command -v nft >/dev/null; then
    if policy=$(nft -s list ruleset 2>/dev/null); then kind=nft; else kind=denied; fi
elif command -v iptables-save >/dev/null; then
    if policy=$(iptables-save 2>/dev/null); then kind=iptables; else kind=denied; fi
fi
case "$kind" in
    nft|iptables)
        hash=$(printf '%s\n' "$policy" | awk '!/^#/ {print}' | sha256sum) || exit 1
        printf 'firewall\t%s\t%s\n' "$kind" "${hash%% *}";;
    *) printf 'firewall\t%s\t-\n' "$kind";;
esac
"""


def _rows(raw: str, keys):
    rows = {}
    for row in raw.splitlines():
        name, *parts = row.split("\t")
        if name not in keys or name in rows:
            raise ValueError
        rows[name] = parts
    if set(rows) != set(keys):
        raise ValueError
    return rows


def _file(fields):
    state, mode, digest = fields
    if state in {"missing", "denied"} and mode == digest == "-":
        return {"status": state}
    if state != "ok" or not re.fullmatch("[0-7]{1,4}", mode) or not _DIGEST.fullmatch(digest):
        raise ValueError
    return {"status": state, "mode": mode, "digest": digest}


def accounts(raw: str):
    rows = _rows(raw, ("users", "admins", "uid_zero", "keys"))
    uid_zero, = rows["uid_zero"]
    result = {"uid_zero": integer(uid_zero), "keys": _file(rows["keys"])}
    for kind in ("users", "admins"):
        count, digest = rows[kind]
        if not _DIGEST.fullmatch(digest):
            raise ValueError
        result[kind] = integer(count)
        result[kind + "_digest"] = digest
    if not 0 < result["uid_zero"] <= result["users"]:
        raise ValueError
    if result["keys"]["status"] == "denied":
        result["gaps"] = ["keys"]
    return result


def file_policy(raw: str):
    files = {k: _file(v) for k, v in _rows(raw, _FILES).items()}
    return {"files": files, "gaps": [k for k, v in files.items() if v["status"] != "ok"]}


def ssh_policy(raw: str):
    result = {}
    for name, parts in _rows(raw, ("root", "password", "publickey", "empty", "complex")).items():
        value, = parts
        allowed = {"yes", "no", "unknown"}
        if name == "root":
            allowed |= {"without-password", "prohibit-password", "forced-commands-only"}
        elif name == "complex":
            allowed = {"0", "1"}
        if value not in allowed:
            raise ValueError
        result[name] = value
    result["gaps"] = [k for k, v in result.items() if v == "unknown" or (k == "complex" and v == "1")]
    return result


def network_policy(raw: str):
    rows = _rows(raw, ("connections", "firewall"))
    count, = rows["connections"]
    source, digest = rows["firewall"]
    result = {"connections": integer(count), "firewall": source}
    if source in {"nft", "iptables"} and _DIGEST.fullmatch(digest):
        result["digest"] = digest
    elif source in {"denied", "unsupported"} and digest == "-":
        result["gaps"] = ["firewall"]
    else:
        raise ValueError
    return result


def bindings(raw: str):
    result = listeners.parse_counts(raw)
    if result is None:
        raise ValueError
    return result


CHECKS = {
    "accounts": (ACCOUNTS, accounts, 12),
    "ssh_policy": (SSH_POLICY, ssh_policy, 10),
    "file_policy": (FILE_POLICY, file_policy, 10),
    "bindings": ("command -v ss >/dev/null || exit 44\n" + listeners.TEMPLATE["commands"][0]["command"], bindings, 10),
    "network_policy": (NETWORK, network_policy, 15),
}


def evaluate(db, assignment, data):
    signals = []
    accounts = data.get("accounts", {})
    if accounts.get("uid_zero", 0) > 1:
        signals.append(Signal("extra_uid_zero", "accounts", "high", {"count": accounts["uid_zero"]}))
    files = data.get("file_policy", {}).get("files", {})
    for key, evidence in {**files, "keys": accounts.get("keys", {})}.items():
        if "mode" in evidence and int(evidence["mode"], 8) & 0o022:
            signals.append(Signal("file_writable", "accounts" if key == "keys" else "file_policy", "high",
                                  {"mode": evidence["mode"]}, key))
    for field in ("root", "empty"):
        if data.get("ssh_policy", {}).get(field) == "yes":
            signals.append(Signal("ssh_" + field, "ssh_policy", "high", {"configured": "yes"}))
    if "network_policy" in data:
        last = previous_checks(db, assignment, "network_policy")
        previous = last[0].details.get("connections") if last else None
        count = data["network_policy"]["connections"]
        if previous is not None and count >= max(50, previous * 3):
            signals.append(Signal("connection_surge", "network_policy", "medium",
                                  {"previous": previous, "connections": count}))
    return signals
