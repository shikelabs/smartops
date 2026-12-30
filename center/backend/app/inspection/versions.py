"""Offline version ordering for vendor package metadata. Never invoke a package manager."""
import re


def _cmp(left, right) -> int:
    return (left > right) - (left < right)


def _deb(left: str, right: str) -> int:
    # Debian Policy §5.6.12. A tilde precedes even the end of a segment.
    def order(s):
        if not s or s[0].isdigit():
            return 0
        if s[0] == "~":
            return -1
        return ord(s[0]) + (0 if s[0].isalpha() else 256)

    while left or right:
        while (left and not left[0].isdigit()) or (right and not right[0].isdigit()):
            if result := _cmp(order(left), order(right)):
                return result
            left, right = left[1:], right[1:]
        a, b = re.match(r"\d*", left)[0], re.match(r"\d*", right)[0]
        if result := _cmp(int(a or 0), int(b or 0)):
            return result
        left, right = left[len(a):], right[len(b):]
    return 0


def _rpm(value: str) -> list[tuple]:
    # rpm-version(7). End sorts between tilde and caret. Explicit separators
    # delimit segments, but never participate in comparisons themselves.
    parts = []
    for token in re.findall(r"\d+|[A-Za-z]+|[~^]", value):
        if token in "~^":
            parts.append((-1 if token == "~" else 1,))
        elif token[0].isdigit():
            parts.append((3, int(token)))
        else:
            parts.append((2, token))
    return [*parts, (0,)]


def _split(manager: str, value: str) -> tuple[int, str, str]:
    if manager not in ("rpm", "deb") or len(value) > 160:
        raise ValueError
    epoch, _, body = value.partition(":") if ":" in value else ("0", "", value)
    version, _, revision = body.rpartition("-") if "-" in body else (body, "", "")
    if (not re.fullmatch(r"[0-9]{1,10}", epoch) or not version or body.endswith("-")
            or not re.fullmatch(r"[A-Za-z0-9.+~:-]+" if manager == "deb" else r"[A-Za-z0-9._+~^]+", version)
            or not re.fullmatch(r"[A-Za-z0-9.+~]*" if manager == "deb" else r"[A-Za-z0-9._+~^]*", revision)):
        raise ValueError
    return int(epoch), version, revision


def compare(manager: str, installed: str, fixed: str) -> int:
    a, x, r = _split(manager, installed)
    b, y, s = _split(manager, fixed)
    if a != b:
        return _cmp(a, b)
    if manager == "deb":
        return _deb(x, y) or _deb(r or "0", s or "0")
    return _cmp(_rpm(x), _rpm(y)) or _cmp(_rpm(r), _rpm(s))
