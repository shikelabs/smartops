"""Compare three blinded reviews of the same cases. No network, logs or model input."""
from __future__ import annotations

import argparse
import json
import math
from pathlib import Path
import re
from statistics import median

_METHODS = ("manual", "single", "bounded")
_MEASUREMENTS = ("time_ms", "model_cost_microusd", "model_calls", "followups", "claims", "supported",
                 "counter_cited", "gaps_reported")
_REFERENCES = ("counter_available", "gaps_expected")
_LABELS = {"risk", "benign"}


def _check(case: dict, seen: set[str]) -> None:
    if (not isinstance(case, dict) or set(case) != {"case_id", "truth", *_REFERENCES, *_METHODS}
            or any(type(case[k]) is not int or not 0 <= case[k] <= 1000 for k in _REFERENCES)
            or not isinstance(case["case_id"], str) or not re.fullmatch(r"case-[0-9]{1,9}", case["case_id"])
            or case["case_id"] in seen or not isinstance(case["truth"], str) or case["truth"] not in _LABELS):
        raise ValueError("Invalid or duplicate case")
    seen.add(case["case_id"])
    for method in _METHODS:
        row = case[method]
        if (not isinstance(row, dict) or set(row) != {"verdict", *_MEASUREMENTS}
                or not isinstance(row["verdict"], str) or row["verdict"] not in _LABELS | {"unknown"}
                or any(type(row[key]) is not int or not 0 <= row[key] <= 10**12 for key in _MEASUREMENTS)
                or row["counter_cited"] > case["counter_available"] or row["gaps_reported"] > case["gaps_expected"]
                or row["supported"] > row["claims"] or row["time_ms"] == 0):
            raise ValueError("Invalid measurement")
        calls, rounds = row["model_calls"], row["followups"]
        if (method == "manual" and (calls or rounds or row["model_cost_microusd"])
                or method == "single" and (calls != 1 or rounds)
                or method == "bounded" and (rounds > 2 or not rounds < calls <= 4)):
            raise ValueError("Incompatible review method")


def _rate(n: int, denominator: int) -> float | None:
    return round(n / denominator, 6) if denominator else None


def compare(cases: list[dict]) -> dict:
    if not isinstance(cases, list) or not cases:
        raise ValueError("Expected paired cases")
    seen: set[str] = set()
    for case in cases:
        _check(case, seen)
    results = {}
    positives = sum(case["truth"] == "risk" for case in cases)
    counters = sum(case["counter_available"] for case in cases)
    gaps = sum(case["gaps_expected"] for case in cases)
    for method in _METHODS:
        rows = [case[method] for case in cases]
        times = sorted(row["time_ms"] for row in rows)
        false_positives = sum(c["truth"] == "benign" and c[method]["verdict"] == "risk" for c in cases)
        false_negatives = sum(c["truth"] == "risk" and c[method]["verdict"] == "benign" for c in cases)
        unknown = sum(row["verdict"] == "unknown" for row in rows)
        results[method] = {
            "cases": len(rows), "risks": positives, "benign": len(rows) - positives,
            "false_positives": false_positives, "false_negatives": false_negatives,
            "false_positive_rate": _rate(false_positives, len(rows) - positives),
            "false_negative_rate": _rate(false_negatives, positives),
            "unknown": unknown, "unknown_rate": _rate(unknown, len(rows)),
            "unknown_risks": sum(c["truth"] == "risk" and c[method]["verdict"] == "unknown" for c in cases),
            "evidence_support": _rate(sum(row["supported"] for row in rows), sum(row["claims"] for row in rows)),
            "unsupported_claims": sum(row["claims"] - row["supported"] for row in rows),
            "counter_recall": _rate(sum(row["counter_cited"] for row in rows), counters),
            "gap_recall": _rate(sum(row["gaps_reported"] for row in rows), gaps),
            "median_ms": median(times), "p95_ms": times[math.ceil(0.95 * len(times)) - 1],
            "total_model_cost_microusd": sum(row["model_cost_microusd"] for row in rows),
            "model_calls": sum(row["model_calls"] for row in rows), "followups": sum(row["followups"] for row in rows),
        }
    return results


def _unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("Duplicate key")
    return obj


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("samples", type=Path)
    args = parser.parse_args()
    try:
        data = compare(json.loads(args.samples.read_text(encoding="utf-8"), object_pairs_hook=_unique))
    except (OSError, ValueError, RecursionError):
        parser.exit(2, "样本缺失或格式无效。 / Missing or invalid paired samples.\n")
    print(json.dumps(data, indent=2))
