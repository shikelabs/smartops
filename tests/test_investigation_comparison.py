"""Only blinded aggregate evaluator inputs may leave this comparison."""
from copy import deepcopy
import json
import subprocess
import sys

import pytest


def _reviews():
    scenarios = []
    for number, (truth, verdict) in enumerate((("risk", "benign"), ("benign", "risk"), ("risk", "unknown")), 1):
        result = {"verdict": verdict, "time_ms": number * 1000, "claims": 2, "supported": 1,
                  "model_cost_microusd": 500, "model_calls": 1, "followups": 0,
                  "counter_cited": 0, "gaps_reported": 0}
        scenarios.append({
            "case_id": f"case-{number}", "truth": truth, "counter_available": 0, "gaps_expected": 0,
            "manual": {**result, "model_cost_microusd": 0, "model_calls": 0},
            "single": dict(result),
            "bounded": {**result, "model_calls": 2, "supported": 2, "verdict": truth, "followups": 1},
        })
    return scenarios


def test_counter_evidence_and_gap_quality_cannot_be_inflated():
    from scripts.compare_investigations import compare

    cases = _reviews()
    for case in cases:
        case.update(counter_available=2, gaps_expected=1)
        for method in ("manual", "single", "bounded"):
            case[method].update(counter_cited=1, gaps_reported=1 if method == "bounded" else 0)
    results = compare(cases)
    assert results["bounded"]["counter_recall"] == 0.5
    assert results["single"]["gap_recall"] == 0 and results["bounded"]["gap_recall"] == 1
    assert results["bounded"]["unsupported_claims"] == 0
    assert results["manual"]["unsupported_claims"] == 3
    for field in ("counter_cited", "gaps_reported"):
        invalid = deepcopy(cases)
        invalid[0]["single"][field] = 3
        with pytest.raises(ValueError):
            compare(invalid)


def test_compare_identical_samples_without_treating_unknown_as_correct():
    from scripts.compare_investigations import compare

    records = _reviews()
    output = compare(records)
    assert "case-1" not in str(output)
    manual = output["manual"]
    assert manual["cases"] == 3 and manual["unknown"] == 1
    assert manual["false_positives"] == manual["false_negatives"] == 1
    assert manual["false_positive_rate"] == 1 and manual["false_negative_rate"] == 0.5
    assert manual["unknown_rate"] == 0.333333
    assert manual["evidence_support"] == 0.5
    assert manual["gap_recall"] is None and manual["counter_recall"] is None
    assert manual["median_ms"] == 2000 and manual["p95_ms"] == 3000
    assert output["single"]["total_model_cost_microusd"] == 1500
    assert output["bounded"]["evidence_support"] == 1 and output["bounded"]["false_negatives"] == 0
    assert compare(records[:1])["manual"]["false_positive_rate"] is None


@pytest.mark.parametrize("invalid", [
    "extra", "absent", "mismatch", "negative", "fraction", "too_many", "duplicated", "bad_id",
    "over_budget", "invalid_time", "no_data", "bad_label", "bool", "unauthorized", "missing_second_call",
])
def test_comparison_rejects_mixed_samples_and_invalid_fields(invalid):
    from scripts.compare_investigations import compare

    records = _reviews()
    case = records[0]
    if invalid == "extra": case["single"]["prompt"] = "private"
    if invalid == "absent": del case["single"]
    if invalid == "mismatch": case["bounded"]["case_id"] = "case-888"
    if invalid == "negative": case["single"]["model_cost_microusd"] = -1
    if invalid == "fraction": case["manual"]["claims"] = 0.4
    if invalid == "too_many": case["bounded"]["supported"] = 3
    if invalid == "duplicated": records.append(deepcopy(case))
    if invalid == "bad_id": case["case_id"] = "server.example"
    if invalid == "over_budget": case["bounded"]["followups"] = 3
    if invalid == "invalid_time": case["bounded"]["time_ms"] = float("nan")
    if invalid == "no_data": records = []
    if invalid == "bad_label": case["truth"] = "maybe"
    if invalid == "bool": case["manual"]["time_ms"] = True
    if invalid == "unauthorized": case["single"]["followups"] = 1
    if invalid == "missing_second_call": case["bounded"]["model_calls"] = 1
    with pytest.raises(ValueError):
        compare(records)


def test_cli_rejects_duplicate_json_keys_without_echoing_input(tmp_path):
    sample = tmp_path / "trial.json"
    sample.write_text(json.dumps(_reviews()))
    args = [sys.executable, "-m", "scripts.compare_investigations", str(sample)]
    report = subprocess.run(args, check=True, capture_output=True, text=True)
    assert json.loads(report.stdout)["bounded"]["cases"] == 3
    sample.write_text(sample.read_text().replace('"case_id": "case-1"', '"case_id":"private","case_id":"case-1"'))
    rejected = subprocess.run(args, capture_output=True, text=True)
    assert rejected.returncode != 0 and "private" not in rejected.stderr and not rejected.stdout
