"""A burst or a receipt for other targets cannot satisfy the 100-host field schedule."""
from datetime import datetime, timedelta, timezone

import pytest

from tests.test_inspection_profiles import enroll, fleet


def _report():
    runs = []
    start = datetime(2026, 12, 30, 10, tzinfo=timezone.utc)
    for name, hours, n in (("fast", range(0, 120, 5), 4), ("security", range(1, 120, 30), 6),
                           ("software", [12], 3), ("daily", [24], 4)):
        for minutes in hours:
            at = start + timedelta(minutes=minutes)
            runs.append({"tier": name, "source": "schedule" if name in {"fast", "security"} else "manual",
                         "created": at, "ended": at + timedelta(seconds=20), "queue_wait_ms": 30,
                         "duration_ms": 19950, "queued_count": 0, "hosts": 100, "ssh_connections": 100,
                         "complete": True, "receipts": n * 100})
    return start, runs


@pytest.mark.parametrize("problem", ["missing", "burst", "duplicate", "incomplete", "wrong_hosts", "late",
                                     "backlog", "failed", "underread", "actions", "missing_software", "wrong_trigger"])
def test_field_gate_requires_on_time_complete_independent_windows(problem):
    from tests.verify_inspection_capacity import evaluate
    start, runs = _report()
    end = start + timedelta(hours=2)
    assert evaluate(runs, start, end)["passed"]
    actions = 0
    if problem == "missing":
        runs.pop(8)
    elif problem == "burst":
        runs[1]["created"] = start + timedelta(seconds=1)
    elif problem == "duplicate":
        runs += [runs[3]]
    elif problem == "incomplete":
        runs[5]["receipts"] -= 1
    elif problem == "wrong_hosts":
        runs[2]["hosts"] = 99
    elif problem == "late":
        runs[1]["ended"] = start + timedelta(minutes=10)
    elif problem == "backlog":
        runs[-1]["queued_count"] += 1
    elif problem == "failed":
        runs[2]["complete"] = False
    elif problem == "underread":
        runs[14]["ssh_connections"] -= 1
    elif problem == "actions":
        actions = 1
    elif problem == "wrong_trigger":
        runs[13]["source"] = "manual"
    else:
        runs.pop(-2)
    assert not evaluate(runs, start, end, actions=actions)["passed"]
    assert not evaluate(_report()[1], start, end - timedelta(seconds=1))["passed"]


def test_full_enrollment_staggers_every_tier_without_changing_cadence(fleet):
    from sqlalchemy import select
    from center.backend.app.inspection.catalog import TIERS
    from center.backend.app.models import CollectionJob
    from center.backend.app.services.collection_jobs import validate_collection_schedule

    admin, _, sessions = fleet
    profile = enroll(admin, tiers=list(TIERS))
    day = datetime(2027, 1, 1, tzinfo=timezone.utc)
    minutes = set()
    with sessions() as db:
        for tier, key in profile["jobs"].items():
            schedule = db.get(CollectionJob, key).schedule
            previous = day - timedelta(seconds=1)
            count = 1440 // TIERS[tier].interval_minutes
            for index in range(count):
                at = validate_collection_schedule(schedule, "UTC", after=previous)
                assert day <= at < day + timedelta(days=1) and at not in minutes
                if index:
                    assert at - previous == timedelta(minutes=TIERS[tier].interval_minutes)
                minutes.add(at)
                previous = at
    assert len(minutes) == 1205


def test_opt_in_web_lab_requires_a_complete_window_for_every_host():
    from tests.verify_inspection_capacity import evaluate

    start, rows = _report()
    end = start + timedelta(hours=2)
    for base in list(rows):
        if base["tier"] == "fast":
            rows.append({**base, "tier": "nginx", "receipts": 100,
                         "created": base["created"] + timedelta(minutes=3),
                         "ended": base["ended"] + timedelta(minutes=3)})
    assert evaluate(rows, start, end, web=["nginx"])["passed"]
    assert not evaluate(rows[:-1], start, end, web=["nginx"])["passed"]
    assert not evaluate(rows[:-1] + [rows[-2]], start, end, web=["nginx"])["passed"]
    assert not evaluate(rows, start, end)["passed"]
    all_web = ["nginx", "apache", "caddy"]
    for base in list(rows):
        if base["tier"] == "nginx":
            rows.extend([{**base, "tier": name} for name in ["caddy", "apache"]])
    assert evaluate(rows, start, end, web=all_web)["passed"]
    assert not evaluate(rows[:-1], start, end, web=all_web)["passed"]
    assert not evaluate(rows, start, end, web=["nginx"])["passed"]


def test_advisory_lab_requires_one_shared_digest_for_two_software_tiers(fleet, tmp_path):
    from sqlalchemy import select
    from center.backend.app.models import InspectionDigest
    from tests.test_inspection_inventory import collect
    from tests.verify_inspection_capacity import install_catalog, review_matches, replies

    admin, _, sessions = fleet
    names = ["host", "node"]
    with sessions() as db:
        install_catalog(db, tmp_path, 50)
    jobs = enroll(admin, asset_ids=names, tiers=["software", "daily"])["jobs"]
    for job in jobs.values():
        assert collect(sessions, tmp_path, job, replies(50))["status"] == "success"
    with sessions() as db:
        metrics = review_matches(db, names, 50)
        assert metrics == {"catalog_ok": True, "advisory_matches": 96, "kev_critical": 2, "digests": 1}
        assert not review_matches(db, ["host", "another"], 50)["catalog_ok"]
        assert not review_matches(db, names, 51)["catalog_ok"]
        digest = db.scalar(select(InspectionDigest))
        digest.findings = dict(list(digest.findings.items())[:1])
        db.flush()
        assert not review_matches(db, names, 50)["catalog_ok"]


def test_capacity_requires_usable_evidence_even_after_all_tasks_succeeded(fleet, tmp_path):
    from tests.test_inspection_inventory import collect
    from tests.test_inspection_health import stats
    from tests.verify_inspection_capacity import review_coverage, replies, sample

    admin, _, sessions = fleet
    names = ["host", "node"]
    jobs = enroll(admin, asset_ids=names)["jobs"]
    answers = replies(50)
    for i, tier in enumerate(("fast", "security", "software", "daily", "fast", "security")):
        answers.update({key: sample(key, answers) for key in ("system_events", "authentication")})
        answers["resources"] = stats(i, memory=500)
        assert collect(sessions, tmp_path, jobs[tier], answers)["status"] == "success"
        if tier == "daily":
            with sessions() as db:
                assert review_coverage(db, names)["complete_hosts"] == 0
    with sessions() as db:
        assert review_coverage(db, names) == {"complete_hosts": 2, "coverage_ok": True}
        assert not review_coverage(db, ["host", "unexpected"])["coverage_ok"]
