"""Exercise log persistence through the production result writer on both supported databases."""

from dataclasses import replace
from datetime import timedelta
from statistics import median
from time import perf_counter

import pytest
from sqlalchemy import event, func, select

from center.backend.app.collector.runner import CollectionResult, FileRawLogStore
from center.backend.app.models import Asset, CollectionJob, LogEvent
from center.backend.app.services.collection_results import persist_collection_result


def _prepare(session):
    session.add(Asset(asset_id="web", hostname="web", ip="192.0.2.55", asset_type="nginx"))
    session.add(CollectionJob(job_id="web", name="test", asset_ids=["web"], template_id="nginx_basic_collect"))
    session.flush()


def _result(tmp_path, run, count):
    events = FileRawLogStore(tmp_path).write_command_output(
        run, "web", "nginx", "nginx_error_log", "\n".join(f"example log record {i}" for i in range(count)), "",
    )
    return CollectionResult(run, "web", "success", events, 1, 0)


def test_collection_event_queries_are_bounded_for_fresh_and_replayed_evidence(
    tmp_path, wardfinch_sessions, monkeypatch,
):
    monkeypatch.setenv("SMARTOPS_AGENT_RUNTIME_MODE", "off")
    timings = {"new": [], "replay": []}
    counts = []

    def observe(conn, cursor, statement, parameters, context, executemany):
        if statement.lstrip().startswith("SELECT") and "FROM log_events" in statement:
            counts[-1] += 1

    with wardfinch_sessions() as session:
        _prepare(session)
        connection = session.connection()
        event.listen(connection, "before_cursor_execute", observe)
        try:
            for index in range(5):
                result = _result(tmp_path, f"batch-{index}", 1000)
                for phase in timings:
                    counts.append(0)
                    start = perf_counter()
                    assert persist_collection_result(session, "web", result, commit=False) == []
                    timings[phase].append((perf_counter() - start) * 1000)
        finally:
            event.remove(connection, "before_cursor_execute", observe)
        assert session.scalar(select(func.count()).select_from(LogEvent)) == 5000
        print(connection.dialect.name, "median ms / 1000 lines",
              {key: round(median(values), 2) for key, values in timings.items()}, "reads", counts)
        # Count round trips, never enforce a wall-clock threshold on a developer's machine.
        assert max(counts) <= 2


def test_replayed_evidence_preserves_the_first_citation_and_rejects_conflicts(tmp_path, wardfinch_sessions):
    with wardfinch_sessions() as session:
        _prepare(session)
        result = _result(tmp_path, "original", 1)
        [first] = result.events
        duplicate = replace(first, timestamp=first.timestamp + timedelta(hours=1), raw_block_path="other")
        persist_collection_result(session, "web", replace(result, events=[first, duplicate]), commit=False)
        persist_collection_result(session, "web", replace(result, events=[duplicate]), commit=False)
        stored = session.scalars(select(LogEvent)).one()
        assert stored.timestamp.replace(tzinfo=None) == first.timestamp.replace(tzinfo=None)
        assert stored.raw_block_path == first.raw_block_path
        with pytest.raises(ValueError, match="Conflicting log event identity"):
            persist_collection_result(session, "web", replace(result, events=[replace(first, message="other")]),
                                      commit=False)


def test_conflicting_identity_inside_one_batch_is_rejected(tmp_path, wardfinch_sessions):
    with wardfinch_sessions() as session:
        _prepare(session)
        result = _result(tmp_path, "conflict", 1)
        [first] = result.events
        with pytest.raises(ValueError, match="Conflicting log event identity"):
            persist_collection_result(session, "web", replace(result, events=[first, replace(first, asset_id="other")]),
                                      commit=False)
