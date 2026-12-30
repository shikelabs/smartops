"""The database owns receipts. No result payload belongs on the message broker."""
from contextlib import nullcontext
from importlib import import_module
from unittest.mock import Mock

import pytest


@pytest.mark.parametrize("module,task,handler,worker,queue,retries", [
    ("worker.collection", "run_collection_job_task", "execute_collection_run_message",
     "run_collection_job_worker", "default", None),
    ("worker.collection", "run_asset_discovery_task", "execute_asset_discovery_message",
     "run_asset_discovery_job", "default", None),
    ("worker.notifications", "send_incident_notification_task", "execute_incident_notification_message",
     "send_incident_notification", "default", 3),
    ("agents.worker", "run_agent_task_message", "execute_agent_task_message",
     "run_agent_task_worker", "agent-runtime", 0),
    ("worker.actions", "run_action_task_message", "execute_action_task_message",
     "run_action_task_worker", "agent-actions", 0),
])
def test_registered_actor_discards_only_the_return_value(module, task, handler, worker, queue, retries, monkeypatch):
    source = import_module(f"center.backend.app.{module}")
    actor = getattr(source, task)
    assert actor.actor_name == handler and actor.queue_name == queue
    assert actor.options.get("max_retries") == retries
    assert not actor.options.get("store_results")
    if module == "worker.collection":
        monkeypatch.setattr(source, "SessionLocal", nullcontext)
        monkeypatch.setattr(source, "get_collection_executor", lambda _: None)
        monkeypatch.setattr(source, "get_raw_log_store", lambda: None)
    if module == "agents.worker":
        monkeypatch.setattr(source, "get_agent_dispatcher", lambda _: None)
    result = {"status": "completed", "id": "fixture"}
    process = Mock(return_value=result)
    monkeypatch.setattr(source, worker, process)
    assert getattr(source, handler)("fixture") == result
    process.reset_mock()
    assert actor("fixture") is None
    process.assert_called_once()
    assert "fixture" in (*process.call_args.args, *process.call_args.kwargs.values())
    process.side_effect = RuntimeError("worker failed")
    with pytest.raises(RuntimeError, match="worker failed"):
        actor("fixture")
    assert process.call_count == 2
