from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from core.plugin_base import PluginResult
from core.stages.stage_recon import StageRecon
from core.stages.stage_report import StageReport
from core.storage import Storage
from core.workflow_state import WorkflowState
from utils.ai_reporter import AIReportResult


def records(state, stage):
    return {r["name"]: r for r in state.stage_statuses[stage.name].metrics["components"]}


@pytest.mark.parametrize("output,reason", [
    (None, "missing_result"),
    (PluginResult(False, "mock", 0, {}), "failure_without_error"),
    (PluginResult(False, "mock", 0, {}, "provider text"), "plugin_error"),
    (RuntimeError("test"), "RuntimeError"),
])
def test_failed_plugin(output, reason):
    manager = Mock(plugins={"mock": SimpleNamespace(version="2")})
    manager.execute_plugin.side_effect = [output]
    stage = StageRecon(manager, ["mock"])
    state = stage.run(WorkflowState(target="example.test"))
    record = records(state, stage)["mock"]
    assert record["error"] == reason
    assert record["version"] == "2"
    assert record["started_at"] <= record["finished_at"]
    assert record["duration_s"] >= 0
    assert state.workflow_status == record["status"] == "error"


def test_parallel_results():
    manager = Mock(plugins={"a": object(), "b": object()})
    manager.execute_plugin.side_effect = lambda name, *_: PluginResult(name == "a", name, 0, {})
    stage = StageRecon(manager, ["a", "b", "missing"])
    state = stage.run(WorkflowState(target="example.test"))
    assert {k: v["status"] for k, v in records(state, stage).items()} == {
        "a": "done", "b": "error", "missing": "skipped"}
    assert state.workflow_status == "partial"


@pytest.mark.parametrize("name", ["json", "sarif", "grc"])
def test_export_failure_checkpoint(tmp_path, monkeypatch, name):
    db = Storage(tmp_path / "synthetic.db")
    state = WorkflowState(target="example.test", run_id=db.create_run("example.test", {}, {}))
    stage = StageReport(tmp_path)
    monkeypatch.setattr(stage, "_build_ai_report", lambda _: AIReportResult())
    monkeypatch.setattr(stage, f"_save_{name}_report", Mock(side_effect=OSError()))
    stage.run(state)
    db.checkpoint_workflow(state)
    context = db.load_run_by_id(state.run_id)[1]
    saved = context["stage_statuses"][stage.name]
    assert saved["status"] == context["workflow_status"] == "partial"
    assert saved["metrics"]["components"] == list(records(state, stage).values())
    components = records(state, stage)
    assert components[name]["error"] == "OSError"
    assert components["ai"]["status"] == "skipped"
    for key in {"markdown", "json", "sarif", "grc"} - {name}:
        assert len(components[key]["sha256"]) == 64
        assert components[key]["integrity"] == "valid"


def test_invalid_output(tmp_path, monkeypatch):
    stage = StageReport(tmp_path)
    monkeypatch.setattr(stage, "_build_ai_report", lambda _: AIReportResult())
    monkeypatch.setattr(stage, "_save_json_report", lambda _, path: path.write_text("{"))
    state = stage.run(WorkflowState(target="example.test"))
    assert records(state, stage)["json"]["integrity"] == "invalid"
    assert state.workflow_status == "partial"


def test_cached_result():
    from core.stages.stage_detect import StageDetect

    storage = Mock()
    storage.get_cached_result.return_value = PluginResult(True, "mock", 1, {}).to_dict()
    manager = Mock(plugins={"mock": object()})
    stage = StageDetect(manager, ["mock"], storage, incremental=True)
    state = stage.run(WorkflowState(target="example.test"))
    manager.execute_plugin.assert_not_called()
    record = records(state, stage)["mock"]
    assert record["source"] == "cache" and not record["executed"]
    assert state.workflow_status == "done"


def test_no_report_written(tmp_path, monkeypatch):
    stage = StageReport(tmp_path)
    monkeypatch.setattr(stage, "_build_ai_report", lambda _: AIReportResult(generated=True, text="mock"))
    monkeypatch.setattr(stage, "_build_report", Mock(side_effect=OSError()))
    for name in ("json", "sarif", "grc"):
        monkeypatch.setattr(stage, f"_save_{name}_report", Mock(side_effect=OSError()))
    state = stage.run(WorkflowState(target="example.test"))
    assert state.workflow_status == "error"
    assert state.report_path is None
    assert not state.executed_stages


def test_unavailable():
    stage = StageRecon(None, ["mock"])
    state = stage.run(WorkflowState(target="example.test"))
    assert state.workflow_status == "skipped"
    assert not state.executed_stages


def test_raw_and_optional_ai(tmp_path, monkeypatch):
    stage = StageReport(tmp_path)
    monkeypatch.setattr(stage, "_build_ai_report", lambda _: AIReportResult(skipped_reason="disabled"))
    state = WorkflowState(target="example.test", plugin_results={"mock": {"success": True}})
    stage.run(state)
    assert records(state, stage)["plugins_raw"]["integrity"] == "valid"
    assert state.workflow_status == "done"
