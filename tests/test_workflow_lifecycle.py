from unittest.mock import Mock

import pytest

from core.component_audit import audit
from core.stage_base import StageBase
from core.storage import Storage
from core.workflow_orchestrator import WorkflowOrchestrator
from core.workflow_state import WorkflowState


class SyntheticStage(StageBase):
    def __init__(self, name, action):
        super().__init__()
        self.name = name
        self.action = action

    def execute(self, state):
        with audit(state, "synthetic", "1"):
            self.action(state)
        return state


@pytest.fixture
def pipeline(tmp_path, monkeypatch):
    monkeypatch.setattr("core.workflow_orchestrator.PluginManager", Mock())
    runner = WorkflowOrchestrator(quiet=True, data_dir=str(tmp_path))
    assert isinstance(runner.storage, Storage)
    state = WorkflowState(target="example.test")
    state.run_id = runner.storage.create_run(state.target, {}, {})
    return runner, state


def test_checkpoint_before_end(pipeline):
    runner, state = pipeline
    seen = []

    def observe(s):
        seen.append(runner.storage.load_run_by_id(s.run_id)[1]["workflow_status"])

    runner._build_pipeline = Mock(return_value=[
        SyntheticStage("first", Mock()), SyntheticStage("last", observe)])
    runner.run(state.target, state=state)
    assert seen == ["running"]
    assert runner.storage.load_run_by_id(state.run_id)[1]["workflow_status"] == "done"


@pytest.mark.parametrize("interrupt", [True, False])
def test_abort_checkpoint(pipeline, interrupt):
    runner, state = pipeline
    unused = Mock()

    def stop(s):
        if interrupt:
            raise KeyboardInterrupt()
        s.abort("synthetic")

    runner._build_pipeline = Mock(return_value=[
        SyntheticStage("first", stop), SyntheticStage("last", unused)])
    if interrupt:
        with pytest.raises(KeyboardInterrupt):
            runner.run(state.target, state=state)
    else:
        runner.run(state.target, state=state)
    unused.assert_not_called()
    saved = runner.storage.load_run_by_id(state.run_id)[1]
    assert saved["workflow_status"] == "error"
    assert saved["aborted"]
    assert saved["stage_statuses"]["last"]["status"] == "skipped"
    if interrupt:
        first = saved["stage_statuses"]["first"]
        assert first["status"] == "error"
        assert first["metrics"]["components"][0]["error"] == "KeyboardInterrupt"
        assert first["finished_at"]


def test_final_checkpoint_failure(pipeline, monkeypatch):
    runner, state = pipeline
    runner._build_pipeline = Mock(return_value=[SyntheticStage("first", Mock())])
    save = runner.storage.checkpoint_workflow

    def checkpoint(s):
        if not s.pipeline_running and not s.aborted:
            raise OSError("synthetic")
        save(s)

    monkeypatch.setattr(runner.storage, "checkpoint_workflow", checkpoint)
    with pytest.raises(OSError, match="synthetic"):
        runner.run(state.target, state=state)
    saved = runner.storage.load_run_by_id(state.run_id)[1]
    assert saved["workflow_status"] == "error"
    assert saved["abort_reason"] == "OSError"
