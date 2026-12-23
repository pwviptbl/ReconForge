"""Reproduz apenas as proporções de falha da execução 1867, sem rede."""
import json
from collections import Counter
from pathlib import Path
from unittest.mock import Mock

from core.plugin_base import PluginResult
from core.stages.stage_recon import StageRecon
from core.stages.stage_report import StageReport
from core.workflow_orchestrator import WorkflowOrchestrator
from core.workflow_state import WorkflowState
from utils.ai_reporter import validate_response


def test_run_1867_partial_and_truncated_report(tmp_path, monkeypatch):
    names = [f"synthetic_{i}" for i in range(23)]
    manager = Mock(plugins=dict.fromkeys(names, object()))

    def result(name, *_):
        index = names.index(name)
        error = "synthetic" if index in (20, 21) else None
        return PluginResult(index < 20, name, 0, {}, error=error)

    manager.execute_plugin.side_effect = result
    monkeypatch.setattr("core.workflow_orchestrator.PluginManager", lambda: manager)
    runner = WorkflowOrchestrator(quiet=True, data_dir=str(tmp_path))
    state = WorkflowState(target="example.invalid")
    state.run_id = runner.storage.create_run(state.target, {}, {})
    stage = StageRecon(manager, names)
    report = StageReport(tmp_path)
    fragment = "A postura de risco do alvo é **concent"
    monkeypatch.setattr(report, "_build_ai_report",
                        lambda _: validate_response("together", "mock", fragment, None))
    monkeypatch.setattr(runner, "_build_pipeline", lambda _: [stage, report])
    runner.run(state.target, state=state)

    saved = runner.storage.load_run_by_id(state.run_id)[1]
    assert saved["workflow_status"] == state.workflow_status == "partial"
    recon = saved["stage_statuses"][stage.name]
    assert recon["status"] == saved["stage_statuses"][report.name]["status"] == "partial"
    records = recon["metrics"]["components"]
    assert Counter(r["status"] for r in records) == {"done": 20, "error": 3}
    assert Counter(r["error"] for r in records if r["error"]) == {
        "plugin_error": 2, "failure_without_error": 1}
    md = Path(saved["report_path"])
    payload = json.loads(md.with_suffix(".json").read_text())
    assert payload["ai_report"]["generated"] is False
    assert payload["ai_report"]["error"] == "invalid_sections"
    assert fragment not in md.read_text()
    assert fragment not in json.dumps(payload, ensure_ascii=False)
