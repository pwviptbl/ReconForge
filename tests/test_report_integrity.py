import errno
import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from core.stages.stage_report import StageReport
from core.workflow_state import WorkflowState
from utils import ai_reporter as ai


COMPLETE = "\n\n".join(f"{heading}\nTexto sintético." for heading in ai.HEADINGS)


@pytest.mark.parametrize("text,reason,error", [
    (COMPLETE, "stop", ""),
    (COMPLETE, "length", "token_limit"),
    (COMPLETE, None, "missing_finish_reason"),
    ("", "stop", "empty_response"),
    (ai.HEADINGS[0] + "\nA postura de risco do alvo é **concent", "stop", "invalid_sections"),
    (COMPLETE.rsplit("\n", 1)[0], "stop", "empty_section"),
    (COMPLETE + " **concent", "stop", "unfinished_markdown"),
])
def test_together(monkeypatch, text, reason, error):
    monkeypatch.setenv("TOGETHER_API_KEY", "mock")
    response = Mock(status_code=200)
    response.json.return_value = {"choices": [
        {"message": {"content": text}, "finish_reason": reason}]}
    monkeypatch.setattr(ai.requests, "post", Mock(return_value=response))
    result = ai.AIReportGenerator()._generate_with_together(WorkflowState(target="example.test"))
    assert result.generated == (not error)
    assert result.error == error
    assert result.text == ("" if error else text)
    assert result.received_chars == len(text)


@pytest.mark.parametrize("reason", ["MAX_TOKENS", "STOP", "SAFETY"])
def test_gemini(monkeypatch, reason):
    monkeypatch.setenv("GEMINI_API_KEY", "mock")
    monkeypatch.setattr(ai, "_GEMINI_AVAILABLE", True)
    monkeypatch.setattr(ai, "genai_types", Mock())
    sdk = Mock()
    monkeypatch.setattr(ai, "genai", sdk)
    sdk.Client.return_value.models.generate_content.return_value = SimpleNamespace(
        text=COMPLETE, candidates=[SimpleNamespace(finish_reason=SimpleNamespace(name=reason))])
    result = ai.AIReportGenerator()._generate_with_gemini(WorkflowState(target="example.test"))
    assert result.generated == (reason == "STOP")
    assert result.finish_reason == reason.lower()


def test_incomplete_report(tmp_path, monkeypatch):
    stage = StageReport(tmp_path)
    result = ai.validate_response("together", "mock", "Texto **incompleto", "length")
    monkeypatch.setattr(stage, "_build_ai_report", lambda _: result)
    state = stage.run(WorkflowState(target="example.test"))
    assert state.workflow_status == "partial"
    report = Path(state.report_path)
    assert "Texto **incompleto" not in report.read_text()
    data = json.loads(report.with_suffix(".json").read_text())
    assert data["ai_report"]["finish_reason"] == "length"
    assert data["ai_report"]["error"] == "token_limit"
    assert not data["ai_report"]["generated"]


def test_disk_full(tmp_path, monkeypatch):
    def fail(state, path):
        path.write_text('{"incomplete":')
        raise OSError(errno.ENOSPC, "synthetic")

    stage = StageReport(tmp_path)
    monkeypatch.setattr(stage, "_build_ai_report", lambda _: ai.AIReportResult())
    monkeypatch.setattr(stage, "_save_json_report", fail)
    state = stage.run(WorkflowState(target="example.test"))
    report = Path(state.report_path)
    assert state.workflow_status == "partial"
    assert not report.with_suffix(".json").exists()
    assert report.with_suffix(".sarif").exists()
    assert not list(report.parent.glob(".pending-*"))
    records = state.stage_statuses[stage.name].metrics["components"]
    assert next(c for c in records if c["name"] == "json")["errno"] == errno.ENOSPC


@pytest.mark.parametrize("field", ["run_id", "summary", "confirmed_evidences"])
def test_reject_mismatched_json(tmp_path, monkeypatch, field):
    stage = StageReport(tmp_path)
    write = stage._save_json_report

    def inconsistent(state, path):
        write(state, path)
        data = json.loads(path.read_text())
        if field == "summary":
            data[field]["findings_total"] += 1
        elif field == "run_id":
            data[field] += 1
        else:
            data[field].append({})
        path.write_text(json.dumps(data))

    monkeypatch.setattr(stage, "_build_ai_report", lambda _: ai.AIReportResult())
    monkeypatch.setattr(stage, "_save_json_report", inconsistent)
    state = stage.run(WorkflowState(target="example.test", run_id=17))
    assert state.workflow_status == "partial"
    assert not Path(state.report_path).with_suffix(".json").exists()


def test_token_diagnostic_and_fallback(monkeypatch, tmp_path):
    monkeypatch.setenv("TOGETHER_API_KEY", "mock")
    response = Mock(status_code=200)
    response.json.return_value = {
        "choices": [{"message": {"content": "Texto cortado"}, "finish_reason": "length"}],
        "usage": {"completion_tokens": 2000, "prompt_tokens": 300, "private": "omit"},
    }
    monkeypatch.setattr(ai.requests, "post", Mock(return_value=response))
    generator = ai.AIReportGenerator()
    generator.max_output_tokens = 2000
    stage = StageReport(tmp_path)
    monkeypatch.setattr(stage, "_build_ai_report", generator._generate_with_together)
    state = stage.run(WorkflowState(target="example.invalid"))
    md = Path(state.report_path)
    data = json.loads(md.with_suffix(".json").read_text())
    assert data["ai_report"]["tokens"] == {
        "completion_tokens": 2000, "prompt_tokens": 300, "max_output_tokens": 2000}
    assert data["ai_report"]["error"] == "token_limit"
    assert "Gerado localmente" in data["local_summary"]
    assert data["local_summary"] in md.read_text()
    assert "Texto cortado" not in md.read_text()
    assert state.workflow_status == "partial"
