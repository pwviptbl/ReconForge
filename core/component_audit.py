"""Auditoria local. Nunca copia payloads ou mensagens de provedores."""
import json
from contextlib import contextmanager
from datetime import datetime, timezone
from hashlib import sha256
from inspect import getsourcefile
from pathlib import Path
from time import monotonic


def version_of(component):
    version = getattr(component, "version", None)
    if isinstance(version, (str, int, float)):
        return str(version)
    try:
        return "sha256:" + sha256(Path(getsourcefile(type(component))).read_bytes()).hexdigest()
    except (TypeError, OSError):
        return None


def aggregate(statuses):
    values = set(statuses)
    if "running" in values:
        return "running"
    if not values - {"skipped", "not_started"}:
        return "skipped"
    if "partial" in values or ("done" in values and len(values) > 1):
        return "partial"
    return "error" if "error" in values else "done"


@contextmanager
def audit(state, name, version=None, *, optional=False):
    stage = state.stage_statuses.get(state.current_stage)
    record = dict(name=name, version=version, status="running", optional=optional,
                  started_at=datetime.now(timezone.utc).isoformat(), error=None,
                  integrity="unchecked")
    start = monotonic()
    try:
        yield record
        if record["status"] == "running":
            record["status"] = "done"
    except (Exception, KeyboardInterrupt) as exc:
        record.update(status="error", error=type(exc).__name__, integrity="invalid")
        if isinstance(exc, OSError):
            record["errno"] = exc.errno
        raise
    finally:
        record.update(finished_at=datetime.now(timezone.utc).isoformat(),
                      duration_s=monotonic() - start)
        if stage is not None:
            stage.metrics.setdefault("components", []).append(record)


def component_status(components):
    required = [c["status"] for c in components if not c["optional"]]
    if required and set(required) == {"error"}:
        return "error"
    return aggregate(c["status"] for c in components
                     if not (c["optional"] and c["status"] == "skipped"))


def check_result(record, result):
    if result is None:
        record.update(status="error", error="missing_result", integrity="invalid")
    elif not getattr(result, "success", False):
        reason = "plugin_error" if getattr(result, "error", None) else "failure_without_error"
        record.update(status="error", error=reason)
    elif not isinstance(getattr(result, "data", None), dict):
        record.update(status="partial", error="invalid_data", integrity="invalid")
    else:
        record["integrity"] = "valid"


def audited_plugin(state, manager, name, target, context):
    plugin = manager.plugins.get(name)
    with audit(state, name, version_of(plugin)) as record:
        result = manager.execute_plugin(name, target, context)
        check_result(record, result)
        return result


def verify_file(path, *, native_state=None):
    data = path.read_bytes()
    if not data.strip():
        raise ValueError("empty_output")
    if path.suffix in {".json", ".sarif"}:
        document = json.loads(data)
        if not isinstance(document, dict) or not document:
            raise ValueError("invalid_document")
        if native_state is not None:
            verify_native_report(document, native_state)
        if path.suffix == ".sarif" and not isinstance(document.get("runs"), list):
            raise ValueError("invalid_sarif")
    return dict(integrity="valid", bytes=len(data), sha256=sha256(data).hexdigest(),
                path=str(path.resolve()))


def verify_native_report(document, state):
    """Confere o JSON nativo contra o resumo da execução antes de publicá-lo."""
    if document.get("run_id") != state.run_id or document.get("target") != state.target:
        raise ValueError("report_identity_mismatch")
    summary = state.summary()
    fields = {
        "findings_total": "findings_detected",
        "findings_validated": "findings_validated",
        "findings_rejected": "rejected",
        "queue_items": "queue_items",
        "attempts": "attempts",
        "confirmed": "evidence_confirmed",
        "partial": "evidence_partial",
    }
    counts = document.get("summary")
    if not isinstance(counts, dict) or any(
        type(counts.get(key)) is not int or counts[key] != summary[field]
        for key, field in fields.items()
    ):
        raise ValueError("report_counts_mismatch")
    for level in ("confirmed", "partial"):
        items = document.get(f"{level}_evidences")
        if not isinstance(items, list) or len(items) != counts[level]:
            raise ValueError("report_evidence_mismatch")
