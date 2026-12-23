"""Auditoria offline. Use uma cópia SQLite com o WAL correspondente."""
import collections
import json
import pathlib
import sqlite3
import sys


def classify(state):
    stages = state.get("stage_statuses") or {}
    if not stages:
        return "sem_historico"
    omitted = [s for s in stages.values() if s.get("status") == "skipped"]
    if not omitted:
        return "sem_omissao"
    if state.get("aborted") or state.get("errors") or any(
        s.get("status") == "error" for s in stages.values()
    ):
        return "com_erro_ou_aborto"
    reasons = [str((s.get("metrics") or {}).get("skip_reason") or "").strip()
               for s in omitted]
    if not all(reasons):
        return "sem_motivo"
    if all(r.startswith("dependente do gate que falhou em ") for r in reasons):
        return "dependencia_declarada"
    return "outros_motivos"


def summarize(rows):
    counts = collections.Counter()
    for (raw,) in rows:
        state = json.loads(raw)
        category = classify(state)
        counts[category] += 1
        if category in ("sem_historico", "sem_omissao"):
            continue
        counts["com_omissao"] += 1
        stages = state["stage_statuses"]
        if (stages.get("stage_report") or {}).get("status") == "done":
            counts["relatorio_concluido"] += 1
            if not (state.get("plugin_states") or {}).get("grc_report_path"):
                counts["concluido_sem_caminho_grc"] += 1
        else:
            counts["relatorio_nao_confirmado"] += 1
    return dict(counts)


if __name__ == "__main__":
    uri = pathlib.Path(sys.argv[1]).resolve().as_uri() + "?mode=ro"
    with sqlite3.connect(uri, uri=True) as db:
        db.execute("PRAGMA query_only=ON")
        if db.execute("PRAGMA quick_check").fetchall() != [("ok",)]:
            raise SystemExit("Verificação SQLite falhou")
        print(json.dumps(summarize(db.execute("SELECT context_json FROM runs")),
                         indent=2, sort_keys=True))
