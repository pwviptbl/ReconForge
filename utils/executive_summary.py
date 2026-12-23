"""Resumo reproduzível sem enviar dados a um provedor externo."""


def local_summary(counts, statuses):
    validated = counts["findings_validated"]
    confirmed = counts["confirmed"]
    partial = counts["partial"]
    failures = statuses.count("error")
    limited = failures + statuses.count("partial") + statuses.count("skipped")
    lines = [
        "## Resumo executivo",
        "_Gerado localmente pelo ReconForge, sem IA generativa._",
        f"Dos {counts['findings_total']} achados registrados, a ferramenta validou "
        f"{validated} e rejeitou {counts['findings_rejected']}.",
        f"Em **{confirmed}** registros de evidência, a ferramenta classificou o impacto como "
        f"comprovado. Em **{partial}**, a comprovação foi parcial. "
        "Um mesmo achado pode ter várias evidências.",
    ]
    if confirmed:
        lines.append("**Decisão recomendada** — Priorizar a revisão dos registros com impacto "
                     "comprovado. Agrupar os que se referem ao mesmo problema antes de definir "
                     "responsáveis e prazos de correção.")
    else:
        lines.append("**Decisão recomendada** — Revisar o alcance da avaliação antes de concluir "
                     "que o ambiente está seguro. Não houve registro de impacto comprovado.")
    if statuses:
        lines.append(f"**Limitações** — Dos {len(statuses)} registros de plugins, {failures} indicam falha, "
                     f"{statuses.count('partial')} indicam resultado parcial e "
                     f"{statuses.count('skipped')} indicam execução ignorada.")
    else:
        lines.append("**Limitações** — Não há histórico individual de plugins para avaliar a execução.")
    if limited:
        lines.append("Revisar os registros incompletos antes de aceitar a avaliação como concluída.")
    lines.append("A cobertura dos problemas conhecidos depende de uma comparação com um inventário "
                 "independente. A proporção de achados validados não mede essa cobertura.")
    return "\n\n".join(lines)


def summarize_state(state):
    statuses = [item["status"] for name, stage in state.stage_statuses.items()
                if name in {"stage_recon", "stage_detect"}
                for item in stage.metrics.get("components", [])]
    summary = state.summary()
    return local_summary({
        "findings_total": summary["findings_detected"],
        "findings_validated": summary["findings_validated"],
        "findings_rejected": summary["rejected"],
        "confirmed": summary["evidence_confirmed"],
        "partial": summary["evidence_partial"],
    }, statuses)
