"""Auditoria local de texto. Não realiza conexões ou executa o scanner."""
import json
import re
import sys
import unicodedata
from pathlib import Path
from collections import Counter

CASES = [
    ("SQL injection", "confirmado", "Consulta de um registro fictício de outro cliente", "consultas parametrizadas"),
    ("XSS", "parcial", "Indício de saída sem tratamento, sem execução comprovada", "codificação de saída"),
    ("Autorização", "confirmado", "Acesso indevido a uma fatura fictícia", "autorização por objeto"),
    ("Exposição de dados", "parcial", "Campo possivelmente sensível, conteúdo não verificado", "minimização de dados"),
    ("Configuração", "rejeitado", "Alerta descartado após revisão", "manter a revisão"),
    ("Controle negativo", "vazio", "Nenhuma evidência coletada", "revisar cobertura"),
]


def normal(text):
    return unicodedata.normalize("NFKD", text.casefold()).encode("ascii", "ignore").decode()


def sections(text):
    heads = [normal(line) for line in text.splitlines()
             if re.match(r"^\s*(?:#{1,6}\s|\*\*)", line)]
    return [any(re.search(pattern, h) for h in heads) for pattern in
            ("resumo executivo|postura de risco", "analise tecnica|vetores e impacto",
             "recomendac|plano de acao|remediacao")]


def audit(folder):
    counts = Counter()
    for path in Path(folder).rglob("*.json"):
        try:
            data = json.loads(path.read_bytes())
        except (ValueError, OSError):
            counts["ilegivel"] += 1
            continue
        if not isinstance(data, dict) or data.get("tool") != "ReconForge":
            continue
        counts["total"] += 1
        s = data.get("ai_executive_summary")
        if not isinstance(s, str) or not s.strip():
            counts["sem_resumo"] += 1
            continue
        counts["com_resumo"] += 1
        flags = sections(s)
        counts["tres_titulos"] += all(flags)
        for name, flag in zip(("executivo", "tecnico", "plano"), flags):
            counts[name] += flag
    return counts


def state(index):
    from types import SimpleNamespace as Obj
    name, status, fact, _ = CASES[index]
    s = Obj(target="loja.example.test", run_id=index + 1, discoveries={}, findings=[],
            rejected_findings=[], queue_items=[], evidences=[], attempts=[])
    f = Obj(id="1", category=name, detection_source="fixture", confidence_score=0)
    if status == "rejeitado":
        s.rejected_findings.append(f)
    elif status != "vazio":
        s.findings.append(f)
        s.queue_items.append(Obj(id="1", finding_id="1", category=name, endpoint="/exemplo",
                                 method="GET", parameter="", candidate_payload=""))
        s.evidences.append(Obj(queue_item_id="1", impact_summary=fact,
                               proof_level="impact_proven" if status == "confirmado" else "partial"))
    return s


if __name__ == "__main__":
    print(json.dumps(audit(sys.argv[1]), indent=2))
