"""Concilia somente totais de relatórios arquivados. Não altera os originais."""
import csv
import json
import pathlib
import sys
from collections import Counter


def reconcile(doc):
    if not isinstance(doc, dict) or doc.get("tool") != "ReconForge" or "run_id" not in doc:
        return None
    items = doc["findings"]
    summary = doc["summary"]
    if not isinstance(items, list) or not isinstance(doc["run_id"], int):
        raise ValueError("Estrutura inesperada")
    counts = Counter(row.get("severidade") for row in items)
    keys = ("critico", "alto", "medio", "baixo")
    values = [counts[k] for k in keys]
    old = summary["total_findings"]
    return [doc["run_id"], old, len(items), len(items)-old, *values, len(items)-sum(values)]


if __name__ == "__main__":
    rows = []
    for path in pathlib.Path(sys.argv[1]).rglob("*.json"):
        doc = json.loads(path.read_bytes())
        row = reconcile(doc)
        if row is not None:
            rows.append(row)
    writer = csv.writer(sys.stdout, delimiter=";")
    writer.writerow(["id_base", "total_original", "total_recalculado", "diferenca",
                     "critico", "alto", "medio", "baixo", "outros"])
    writer.writerows(sorted(rows))
