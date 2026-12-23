import json
import unittest

from resumo import classify, summarize


def sample(reason):
    return {"stage_statuses": {
        "a": {"status": "skipped", "metrics": {"skip_reason": reason}},
        "stage_report": {"status": "done"},
    }}


class AuditTest(unittest.TestCase):
    def test_missing_history(self):
        self.assertEqual(classify({}), "sem_historico")
        self.assertEqual(classify({"stage_statuses": {"a": {"status": "done"}}}),
                         "sem_omissao")

    def test_reasons(self):
        self.assertEqual(classify(sample(None)), "sem_motivo")
        self.assertEqual(classify(sample("outro")), "outros_motivos")
        self.assertEqual(classify(sample("dependente do gate que falhou em X")),
                         "dependencia_declarada")

    def test_error_precedence(self):
        for flag in ({"errors": ["e"]}, {"aborted": True}):
            self.assertEqual(classify({**sample(None), **flag}), "com_erro_ou_aborto")

    def test_count_once_and_suppress_details(self):
        state = sample("privado")
        state["stage_statuses"]["b"] = {"status": "skipped"}
        result = summarize([(json.dumps(state),)])
        self.assertEqual(result["com_omissao"], 1)
        self.assertEqual(result["concluido_sem_caminho_grc"], 1)
        self.assertNotIn("privado", str(result))

    def test_no_report(self):
        state = sample(None)
        del state["stage_statuses"]["stage_report"]
        self.assertEqual(summarize([(json.dumps(state),)])["relatorio_nao_confirmado"], 1)
