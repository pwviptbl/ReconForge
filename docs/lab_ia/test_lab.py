import unittest
from docs.lab_ia.avaliar import CASES, sections, state
from utils.ai_reporter import AIReportGenerator


class Lab(unittest.TestCase):
    def test_prompt(self):
        generator = AIReportGenerator()
        for i, (name, status, fact, _) in enumerate(CASES):
            with self.subTest(name=name):
                payload = generator._build_payload(state(i))
                prompt = generator._build_prompt(payload)
                self.assertEqual(payload["summary"]["confirmed"], int(status == "confirmado"))
                self.assertEqual(payload["summary"]["partial"], int(status == "parcial"))
                self.assertEqual(payload["summary"]["findings_rejected"], int(status == "rejeitado"))
                self.assertEqual(fact in prompt, status in ("confirmado", "parcial"))
                self.assertTrue(all(sections(prompt)))
                self.assertIn("limite da análise", prompt)

    def test_body_is_not_header(self):
        self.assertFalse(any(sections("Resumo executivo com análise técnica e plano de ação")))
