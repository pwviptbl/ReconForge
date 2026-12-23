import unittest
from contagem import reconcile


class Counts(unittest.TestCase):
    def test_combined(self):
        doc = dict(tool="ReconForge", run_id=1, summary=dict(total_findings=0),
                   findings=[dict(severidade=k) for k in ("alto", "medio", "baixo", "critico", None)])
        self.assertEqual(reconcile(doc), [1, 0, 5, 5, 1, 1, 1, 1, 1])
        self.assertEqual(doc["summary"]["total_findings"], 0)

    def test_other(self):
        self.assertIsNone(reconcile({"tool": "other"}))

    def test_empty(self):
        self.assertEqual(reconcile(dict(tool="ReconForge", run_id=2,
                         summary=dict(total_findings=0), findings=[]))[1:], [0]*8)
