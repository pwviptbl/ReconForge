import io
import json
import logging
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from utils.logger import setup_logger


class EventTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "events.log"
        self.console = io.StringIO()
        redirect = redirect_stdout(self.console)
        redirect.__enter__()
        self.addCleanup(redirect.__exit__, None, None, None)
        self.name = self.id()

    def tearDown(self):
        log = logging.getLogger(self.name)
        for handler in log.handlers[:]:
            log.removeHandler(handler)
            handler.close()

    def setup_log(self, fmt="text"):
        config = {"logging.file_format": fmt}
        with patch("core.config.get_config", side_effect=config.get):
            return setup_logger(self.name, log_file=str(self.path))

    def test_events(self):
        log = self.setup_log("events_jsonl")
        self.assertIs(log, self.setup_log("events_jsonl"))
        try:
            raise ValueError("sensitive")
        except ValueError:
            log.exception("secret %s", "value")
        raw = self.path.read_text()
        event = json.loads(raw)
        self.assertEqual(event["exception_type"], "ValueError")
        self.assertEqual(event["level"], "ERROR")
        self.assertNotIn("sensitive", raw)
        self.assertNotIn("secret", raw)
        self.assertIn("secret value", self.console.getvalue())

    def test_default(self):
        self.setup_log().info("texto")
        self.assertIn("INFO - texto", self.path.read_text())

    def test_failure(self):
        self.path.mkdir()
        self.setup_log().info("continua")
        self.assertIn("indisponível", self.console.getvalue())
        self.assertIn("continua", self.console.getvalue())

    def test_rotation(self):
        log = self.setup_log("events_jsonl")
        log.handlers[-1].maxBytes = 300
        for _ in range(4):
            log.info("evento")
        self.assertTrue(Path(str(self.path) + ".1").exists())
        for line in self.path.read_text().splitlines():
            self.assertEqual(json.loads(line)["level"], "INFO")
