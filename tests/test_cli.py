from __future__ import annotations

import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from elevate.cli import main  # noqa: E402

FIXTURE_APP = ROOT / "tests" / "fixtures" / "sample_legacy_app"


class CliTests(unittest.TestCase):
    def test_doctor_json(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = main(["doctor", "--no-probe", "--json"])
        self.assertEqual(rc, 0)
        payload = json.loads(buf.getvalue())
        self.assertIn("os", payload)
        self.assertIn("harnesses", payload)

    def test_assess_and_plan_cli(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            import shutil

            app_copy = Path(tmp) / "SampleApp"
            shutil.copytree(FIXTURE_APP, app_copy)

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = main(["assess", str(app_copy), "--json"])
            self.assertEqual(rc, 0)
            data = json.loads(buf.getvalue())
            self.assertEqual(data["app_name"], "SampleApp")
            self.assertEqual(len(data["projects"]), 4)

            buf2 = io.StringIO()
            with redirect_stdout(buf2):
                rc2 = main(["plan", str(app_copy)])
            self.assertEqual(rc2, 0)
            self.assertIn("Migration Plan", buf2.getvalue())


if __name__ == "__main__":
    unittest.main()
