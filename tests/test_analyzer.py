from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from elevate.analyzer import assess_application, discover_applications  # noqa: E402
from elevate.cve_db import evaluate_packages, version_lt  # noqa: E402
from elevate.models import PackageRef  # noqa: E402
from elevate.planner import generate_migration_plan  # noqa: E402

FIXTURE_APP = ROOT / "tests" / "fixtures" / "sample_legacy_app"


class AnalyzerAndCveTests(unittest.TestCase):
    def test_version_comparison(self) -> None:
        self.assertTrue(version_lt("12.0.3", "13.0.1"))
        self.assertFalse(version_lt("13.0.3", "13.0.1"))
        self.assertTrue(version_lt("2.0.8", "2.0.10"))
        self.assertTrue(version_lt("3.4.1-beta", "3.5.0"))

    def test_assess_sample_legacy_app(self) -> None:
        assessment = assess_application(FIXTURE_APP)
        self.assertEqual(assessment.app_name, "sample_legacy_app")
        self.assertEqual(assessment.solutions, ["SampleApp.sln"])
        self.assertEqual(len(assessment.projects), 4)

        # Topological order: Core must precede Data, Data must precede Web, Web must precede Tests
        order = assessment.migration_order
        idx_core = order.index("src/SampleApp.Core/SampleApp.Core.csproj")
        idx_data = order.index("src/SampleApp.Data/SampleApp.Data.csproj")
        idx_web = order.index("src/SampleApp.Web/SampleApp.Web.csproj")
        idx_tests = order.index("tests/SampleApp.Tests/SampleApp.Tests.csproj")
        self.assertLess(idx_core, idx_data)
        self.assertLess(idx_data, idx_web)
        self.assertLess(idx_web, idx_tests)

        # CVEs & EOL packages detected
        flagged_ids = {c.package_id for c in assessment.cve_findings}
        self.assertIn("Newtonsoft.Json", flagged_ids)
        self.assertIn("log4net", flagged_ids)
        self.assertIn("System.Data.SqlClient", flagged_ids)
        self.assertIn("System.Drawing.Common", flagged_ids)
        self.assertIn("Microsoft.AspNet.Mvc", flagged_ids)
        self.assertIn("jQuery", flagged_ids)

        # Behavioral manifest endpoints & config keys
        bm = assessment.behavioral_manifest
        self.assertIn("ExternalApiKey", bm.app_settings_keys)
        self.assertIn("FeatureFlag:Orders", bm.app_settings_keys)
        self.assertIn("DefaultConnection", bm.connection_string_names)
        self.assertIn("Forms", bm.auth_modes)

        ep_pairs = {(e.controller, e.action) for e in bm.endpoints}
        self.assertIn(("HomeController", "Index"), ep_pairs)
        self.assertIn(("HomeController", "SignOut"), ep_pairs)
        self.assertIn(("OrdersController", "GetAll"), ep_pairs)
        self.assertIn(("OrdersController", "CreateOrder"), ep_pairs)

        # Windows-only risks flagged
        risk_text = " ".join(assessment.windows_only_risks)
        self.assertIn("System.Drawing", risk_text)

    def test_planner_orders_phases_correctly(self) -> None:
        assessment = assess_application(FIXTURE_APP)
        steps = generate_migration_plan(assessment)
        phases = [s.phase for s in steps]
        self.assertEqual(phases, ["libraries", "data", "web_host", "tests"])

    def test_discover_multiple_apps_in_parent_folder(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            app1 = tmp_path / "AppOne"
            app2 = tmp_path / "AppTwo"
            app1.mkdir()
            app2.mkdir()
            (app1 / "AppOne.csproj").write_text("<Project />", encoding="utf-8")
            (app2 / "AppTwo.sln").write_text("", encoding="utf-8")
            discovered = discover_applications(tmp_path)
            self.assertEqual([d.name for d in discovered], ["AppOne", "AppTwo"])

    def test_safe_package_versions_not_flagged(self) -> None:
        findings = evaluate_packages([
            PackageRef(name="Newtonsoft.Json", version="13.0.3", source="PackageReference"),
            PackageRef(name="Microsoft.Data.SqlClient", version="6.0.1", source="PackageReference"),
            PackageRef(name="log4net", version="3.0.3", source="PackageReference"),
        ])
        self.assertEqual(findings, [])


if __name__ == "__main__":
    unittest.main()
