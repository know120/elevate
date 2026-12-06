from __future__ import annotations

import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from elevate.orchestrator import ELEVATE_DIR, _prepare_workspace, migrate_application, migrate_batch  # noqa: E402
from elevate.verifier import verify_migration  # noqa: E402

FIXTURE_APP = ROOT / "tests" / "fixtures" / "sample_legacy_app"

MOCK_HARNESS_SCRIPT = '''
import json
import sys
from pathlib import Path

prompt_file = Path(sys.argv[1])
workspace = Path(sys.argv[2])
prompt_text = prompt_file.read_text(encoding="utf-8")

def write_csproj(rel_path: str, sdk: str, pkgs: list[tuple[str, str]], refs: list[str] = ()):
    pkg_xml = "\\n".join(f'    <PackageReference Include="{n}" Version="{v}" />' for n, v in pkgs)
    ref_xml = "\\n".join(f'    <ProjectReference Include="{r}" />' for r in refs)
    content = f"""<Project Sdk="{sdk}">
  <PropertyGroup>
    <TargetFramework>net10.0</TargetFramework>
    <ImplicitUsings>enable</ImplicitUsings>
    <Nullable>enable</Nullable>
  </PropertyGroup>
  <ItemGroup>
{pkg_xml}
{ref_xml}
  </ItemGroup>
</Project>
"""
    p = workspace / rel_path
    p.write_text(content, encoding="utf-8")
    pkg_cfg = p.parent / "packages.config"
    if pkg_cfg.exists():
        pkg_cfg.unlink()

if "step-01-libraries" in prompt_file.name:
    write_csproj(
        "src/SampleApp.Core/SampleApp.Core.csproj",
        "Microsoft.NET.Sdk",
        [("log4net", "3.0.3"), ("SixLabors.ImageSharp", "3.1.6")],
    )
    (workspace / "src/SampleApp.Core/ReportHelper.cs").write_text(
        """using Microsoft.Extensions.Configuration;
using SixLabors.ImageSharp;

namespace SampleApp.Core
{
    public class ReportHelper
    {
        private readonly IConfiguration _config;
        public ReportHelper(IConfiguration config) => _config = config;
        public string GetLogPath() => Path.Combine(AppContext.BaseDirectory, "logs", "sample.log");
        public string? GetApiKey() => _config["ExternalApiKey"];
        public Size Measure(int w, int h) => new Size(w, h);
    }
}
""",
        encoding="utf-8",
    )
elif "step-02-data" in prompt_file.name:
    write_csproj(
        "src/SampleApp.Data/SampleApp.Data.csproj",
        "Microsoft.NET.Sdk",
        [("Microsoft.EntityFrameworkCore", "10.0.0"), ("Microsoft.EntityFrameworkCore.SqlServer", "10.0.0"), ("Microsoft.Data.SqlClient", "6.0.1")],
        refs=[r"..\\SampleApp.Core\\SampleApp.Core.csproj"],
    )
    (workspace / "src/SampleApp.Data/AppDbContext.cs").write_text(
        """using Microsoft.EntityFrameworkCore;

namespace SampleApp.Data
{
    public class AppDbContext : DbContext
    {
        public AppDbContext(DbContextOptions<AppDbContext> options) : base(options) { }
        protected override void OnModelCreating(ModelBuilder modelBuilder) { }
    }
}
""",
        encoding="utf-8",
    )
elif "step-03-web" in prompt_file.name:
    write_csproj(
        "src/SampleApp.Web/SampleApp.Web.csproj",
        "Microsoft.NET.Sdk.Web",
        [],
        refs=[r"..\\SampleApp.Core\\SampleApp.Core.csproj", r"..\\SampleApp.Data\\SampleApp.Data.csproj"],
    )
    (workspace / "src/SampleApp.Web/appsettings.json").write_text(
        json.dumps(
            {
                "ExternalApiKey": "demo-123",
                "FeatureFlag:Orders": "true",
                "ConnectionStrings": {"DefaultConnection": "Server=localhost;Database=SampleApp;"},
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    (workspace / "src/SampleApp.Web/Program.cs").write_text(
        """var builder = WebApplication.CreateBuilder(args);
builder.Services.AddControllersWithViews();
var app = builder.Build();
app.UseAuthentication();
app.UseAuthorization();
app.MapControllerRoute(name: "default", pattern: "{controller=Home}/{action=Index}/{id?}");
app.MapControllers();
app.Run();
""",
        encoding="utf-8",
    )
    (workspace / "src/SampleApp.Web/Controllers/HomeController.cs").write_text(
        """using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace SampleApp.Web.Controllers
{
    [Authorize]
    public class HomeController : Controller
    {
        [AllowAnonymous]
        [HttpGet]
        public IActionResult Index() => View();

        [HttpPost]
        [ValidateAntiForgeryToken]
        public IActionResult SignOut() => RedirectToAction("Index");
    }
}
""",
        encoding="utf-8",
    )
    (workspace / "src/SampleApp.Web/Controllers/OrdersController.cs").write_text(
        """using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace SampleApp.Web.Controllers
{
    [ApiController]
    [Route("api/orders")]
    [Authorize(Roles = "Admin")]
    public class OrdersController : ControllerBase
    {
        [HttpGet("")]
        public IActionResult GetAll() => Ok(new[] { "order-1" });

        [HttpPost("")]
        public IActionResult CreateOrder() => Ok();
    }
}
""",
        encoding="utf-8",
    )
    g = workspace / "src/SampleApp.Web/Global.asax.cs"
    if g.exists():
        g.unlink()
elif "step-04-tests" in prompt_file.name:
    write_csproj(
        "tests/SampleApp.Tests/SampleApp.Tests.csproj",
        "Microsoft.NET.Sdk",
        [("Microsoft.NET.Test.Sdk", "17.12.0"), ("xunit", "2.9.2"), ("Microsoft.AspNetCore.Mvc.Testing", "10.0.0")],
        refs=[r"..\\..\\src\\SampleApp.Web\\SampleApp.Web.csproj"],
    )

print(json.dumps({"result": f"Migrated {prompt_file.name}"}))
'''


class OrchestratorAndVerifierTests(unittest.TestCase):
    def test_dry_run_migration_creates_assessment_plan_and_prompts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            work_parent = Path(tmp) / "out"
            work_parent.mkdir()
            state, ver = migrate_application(
                FIXTURE_APP,
                harness="custom",
                custom_cmd=f"{sys.executable} -c pass {{prompt_file}} {{workspace}}",
                safety_mode="copy",
                output_dir=work_parent,
                dry_run=True,
                log=lambda _m: None,
            )
            self.assertEqual(state.status, "completed")
            self.assertIsNone(ver)
            copied_app = work_parent / FIXTURE_APP.name
            self.assertTrue((copied_app / ELEVATE_DIR / "assessment.json").is_file())
            self.assertTrue((copied_app / ELEVATE_DIR / "behavioral_manifest.json").is_file())
            self.assertTrue((copied_app / ELEVATE_DIR / "MIGRATION_PLAN.md").is_file())
            self.assertEqual(len(state.steps), 4)
            for s in state.steps:
                self.assertTrue(Path(s.prompt_file).is_file())

    def test_end_to_end_migration_with_mock_harness_passes_verification(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            mock_script = tmp_path / "mock_harness.py"
            mock_script.write_text(MOCK_HARNESS_SCRIPT, encoding="utf-8")
            out_dir = tmp_path / "migrated"
            out_dir.mkdir()

            cmd_tpl = f'"{sys.executable}" "{mock_script}" "{{prompt_file}}" "{{workspace}}"'
            state, ver = migrate_application(
                FIXTURE_APP,
                harness="custom",
                custom_cmd=cmd_tpl,
                safety_mode="copy",
                output_dir=out_dir,
                max_fix_iterations=0,
                log=lambda _m: None,
            )
            self.assertEqual(state.status, "completed")
            self.assertIsNotNone(ver)
            assert ver is not None
            self.assertTrue(ver.passed, msg=f"Verification checks failed: {ver.checks}")
            self.assertEqual(ver.preserved_endpoints, 4)
            self.assertEqual(ver.total_manifest_endpoints, 4)
            self.assertEqual(ver.remaining_legacy_packages, [])
            self.assertEqual(ver.remaining_system_web_files, [])
            self.assertEqual(ver.windows_only_warnings, [])

            # Verify resume is idempotent when already completed
            state2, ver2 = migrate_application(
                FIXTURE_APP,
                harness="custom",
                custom_cmd=cmd_tpl,
                safety_mode="copy",
                output_dir=out_dir,
                resume=True,
                max_fix_iterations=0,
                log=lambda _m: None,
            )
            self.assertEqual(state2.status, "completed")
            self.assertEqual(state2.run_id, state.run_id)
            assert ver2 is not None
            self.assertTrue(ver2.passed)

    def test_verify_detects_missing_endpoint_and_remaining_cve(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            copied = Path(tmp) / "app"
            shutil.copytree(FIXTURE_APP, copied)
            report = verify_migration(copied, run_build=False, run_tests=False)
            self.assertFalse(report.passed)
            self.assertGreater(len(report.remaining_legacy_packages), 0)
            self.assertGreater(len(report.remaining_system_web_files), 0)

    def test_batch_migration_dry_run(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            apps_root = tmp_path / "apps"
            apps_root.mkdir()
            shutil.copytree(FIXTURE_APP, apps_root / "AppA")
            shutil.copytree(FIXTURE_APP, apps_root / "AppB")

            results = migrate_batch(
                app_paths=[],
                root_dir=apps_root,
                harness="custom",
                custom_cmd=f"{sys.executable} -c pass {{prompt_file}} {{workspace}}",
                safety_mode="none",
                dry_run=True,
                log=lambda _m: None,
            )
            self.assertEqual(len(results), 2)
            self.assertTrue(all(r["status"] == "completed" for r in results))
            self.assertTrue((apps_root / "BATCH_MIGRATION_REPORT.md").is_file())
            self.assertTrue((apps_root / "batch_report.json").is_file())

    def test_git_branch_safety_mode_uses_chore_prefix(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            app_dir = Path(tmp) / "app"
            app_dir.mkdir()
            with mock.patch("elevate.orchestrator.ensure_git_safety_branch", return_value=(True, "ok")) as m_git:
                work, branch, backup = _prepare_workspace(
                    app_dir, "20261206-abc123", "git-branch", None, lambda _m: None
                )
            self.assertEqual(work, app_dir.resolve())
            self.assertEqual(branch, "chore/migrate-net10-20261206")
            self.assertEqual(backup, "")
            m_git.assert_called_once_with(app_dir.resolve(), "chore/migrate-net10-20261206")


if __name__ == "__main__":
    unittest.main()
