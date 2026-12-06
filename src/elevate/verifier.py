"""Post-migration verification: .NET 10 TFM, CVE freedom, behavioral parity, and Linux/Windows portability."""

from __future__ import annotations

import json
import re
from pathlib import Path

from .analyzer import _walk_files, assess_application
from .cve_db import evaluate_packages
from .models import SolutionAssessment, VerificationCheck, VerificationReport
from .platform_utils import normalize_rel_path, resolve_executable, run_subprocess, utc_now_iso

MINIMAL_API_ROUTE_RE = re.compile(r'\.Map(?:Get|Post|Put|Delete|Patch|Methods)\s*\(\s*"([^"]+)"')
SYSTEM_WEB_RE = re.compile(
    r"^\s*using\s+System\.Web(?:\.[A-Za-z0-9_]+)*\s*;|\bHttpContext\.Current\b|(?<!\[)\bApiController\b|\bFormsAuthentication\b",
    re.MULTILINE,
)


def detect_dotnet_sdk(required_major: str = "10") -> tuple[bool, str]:
    """Check whether `dotnet` CLI and a matching .NET SDK major version are installed."""
    dotnet_exe = resolve_executable("dotnet")
    if not dotnet_exe:
        return False, "dotnet CLI not found on PATH"

    res = run_subprocess(dotnet_exe, ["--list-sdks"], timeout=15)
    if res.returncode != 0:
        return False, res.stderr.strip() or "Failed to list .NET SDKs"

    sdks = [line.strip() for line in res.stdout.splitlines() if line.strip()]
    matching = [s for s in sdks if s.startswith(f"{required_major}.")]
    if matching:
        return True, matching[0]
    if sdks:
        return False, f"Found SDKs ({', '.join(sdks)}), but none matching .NET {required_major}"
    return False, "No .NET SDKs installed (runtime-only installation)"


def run_dotnet_build_and_test(target_path: Path, run_tests: bool = True) -> tuple[bool | None, bool | None, str]:
    """Run `dotnet build` and optionally `dotnet test` if .NET 10 SDK is installed."""
    has_sdk, sdk_msg = detect_dotnet_sdk("10")
    if not has_sdk:
        return None, None, f"Skipped dotnet build/test: {sdk_msg}"

    dotnet_exe = resolve_executable("dotnet")
    assert dotnet_exe is not None

    targets = sorted(list(target_path.glob("*.sln")) + list(target_path.glob("*.slnx")))
    target_arg = [str(targets[0])] if targets else []

    build_res = run_subprocess(dotnet_exe, ["build", *target_arg, "--nologo"], cwd=target_path, timeout=600)
    output_log = f"=== dotnet build ===\n{build_res.stdout}\n{build_res.stderr}"
    if build_res.returncode != 0:
        return False, None, output_log

    if not run_tests:
        return True, None, output_log

    # Check if any test project exists
    test_res = run_subprocess(dotnet_exe, ["test", *target_arg, "--no-build", "--nologo"], cwd=target_path, timeout=600)
    output_log += f"\n=== dotnet test ===\n{test_res.stdout}\n{test_res.stderr}"
    # dotnet test returns 0 when tests pass or if there are no test projects in newer SDKs (or 1 if none/fail)
    tests_ok = test_res.returncode == 0
    return True, tests_ok, output_log


def _flatten_json_keys(obj: object, prefix: str = "") -> set[str]:
    keys: set[str] = set()
    if isinstance(obj, dict):
        for k, v in obj.items():
            full = f"{prefix}:{k}" if prefix else str(k)
            keys.add(str(k))
            keys.add(full)
            keys.update(_flatten_json_keys(v, full))
    return keys


def verify_migration(
    target_path: Path,
    baseline: SolutionAssessment | None = None,
    target_tfm: str = "net10.0",
    run_build: bool = True,
    run_tests: bool = True,
) -> VerificationReport:
    """Verify .NET 10 target, CVE remediation, behavioral parity, and Linux/Windows readiness."""
    root = Path(target_path).resolve()
    current = assess_application(root, run_live_vuln_check=False)
    checks: list[VerificationCheck] = []

    # 1. TargetFramework & SDK-style check
    non_sdk = [p.relative_path for p in current.projects if not p.sdk_style]
    wrong_tfm = [p.relative_path for p in current.projects if target_tfm not in p.target_frameworks]
    if not current.projects:
        checks.append(VerificationCheck("projects-exist", False, "error", "No .csproj files found."))
    else:
        checks.append(
            VerificationCheck(
                "sdk-style-projects",
                len(non_sdk) == 0,
                "error",
                "All projects are SDK-style." if not non_sdk else f"Non-SDK-style projects remain: {', '.join(non_sdk)}",
                non_sdk,
            )
        )
        checks.append(
            VerificationCheck(
                "target-framework-net10",
                len(wrong_tfm) == 0,
                "error",
                f"All projects target {target_tfm}." if not wrong_tfm else f"Projects missing {target_tfm}: {', '.join(wrong_tfm)}",
                wrong_tfm,
            )
        )

    # 2. Legacy packages.config check
    pkg_cfgs = [normalize_rel_path(p, root) for p in _walk_files(root, filenames=("packages.config",))]
    checks.append(
        VerificationCheck(
            "no-packages-config",
            len(pkg_cfgs) == 0,
            "error",
            "No legacy packages.config files remain." if not pkg_cfgs else f"Legacy packages.config files remain: {', '.join(pkg_cfgs)}",
            pkg_cfgs,
        )
    )

    # 3. CVE & legacy package check
    all_pkgs = [pkg for p in current.projects for pkg in p.packages]
    cves = evaluate_packages(all_pkgs)
    legacy_names = [f"{c.package_id}@{c.installed_version}" for c in cves]
    checks.append(
        VerificationCheck(
            "cve-and-legacy-packages-remediated",
            len(cves) == 0,
            "error",
            "Zero CVE-flagged or legacy ASP.NET 4.x packages detected." if not cves else f"Flagged packages remain: {', '.join(legacy_names)}",
            legacy_names,
        )
    )

    # 4. System.Web removal check
    sys_web_files: list[str] = []
    for cs in _walk_files(root, suffixes=(".cs",)):
        text = cs.read_text(encoding="utf-8", errors="replace")
        if SYSTEM_WEB_RE.search(text):
            sys_web_files.append(normalize_rel_path(cs, root))
    checks.append(
        VerificationCheck(
            "no-system-web",
            len(sys_web_files) == 0,
            "error",
            "No System.Web / ApiController / HttpContext.Current usages remain." if not sys_web_files else f"Legacy System.Web references in: {', '.join(sys_web_files)}",
            sys_web_files,
        )
    )

    # 5. Cross-platform Linux + Windows portability check
    xplat_warnings = [
        f"{h.symbol} ({h.file_path}:{h.line})"
        for h in current.hotspots
        if h.cross_platform_risk
    ]
    # Check if Registry usage is guarded with OperatingSystem.IsWindows()
    filtered_warnings: list[str] = []
    for warn in xplat_warnings:
        file_part = warn.rsplit("(", 1)[-1].split(":", 1)[0]
        src_path = root / file_part
        if "Registry" in warn and src_path.is_file():
            txt = src_path.read_text(encoding="utf-8", errors="replace")
            if "OperatingSystem.IsWindows" in txt or "RuntimeInformation.IsOSPlatform" in txt:
                continue
        filtered_warnings.append(warn)

    checks.append(
        VerificationCheck(
            "cross-platform-linux-windows",
            len(filtered_warnings) == 0,
            "warning",
            "No unguarded Windows-only APIs detected." if not filtered_warnings else f"Cross-platform warnings: {', '.join(filtered_warnings)}",
            filtered_warnings,
        )
    )

    # 6. Behavioral & Config Parity check against baseline
    missing_endpoints: list[str] = []
    preserved_count = 0
    total_manifest = 0

    if baseline is not None:
        bm = baseline.behavioral_manifest
        total_manifest = len(bm.endpoints)

        # Collect minimal API routes as well
        minimal_routes: set[str] = set()
        for cs in _walk_files(root, suffixes=(".cs",)):
            txt = cs.read_text(encoding="utf-8", errors="replace")
            for m in MINIMAL_API_ROUTE_RE.finditer(txt):
                minimal_routes.add(m.group(1).strip("/").lower())

        current_ep_keys = {
            (ep.controller.lower(), ep.action.lower()) for ep in current.behavioral_manifest.endpoints
        }
        current_routes = {ep.route_template.strip("/").lower() for ep in current.behavioral_manifest.endpoints} | minimal_routes

        for ep in bm.endpoints:
            key = (ep.controller.lower(), ep.action.lower())
            norm_route = ep.route_template.strip("/").lower()
            if key in current_ep_keys or (norm_route and norm_route in current_routes):
                preserved_count += 1
            else:
                missing_endpoints.append(f"{ep.controller}.{ep.action} ({ep.route_template})")

        if total_manifest > 0:
            checks.append(
                VerificationCheck(
                    "endpoint-behavioral-parity",
                    len(missing_endpoints) == 0,
                    "error",
                    f"Preserved {preserved_count}/{total_manifest} baseline endpoints."
                    + ("" if not missing_endpoints else f" Missing: {', '.join(missing_endpoints[:15])}"),
                    missing_endpoints,
                )
            )

        # Check appsettings.json key preservation
        expected_keys = set(bm.app_settings_keys) | set(bm.connection_string_names)
        if expected_keys:
            appsettings_files = list(_walk_files(root, filenames=("appsettings.json",)))
            found_keys: set[str] = set()
            for af in appsettings_files:
                try:
                    data = json.loads(af.read_text(encoding="utf-8", errors="replace"))
                    found_keys.update(_flatten_json_keys(data))
                except json.JSONDecodeError:
                    pass
            missing_cfg = sorted(k for k in expected_keys if k not in found_keys)
            checks.append(
                VerificationCheck(
                    "configuration-parity",
                    len(missing_cfg) == 0,
                    "warning" if not appsettings_files else "error",
                    "All baseline appSettings & connectionStrings keys found in appsettings.json."
                    if not missing_cfg
                    else f"Missing config keys in appsettings.json: {', '.join(missing_cfg)}",
                    missing_cfg,
                )
            )

    # 7. Optional dotnet build / test check
    build_ok: bool | None = None
    tests_ok: bool | None = None
    if run_build:
        build_ok, tests_ok, build_log = run_dotnet_build_and_test(root, run_tests=run_tests)
        if build_ok is not None:
            checks.append(
                VerificationCheck(
                    "dotnet-build",
                    bool(build_ok),
                    "error",
                    "dotnet build succeeded." if build_ok else f"dotnet build failed:\n{build_log[-1500:]}",
                )
            )
        else:
            checks.append(
                VerificationCheck(
                    "dotnet-build",
                    True,
                    "info",
                    build_log,
                )
            )
        if tests_ok is not None:
            checks.append(
                VerificationCheck(
                    "dotnet-test",
                    bool(tests_ok),
                    "error",
                    "dotnet test passed." if tests_ok else f"dotnet test failed:\n{build_log[-1500:]}",
                )
            )

    hard_errors = [c for c in checks if not c.passed and c.severity == "error"]
    return VerificationReport(
        app_name=current.app_name,
        target_path=str(root),
        target_tfm=target_tfm,
        passed=len(hard_errors) == 0,
        checks=checks,
        preserved_endpoints=preserved_count,
        total_manifest_endpoints=total_manifest,
        missing_endpoints=missing_endpoints,
        remaining_legacy_packages=legacy_names,
        remaining_system_web_files=sys_web_files,
        windows_only_warnings=filtered_warnings,
        build_succeeded=build_ok,
        tests_succeeded=tests_ok,
        verified_at=utc_now_iso(),
    )


def render_verification_markdown(report: VerificationReport) -> str:
    status_badge = "PASS" if report.passed else "FAIL"
    lines = [
        f"# Verification Report: {report.app_name} [{status_badge}]",
        "",
        f"- **Target Path**: `{report.target_path}`",
        f"- **Target Framework**: `{report.target_tfm}`",
        f"- **Verified At**: `{report.verified_at}`",
        f"- **Build Succeeded**: `{report.build_succeeded}`",
        f"- **Tests Succeeded**: `{report.tests_succeeded}`",
        f"- **Endpoint Parity**: {report.preserved_endpoints}/{report.total_manifest_endpoints}",
        "",
        "## Checks",
        "",
        "| Check | Status | Severity | Details |",
        "|---|---|---|---|",
    ]
    for c in report.checks:
        st = "PASS" if c.passed else "FAIL"
        details = c.details.replace("\n", " ")[:180]
        lines.append(f"| `{c.name}` | `{st}` | `{c.severity}` | {details} |")
    lines.append("")
    return "\n".join(lines)
