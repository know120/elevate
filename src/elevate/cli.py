"""Cross-platform CLI for Elevate (.NET Framework -> .NET 10 ASP.NET Core migration)."""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict
from pathlib import Path
from typing import Sequence

from . import __version__
from .analyzer import assess_application, discover_applications
from .harnesses import discover_harnesses, select_harness
from .orchestrator import (
    ELEVATE_DIR,
    load_baseline_assessment,
    migrate_application,
    migrate_batch,
    save_assessment_artifacts,
)
from .planner import generate_migration_plan, render_plan_markdown
from .platform_utils import current_os, resolve_executable
from .verifier import detect_dotnet_sdk, render_verification_markdown, verify_migration


def _cmd_doctor(args: argparse.Namespace) -> int:
    harnesses = discover_harnesses(probe_versions=not args.no_probe)
    has_sdk10, sdk_msg = detect_dotnet_sdk("10")
    git_exe = resolve_executable("git")
    dotnet_exe = resolve_executable("dotnet")

    try:
        auto_name, auto_exe = select_harness("auto")
    except RuntimeError:
        auto_name, auto_exe = "none", None

    if args.json:
        print(
            json.dumps(
                {
                    "os": current_os(),
                    "python": sys.version.split()[0],
                    "dotnet_exe": dotnet_exe,
                    "dotnet_sdk_10": has_sdk10,
                    "dotnet_sdk_info": sdk_msg,
                    "git_exe": git_exe,
                    "auto_selected_harness": auto_name,
                    "harnesses": [asdict(h) for h in harnesses],
                },
                indent=2,
            )
        )
        return 0

    print(f"Elevate v{__version__} | OS: {current_os()} | Python: {sys.version.split()[0]}")
    print(f"dotnet CLI: {dotnet_exe or 'NOT FOUND'}")
    print(f".NET 10 SDK: {'OK - ' + sdk_msg if has_sdk10 else 'MISSING - ' + sdk_msg}")
    print(f"git CLI: {git_exe or 'NOT FOUND'}")
    print("\nCoding Harnesses:")
    for h in harnesses:
        status = f"AVAILABLE ({h.executable})" if h.available else "not found"
        ver = f" [{h.version}]" if h.version else ""
        print(f"  - {h.name:10s} : {status}{ver}")
    print(f"\nAuto-selected harness: {auto_name}" + (f" ({auto_exe})" if auto_exe else ""))
    return 0


def _cmd_assess(args: argparse.Namespace) -> int:
    target = Path(args.path).resolve()
    apps = discover_applications(target)
    if not apps:
        print(f"No .NET solutions or projects found under: {target}", file=sys.stderr)
        return 2

    assessments = []
    for app_dir in apps:
        a = assess_application(app_dir, run_live_vuln_check=args.live_vuln)
        save_assessment_artifacts(app_dir, a)
        assessments.append(a)

    if args.json:
        payload = assessments[0].to_dict() if len(assessments) == 1 else [a.to_dict() for a in assessments]
        print(json.dumps(payload, indent=2))
        return 0

    for a in assessments:
        print(f"=== Assessment: {a.app_name} ({a.root_path}) ===")
        print(f"  Projects: {len(a.projects)} | Migration order: {' -> '.join(a.migration_order)}")
        print(f"  CVE/Legacy Package Findings: {len(a.cve_findings)}")
        for f in a.cve_findings[:10]:
            cves = ",".join(f.cves) if f.cves else "EOL"
            print(f"    * [{f.severity.upper()}] {f.package_id} {f.installed_version} ({cves}) -> {f.recommended_replacement}")
        print(f"  API Hotspots: {len(a.hotspots)} | Endpoints Inventoried: {len(a.behavioral_manifest.endpoints)}")
        print(f"  Cross-platform Risks: {len(a.windows_only_risks)}")
        print(f"  Saved report: {Path(a.root_path) / ELEVATE_DIR / 'assessment.md'}")
    return 0


def _cmd_plan(args: argparse.Namespace) -> int:
    target = Path(args.path).resolve()
    apps = discover_applications(target)
    if not apps:
        print(f"No .NET solutions or projects found under: {target}", file=sys.stderr)
        return 2

    for app_dir in apps:
        a = assess_application(app_dir)
        save_assessment_artifacts(app_dir, a)
        steps = generate_migration_plan(a, per_project=args.per_project)
        meta_dir = app_dir / ELEVATE_DIR
        (meta_dir / "migration_plan.json").write_text(
            json.dumps([asdict(s) for s in steps], indent=2), encoding="utf-8"
        )
        plan_md = render_plan_markdown(a, steps, args.target)
        (meta_dir / "MIGRATION_PLAN.md").write_text(plan_md, encoding="utf-8")
        print(plan_md)
    return 0


def _cmd_migrate(args: argparse.Namespace) -> int:
    target = Path(args.path).resolve()
    apps = discover_applications(target)
    if not apps:
        print(f"No .NET solutions or projects found under: {target}", file=sys.stderr)
        return 2

    out_dir = Path(args.output_dir).resolve() if args.output_dir else None

    if len(apps) > 1:
        results = migrate_batch(
            apps,
            harness=args.harness,
            custom_cmd=args.harness_cmd,
            target_tfm=args.target,
            safety_mode=args.safety,
            output_dir=out_dir,
            model=args.model,
            effort=args.effort,
            timeout=args.timeout,
            max_fix_iterations=args.max_fixes,
            per_project=args.per_project,
            resume=args.resume,
            dry_run=args.dry_run,
        )
        ok = all(r.get("status") == "completed" for r in results)
        return 0 if ok else 1

    state, verification = migrate_application(
        apps[0],
        harness=args.harness,
        custom_cmd=args.harness_cmd,
        target_tfm=args.target,
        safety_mode=args.safety,
        output_dir=out_dir,
        model=args.model,
        effort=args.effort,
        timeout=args.timeout,
        max_fix_iterations=args.max_fixes,
        per_project=args.per_project,
        resume=args.resume,
        dry_run=args.dry_run,
    )
    if verification:
        print("\n" + render_verification_markdown(verification))
    print(f"Migration status: {state.status} (workspace: {state.work_path})")
    return 0 if state.status == "completed" else 1


def _cmd_batch(args: argparse.Namespace) -> int:
    app_paths = [Path(p) for p in args.app]
    root_dir = Path(args.root) if args.root else None
    if not app_paths and not root_dir:
        print("Provide `--root <dir>` and/or one or more `--app <dir>` arguments.", file=sys.stderr)
        return 2

    out_dir = Path(args.output_dir).resolve() if args.output_dir else None
    results = migrate_batch(
        app_paths=app_paths,
        root_dir=root_dir,
        harness=args.harness,
        custom_cmd=args.harness_cmd,
        target_tfm=args.target,
        safety_mode=args.safety,
        output_dir=out_dir,
        model=args.model,
        effort=args.effort,
        timeout=args.timeout,
        max_fix_iterations=args.max_fixes,
        per_project=args.per_project,
        resume=args.resume,
        dry_run=args.dry_run,
    )
    print("\nBatch summary:")
    for r in results:
        print(f"  - {r['app_name']}: {r['status']} (verified={r.get('verified')})")
    return 0 if results and all(r.get("status") == "completed" for r in results) else 1


def _cmd_verify(args: argparse.Namespace) -> int:
    target = Path(args.path).resolve()
    baseline_root = Path(args.baseline).resolve() if args.baseline else target
    baseline = load_baseline_assessment(baseline_root)
    report = verify_migration(
        target,
        baseline=baseline,
        target_tfm=args.target,
        run_build=not args.no_build,
        run_tests=not args.no_tests,
    )
    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(render_verification_markdown(report))
    return 0 if report.passed else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="elevate",
        description="Migrate .NET Framework ASP.NET applications to .NET 10 ASP.NET Core on Linux and Windows using local AI coding harnesses.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")

    sub = parser.add_subparsers(dest="command", required=True)

    p_doc = sub.add_parser("doctor", help="Inspect OS, .NET 10 SDK, git, and available coding harnesses.")
    p_doc.add_argument("--no-probe", action="store_true", help="Skip querying `--version` on discovered harnesses.")
    p_doc.add_argument("--json", action="store_true", help="Emit JSON output.")
    p_doc.set_defaults(func=_cmd_doctor)

    p_assess = sub.add_parser("assess", help="Scan .sln/.csproj/packages.config/Web.config/C# for CVEs, hotspots, and behavioral inventory.")
    p_assess.add_argument("path", help="Application directory or parent folder containing multiple .NET apps.")
    p_assess.add_argument("--live-vuln", action="store_true", help="Also run `dotnet list package --vulnerable` when supported.")
    p_assess.add_argument("--json", action="store_true", help="Emit JSON output.")
    p_assess.set_defaults(func=_cmd_assess)

    p_plan = sub.add_parser("plan", help="Generate topological .NET 10 migration plan.")
    p_plan.add_argument("path", help="Application directory or parent folder containing multiple .NET apps.")
    p_plan.add_argument("--target", default="net10.0", help="Target framework moniker (default: net10.0).")
    p_plan.add_argument("--per-project", action="store_true", help="Create one migration step per library project.")
    p_plan.set_defaults(func=_cmd_plan)

    def _add_migration_flags(p: argparse.ArgumentParser) -> None:
        p.add_argument("--harness", default="auto", help="Coding harness: auto, agy, opencode, goose, claude, codex, gemini, copilot, or custom.")
        p.add_argument("--harness-cmd", default=None, help="Custom harness command template supporting {prompt_file}, {prompt_rel}, {workspace}, {prompt}.")
        p.add_argument("--model", default=None, help="Optional model override passed to the coding harness.")
        p.add_argument("--effort", default=None, help="Optional reasoning effort override (when supported by harness).")
        p.add_argument("--target", default="net10.0", help="Target framework moniker (default: net10.0).")
        p.add_argument("--safety", choices=["backup", "git-branch", "copy", "none"], default="backup", help="Safety mode before modifying files (default: backup).")
        p.add_argument("--output-dir", default=None, help="Output parent directory when using `--safety copy`.")
        p.add_argument("--max-fixes", type=int, default=2, help="Max automated repair rounds on build/parity failure (default: 2).")
        p.add_argument("--timeout", type=int, default=1200, help="Per-step harness timeout in seconds (default: 1200).")
        p.add_argument("--per-project", action="store_true", help="Migrate each library project in its own step.")
        p.add_argument("--resume", action="store_true", help="Resume a previous run from `.elevate/state.json`.")
        p.add_argument("--dry-run", action="store_true", help="Assess, plan, and write prompts without invoking file edits.")

    p_mig = sub.add_parser("migrate", help="Migrate a .NET Framework application (or all apps under a folder) to .NET 10.")
    p_mig.add_argument("path", help="Application directory or parent folder containing multiple .NET apps.")
    _add_migration_flags(p_mig)
    p_mig.set_defaults(func=_cmd_migrate)

    p_batch = sub.add_parser("batch", help="Batch migrate multiple .NET Framework applications.")
    p_batch.add_argument("--root", default=None, help="Root folder containing multiple .NET application folders.")
    p_batch.add_argument("--app", action="append", default=[], help="Explicit application path (repeatable).")
    _add_migration_flags(p_batch)
    p_batch.set_defaults(func=_cmd_batch)

    p_ver = sub.add_parser("verify", help="Verify .NET 10 target, CVE remediation, behavioral parity, and Linux/Windows portability.")
    p_ver.add_argument("path", help="Migrated application directory.")
    p_ver.add_argument("--baseline", default=None, help="Directory containing baseline `.elevate/assessment.json` (defaults to target path).")
    p_ver.add_argument("--target", default="net10.0", help="Expected TargetFramework (default: net10.0).")
    p_ver.add_argument("--no-build", action="store_true", help="Skip `dotnet build`.")
    p_ver.add_argument("--no-tests", action="store_true", help="Skip `dotnet test`.")
    p_ver.add_argument("--json", action="store_true", help="Emit JSON output.")
    p_ver.set_defaults(func=_cmd_verify)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
