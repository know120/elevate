"""Stateful, resumable single-app and batch migration orchestrator."""

from __future__ import annotations

import json
import uuid
from dataclasses import asdict
from pathlib import Path
from typing import Callable, Sequence

from .analyzer import assess_application, discover_applications, render_assessment_markdown
from .harnesses import invoke_harness, select_harness
from .models import MigrationState, MigrationStep, SolutionAssessment, VerificationReport
from .planner import generate_migration_plan, render_plan_markdown
from .platform_utils import create_backup_copy, ensure_git_safety_branch, utc_now_iso
from .prompts import build_fix_prompt, build_step_prompt
from .verifier import render_verification_markdown, run_dotnet_build_and_test, verify_migration

ELEVATE_DIR = ".elevate"


def _write_json(path: Path, data: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")


def _load_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def save_assessment_artifacts(work_path: Path, assessment: SolutionAssessment) -> Path:
    """Persist assessment.json, assessment.md, and behavioral_manifest.json under .elevate/."""
    meta_dir = work_path / ELEVATE_DIR
    meta_dir.mkdir(parents=True, exist_ok=True)
    _write_json(meta_dir / "assessment.json", assessment.to_dict())
    _write_json(meta_dir / "behavioral_manifest.json", asdict(assessment.behavioral_manifest))
    (meta_dir / "assessment.md").write_text(render_assessment_markdown(assessment), encoding="utf-8")
    return meta_dir


def load_baseline_assessment(work_path: Path) -> SolutionAssessment | None:
    """Reload baseline SolutionAssessment from .elevate/assessment.json if present."""
    path = work_path / ELEVATE_DIR / "assessment.json"
    if not path.is_file():
        return None
    raw = _load_json(path)
    from .models import (
        ApiHotspot,
        BehavioralManifest,
        ConfigEntry,
        CveFinding,
        EndpointSpec,
        PackageRef,
        ProjectInfo,
    )

    projects = []
    for p in raw.get("projects", []):
        pkgs = [PackageRef(**pkg) for pkg in p.get("packages", [])]
        p_copy = dict(p)
        p_copy["packages"] = pkgs
        projects.append(ProjectInfo(**p_copy))

    bm_raw = raw.get("behavioral_manifest", {})
    bm_eps = [EndpointSpec(**e) for e in bm_raw.get("endpoints", [])]
    bm_copy = dict(bm_raw)
    bm_copy["endpoints"] = bm_eps
    bm = BehavioralManifest(**bm_copy)

    return SolutionAssessment(
        app_name=raw["app_name"],
        root_path=raw["root_path"],
        solutions=raw.get("solutions", []),
        projects=projects,
        migration_order=raw.get("migration_order", []),
        cve_findings=[CveFinding(**c) for c in raw.get("cve_findings", [])],
        hotspots=[ApiHotspot(**h) for h in raw.get("hotspots", [])],
        config_entries=[ConfigEntry(**c) for c in raw.get("config_entries", [])],
        behavioral_manifest=bm,
        windows_only_risks=raw.get("windows_only_risks", []),
        blockers=raw.get("blockers", []),
        assessed_at=raw.get("assessed_at", ""),
    )


def _prepare_workspace(
    app_path: Path,
    run_id: str,
    safety_mode: str,
    output_dir: Path | None,
    log: Callable[[str], None],
) -> tuple[Path, str, str]:
    """Prepare safe working directory / backup / git branch before modifying files."""
    src = app_path.resolve()
    if safety_mode == "copy":
        if output_dir is None:
            work_path = src.parent / f"{src.name}_net10"
        else:
            work_path = output_dir.resolve() / src.name
        if not work_path.exists():
            log(f"[safety:copy] Copying {src} -> {work_path}")
            create_backup_copy(src, work_path)
        else:
            log(f"[safety:copy] Reusing existing workspace {work_path}")
        return work_path, "", ""

    if safety_mode == "git-branch":
        branch = f"elevate/migrate-net10-{run_id[:8]}"
        ok, msg = ensure_git_safety_branch(src, branch)
        if ok:
            log(f"[safety:git-branch] {msg}")
            return src, branch, ""
        log(f"[safety:git-branch] Fallback to backup copy ({msg})")
        safety_mode = "backup"

    if safety_mode == "backup":
        backup_dir = src.parent / f".{src.name}.elevate-backup-{run_id}"
        if not backup_dir.exists():
            log(f"[safety:backup] Creating snapshot at {backup_dir}")
            create_backup_copy(src, backup_dir)
        return src, "", str(backup_dir)

    return src, "", ""


def migrate_application(
    app_path: Path,
    harness: str = "auto",
    custom_cmd: str | None = None,
    target_tfm: str = "net10.0",
    safety_mode: str = "backup",
    output_dir: Path | None = None,
    model: str | None = None,
    effort: str | None = None,
    timeout: int = 1200,
    max_fix_iterations: int = 2,
    per_project: bool = False,
    resume: bool = False,
    dry_run: bool = False,
    log: Callable[[str], None] = print,
) -> tuple[MigrationState, VerificationReport | None]:
    """Run full phased migration for one .NET Framework application."""
    app_root = Path(app_path).resolve()
    if not app_root.exists():
        raise FileNotFoundError(f"Application path does not exist: {app_root}")

    state_file_candidate = app_root / ELEVATE_DIR / "state.json"
    if output_dir is not None and safety_mode == "copy":
        copied_candidate = output_dir.resolve() / app_root.name / ELEVATE_DIR / "state.json"
        if copied_candidate.is_file():
            state_file_candidate = copied_candidate

    state: MigrationState | None = None
    work_path: Path
    assessment: SolutionAssessment | None = None

    if resume and state_file_candidate.is_file():
        state = MigrationState.from_dict(_load_json(state_file_candidate))
        work_path = Path(state.work_path).resolve()
        assessment = load_baseline_assessment(work_path)
        log(f"[resume] Resuming run {state.run_id} in {work_path}")
    else:
        run_id = utc_now_iso().replace(":", "").replace("-", "") + "-" + uuid.uuid4().hex[:6]
        if dry_run and safety_mode in ("backup", "git-branch"):
            # Dry-run should not leave extra backup snapshots or switch git branches
            work_path, branch_name, backup_path = app_root, "", ""
        else:
            work_path, branch_name, backup_path = _prepare_workspace(
                app_root, run_id, safety_mode, output_dir, log
            )

        log(f"[assess] Scanning {work_path} ...")
        assessment = assess_application(work_path)
        save_assessment_artifacts(work_path, assessment)
        steps = generate_migration_plan(assessment, per_project=per_project)
        _write_json(work_path / ELEVATE_DIR / "migration_plan.json", [asdict(s) for s in steps])
        (work_path / ELEVATE_DIR / "MIGRATION_PLAN.md").write_text(
            render_plan_markdown(assessment, steps, target_tfm), encoding="utf-8"
        )

        harness_name, _ = select_harness(preferred=harness, custom_cmd=custom_cmd)
        state = MigrationState(
            run_id=run_id,
            app_name=assessment.app_name,
            app_path=str(app_root),
            work_path=str(work_path),
            target_tfm=target_tfm,
            harness_name=harness_name,
            safety_mode=safety_mode,
            branch_name=branch_name,
            backup_path=backup_path,
            status="running",
            steps=steps,
            created_at=utc_now_iso(),
            updated_at=utc_now_iso(),
        )

    assert state is not None
    if assessment is None:
        assessment = assess_application(work_path)
        save_assessment_artifacts(work_path, assessment)

    harness_name, harness_exec = select_harness(
        preferred=harness if harness != "auto" else (state.harness_name or "auto"),
        custom_cmd=custom_cmd,
    )
    assert harness_exec is not None
    state.harness_name = harness_name
    state.status = "running"

    run_dir = work_path / ELEVATE_DIR / "runs" / state.run_id
    prompts_dir = run_dir / "prompts"
    logs_dir = run_dir / "logs"
    prompts_dir.mkdir(parents=True, exist_ok=True)
    logs_dir.mkdir(parents=True, exist_ok=True)

    def _save_state() -> None:
        state.updated_at = utc_now_iso()
        _write_json(work_path / ELEVATE_DIR / "state.json", state.to_dict())

    _save_state()
    log(f"[harness] Using coding harness: {harness_name} ({harness_exec})")

    if not state.steps:
        log("[warn] No .csproj projects found; skipping migration steps.")

    for step in state.steps:
        if step.status == "completed":
            log(f"[skip] {step.step_id} already completed")
            continue

        step.status = "in_progress"
        step.harness_name = harness_name
        step.attempts += 1
        _save_state()

        prompt_text = build_step_prompt(step, assessment, target_tfm=target_tfm)
        prompt_file = prompts_dir / f"{step.step_id}.md"
        prompt_file.write_text(prompt_text, encoding="utf-8")
        step.prompt_file = str(prompt_file)

        log(f"[step] {step.step_id}: {step.title}")
        log_file = logs_dir / f"{step.step_id}_attempt_{step.attempts}.log"
        res = invoke_harness(
            harness_name=harness_name,
            executable_or_template=harness_exec,
            workspace=work_path,
            prompt_file=prompt_file,
            log_file=log_file,
            model=model,
            effort=effort,
            timeout=timeout,
            dry_run=dry_run,
        )

        step.summary = res.summary
        if not res.success:
            step.status = "failed"
            step.last_error = f"Harness exited with code {res.returncode}: {res.stderr[:500]}"
            state.status = "failed"
            _save_state()
            log(f"[fail] {step.step_id}: {step.last_error}")
            return state, None

        # Run incremental build verification + fix loop if .NET 10 SDK is installed (and not dry_run)
        if not dry_run:
            for fix_round in range(max_fix_iterations + 1):
                build_ok, tests_ok, build_log = run_dotnet_build_and_test(
                    work_path, run_tests=(step.phase == "tests")
                )
                if build_ok is None:
                    # .NET 10 SDK not installed locally; skip build loop gracefully
                    break
                all_ok = bool(build_ok) and (tests_ok is None or bool(tests_ok))
                if all_ok:
                    step.verification_passed = True
                    break
                if fix_round >= max_fix_iterations:
                    step.status = "failed"
                    step.last_error = f"Build/test failed after {max_fix_iterations} fix iterations."
                    state.status = "failed"
                    _save_state()
                    log(f"[fail] {step.step_id}: {step.last_error}")
                    return state, None

                log(f"[fix] {step.step_id} build/test failed; invoking harness repair round {fix_round + 1}...")
                fix_prompt = build_fix_prompt(step, assessment, build_log, target_tfm=target_tfm)
                fix_file = prompts_dir / f"{step.step_id}_fix_{fix_round + 1}.md"
                fix_file.write_text(fix_prompt, encoding="utf-8")
                fix_log = logs_dir / f"{step.step_id}_fix_{fix_round + 1}.log"
                fix_res = invoke_harness(
                    harness_name=harness_name,
                    executable_or_template=harness_exec,
                    workspace=work_path,
                    prompt_file=fix_file,
                    log_file=fix_log,
                    model=model,
                    effort=effort,
                    timeout=timeout,
                    dry_run=False,
                )
                if not fix_res.success:
                    step.status = "failed"
                    step.last_error = f"Repair turn failed ({fix_res.returncode})"
                    state.status = "failed"
                    _save_state()
                    return state, None

        step.status = "completed"
        step.last_error = ""
        _save_state()
        log(f"[done] {step.step_id}")

    # Final full verification & parity repair loop
    verification: VerificationReport | None = None
    if not dry_run:
        log("[verify] Running final .NET 10, CVE, behavioral parity, and cross-platform checks...")
        for round_idx in range(max_fix_iterations + 1):
            verification = verify_migration(
                work_path,
                baseline=assessment,
                target_tfm=target_tfm,
                run_build=True,
                run_tests=True,
            )
            if verification.passed:
                break
            if round_idx >= max_fix_iterations:
                break

            log(f"[verify-fix] Parity/security checks failed; invoking harness repair round {round_idx + 1}...")
            final_step = MigrationStep(
                step_id=f"verify-fix-{round_idx + 1}",
                title="Resolve final parity and CVE verification gaps",
                phase="verify",
                project_paths=[p.relative_path for p in assessment.projects],
            )
            fix_prompt = build_fix_prompt(final_step, assessment, "", verification=verification, target_tfm=target_tfm)
            fix_file = prompts_dir / f"verify_fix_{round_idx + 1}.md"
            fix_file.write_text(fix_prompt, encoding="utf-8")
            fix_log = logs_dir / f"verify_fix_{round_idx + 1}.log"
            invoke_harness(
                harness_name=harness_name,
                executable_or_template=harness_exec,
                workspace=work_path,
                prompt_file=fix_file,
                log_file=fix_log,
                model=model,
                effort=effort,
                timeout=timeout,
                dry_run=False,
            )

        assert verification is not None
        _write_json(work_path / ELEVATE_DIR / "migration_report.json", verification.to_dict())
        (work_path / ELEVATE_DIR / "MIGRATION_REPORT.md").write_text(
            render_verification_markdown(verification), encoding="utf-8"
        )
        state.status = "completed" if verification.passed else "failed"
    else:
        state.status = "completed"

    _save_state()
    return state, verification


def migrate_batch(
    app_paths: Sequence[Path],
    root_dir: Path | None = None,
    harness: str = "auto",
    custom_cmd: str | None = None,
    target_tfm: str = "net10.0",
    safety_mode: str = "backup",
    output_dir: Path | None = None,
    model: str | None = None,
    effort: str | None = None,
    timeout: int = 1200,
    max_fix_iterations: int = 2,
    per_project: bool = False,
    resume: bool = False,
    dry_run: bool = False,
    log: Callable[[str], None] = print,
) -> list[dict]:
    """Discover and migrate multiple .NET Framework applications, returning summary records."""
    targets: list[Path] = []
    for p in app_paths:
        targets.extend(discover_applications(Path(p)))
    if root_dir is not None:
        targets.extend(discover_applications(Path(root_dir)))

    # Deduplicate preserving order
    unique_targets: list[Path] = []
    seen: set[Path] = set()
    for t in targets:
        rt = t.resolve()
        if rt not in seen:
            seen.add(rt)
            unique_targets.append(rt)

    results: list[dict] = []
    for idx, app_dir in enumerate(unique_targets, start=1):
        log(f"\n=== [{idx}/{len(unique_targets)}] Migrating {app_dir.name} ({app_dir}) ===")
        try:
            state, ver = migrate_application(
                app_dir,
                harness=harness,
                custom_cmd=custom_cmd,
                target_tfm=target_tfm,
                safety_mode=safety_mode,
                output_dir=output_dir,
                model=model,
                effort=effort,
                timeout=timeout,
                max_fix_iterations=max_fix_iterations,
                per_project=per_project,
                resume=resume,
                dry_run=dry_run,
                log=log,
            )
            results.append(
                {
                    "app_name": state.app_name,
                    "app_path": state.app_path,
                    "work_path": state.work_path,
                    "status": state.status,
                    "harness": state.harness_name,
                    "verified": ver.passed if ver else None,
                    "preserved_endpoints": ver.preserved_endpoints if ver else None,
                    "total_endpoints": ver.total_manifest_endpoints if ver else None,
                }
            )
        except Exception as exc:
            log(f"[error] Failed migrating {app_dir}: {exc}")
            results.append(
                {
                    "app_name": app_dir.name,
                    "app_path": str(app_dir),
                    "work_path": str(app_dir),
                    "status": "error",
                    "error": str(exc),
                }
            )

    report_base = (output_dir.resolve() if output_dir else (Path(root_dir).resolve() if root_dir else Path.cwd()))
    _write_json(report_base / "batch_report.json", results)
    md_lines = [
        "# Batch .NET 10 Migration Report",
        "",
        "| Application | Status | Harness | Verified | Endpoints |",
        "|---|---|---|---|---|",
    ]
    for r in results:
        eps = (
            f"{r['preserved_endpoints']}/{r['total_endpoints']}"
            if r.get("preserved_endpoints") is not None
            else "-"
        )
        md_lines.append(
            f"| `{r['app_name']}` | `{r['status']}` | `{r.get('harness', '-')}` | `{r.get('verified', '-')}` | {eps} |"
        )
    (report_base / "BATCH_MIGRATION_REPORT.md").write_text("\n".join(md_lines) + "\n", encoding="utf-8")
    return results
