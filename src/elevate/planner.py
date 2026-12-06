"""Migration plan generator converting SolutionAssessment into ordered MigrationSteps."""

from __future__ import annotations

from .models import MigrationStep, ProjectInfo, SolutionAssessment


def _uses_ef6(proj: ProjectInfo, assessment: SolutionAssessment) -> bool:
    if any(pkg.name.lower() == "entityframework" for pkg in proj.packages):
        return True
    proj_prefix = proj.relative_path.rsplit("/", 1)[0] + "/" if "/" in proj.relative_path else ""
    return any(
        h.category == "ef6" and (not proj_prefix or h.file_path.startswith(proj_prefix))
        for h in assessment.hotspots
    )


def generate_migration_plan(
    assessment: SolutionAssessment,
    per_project: bool = False,
) -> list[MigrationStep]:
    """Generate ordered MigrationSteps respecting topological dependency order."""
    by_rel = {p.relative_path: p for p in assessment.projects}
    ordered_projects = [by_rel[r] for r in assessment.migration_order if r in by_rel]

    steps: list[MigrationStep] = []
    lib_buffer: list[ProjectInfo] = []
    step_counter = 1

    def _flush_libs() -> None:
        nonlocal step_counter, lib_buffer
        if not lib_buffer:
            return
        names = ", ".join(p.name for p in lib_buffer)
        steps.append(
            MigrationStep(
                step_id=f"step-{step_counter:02d}-libraries",
                title=f"Migrate libraries ({names})",
                phase="libraries",
                project_paths=[p.relative_path for p in lib_buffer],
            )
        )
        step_counter += 1
        lib_buffer = []

    for proj in ordered_projects:
        if proj.project_type == "test-project":
            continue  # scheduled in final test phase

        if proj.project_type == "class-library":
            if _uses_ef6(proj, assessment):
                _flush_libs()
                steps.append(
                    MigrationStep(
                        step_id=f"step-{step_counter:02d}-data-{proj.name.lower()}",
                        title=f"Migrate EF6 data layer ({proj.name})",
                        phase="data",
                        project_paths=[proj.relative_path],
                    )
                )
                step_counter += 1
            else:
                lib_buffer.append(proj)
                if per_project or len(lib_buffer) >= 3:
                    _flush_libs()
            continue

        _flush_libs()
        if proj.project_type in ("aspnet-mvc", "aspnet-webapi", "owin-host", "aspnet-webforms", "wcf-service"):
            steps.append(
                MigrationStep(
                    step_id=f"step-{step_counter:02d}-web-{proj.name.lower()}",
                    title=f"Migrate ASP.NET host ({proj.name})",
                    phase="web_host",
                    project_paths=[proj.relative_path],
                )
            )
            step_counter += 1
        else:
            steps.append(
                MigrationStep(
                    step_id=f"step-{step_counter:02d}-app-{proj.name.lower()}",
                    title=f"Migrate service/console ({proj.name})",
                    phase="libraries",
                    project_paths=[proj.relative_path],
                )
            )
            step_counter += 1

    _flush_libs()

    test_projects = [p for p in ordered_projects if p.project_type == "test-project"]
    if test_projects:
        steps.append(
            MigrationStep(
                step_id=f"step-{step_counter:02d}-tests",
                title=f"Migrate & add parity tests ({', '.join(p.name for p in test_projects)})",
                phase="tests",
                project_paths=[p.relative_path for p in test_projects],
            )
        )
    elif ordered_projects:
        # Even if there were no legacy test projects, create a parity test step for the web app
        web_hosts = [p.relative_path for p in ordered_projects if p.project_type in ("aspnet-mvc", "aspnet-webapi", "owin-host")]
        if web_hosts:
            steps.append(
                MigrationStep(
                    step_id=f"step-{step_counter:02d}-tests",
                    title="Create ASP.NET Core 10 parity integration tests",
                    phase="tests",
                    project_paths=web_hosts,
                )
            )

    return steps


def render_plan_markdown(assessment: SolutionAssessment, steps: list[MigrationStep], target_tfm: str) -> str:
    lines = [
        f"# Migration Plan: {assessment.app_name} -> `{target_tfm}`",
        "",
        f"Total Steps: {len(steps)}",
        "",
    ]
    for idx, step in enumerate(steps, start=1):
        lines.append(f"## {idx}. {step.title} (`{step.step_id}`)")
        lines.append(f"- **Phase**: `{step.phase}`")
        lines.append(f"- **Projects**: {', '.join(f'`{p}`' for p in step.project_paths)}")
        lines.append("")
    return "\n".join(lines)
