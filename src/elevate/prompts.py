"""Structured prompt builders for coding harnesses."""

from __future__ import annotations

import json
from pathlib import Path

from .models import MigrationStep, ProjectInfo, SolutionAssessment, VerificationReport


def _format_project_summary(projects: list[ProjectInfo]) -> str:
    lines: list[str] = []
    for p in projects:
        pkgs = ", ".join(f"{pkg.name}@{pkg.version}" for pkg in p.packages[:25]) or "None"
        refs = ", ".join(p.project_references) or "None"
        lines.append(
            f"- **{p.name}** (`{p.relative_path}`)\n"
            f"  - Type: `{p.project_type}`, Current TFM: `{', '.join(p.target_frameworks) or 'unknown'}`, SDK-style: `{p.sdk_style}`\n"
            f"  - ProjectReferences: {refs}\n"
            f"  - Packages: {pkgs}"
        )
    return "\n".join(lines)


def _format_cve_guidance(assessment: SolutionAssessment, project_names: set[str]) -> str:
    relevant = [
        f
        for f in assessment.cve_findings
        if not project_names or not f.project_names or any(pn in project_names for pn in f.project_names)
    ]
    if not relevant:
        return "No CVE-flagged packages in scope; verify all transitive packages target .NET 10 cleanly."

    lines = []
    for f in relevant:
        cves = ", ".join(f.cves) if f.cves else "EOL/Legacy"
        lines.append(
            f"- `{f.package_id}` ({f.installed_version}) [{f.severity} | {cves}] -> Replace with **{f.recommended_replacement}** (`{f.recommended_version}`). {f.reason}"
        )
    return "\n".join(lines)


def _format_hotspots(assessment: SolutionAssessment, step_project_dirs: list[str]) -> str:
    relevant = []
    for h in assessment.hotspots:
        if not step_project_dirs or any(h.file_path.startswith(d) for d in step_project_dirs):
            relevant.append(h)
    if not relevant:
        return "No specific API hotspots flagged in this scope."

    lines = []
    for h in relevant[:60]:
        xplat_tag = " [CROSS-PLATFORM RISK]" if h.cross_platform_risk else ""
        lines.append(f"- `{h.file_path}:{h.line}` (`{h.symbol}`){xplat_tag}: {h.migration_guidance}")
    return "\n".join(lines)


def _format_manifest_excerpt(assessment: SolutionAssessment) -> str:
    bm = assessment.behavioral_manifest
    endpoints_text = "\n".join(
        f"  - [{','.join(e.http_methods)}] `{e.route_template}` -> `{e.controller}.{e.action}` "
        f"(Auth: {', '.join(e.auth_attributes) or 'none'}, Source: `{e.file_path}:{e.line}`)"
        for e in bm.endpoints[:120]
    ) or "  - None"

    return (
        f"- **Auth Modes**: {', '.join(bm.auth_modes) or 'None'}\n"
        f"- **AppSettings Keys**: {', '.join(bm.app_settings_keys) or 'None'}\n"
        f"- **ConnectionStrings**: {', '.join(bm.connection_string_names) or 'None'}\n"
        f"- **Global Filters**: {', '.join(sorted(set(bm.global_filters))) or 'None'}\n"
        f"- **Global.asax**: {', '.join(bm.global_asax_files) or 'None'}\n"
        f"- **OWIN Startup**: {', '.join(bm.owin_startup_files) or 'None'}\n"
        f"- **Static Bundles**: {', '.join(bm.static_bundles) or 'None'}\n"
        f"- **Background Jobs**: {', '.join(bm.background_jobs) or 'None'}\n"
        f"- **Endpoints to Preserve**:\n{endpoints_text}"
    )


def build_step_prompt(
    step: MigrationStep,
    assessment: SolutionAssessment,
    target_tfm: str = "net10.0",
) -> str:
    """Create a focused, self-contained migration instruction prompt for one step."""
    by_rel = {p.relative_path: p for p in assessment.projects}
    step_projects = [by_rel[r] for r in step.project_paths if r in by_rel]
    project_names = {p.name for p in step_projects}
    project_dirs = [str(Path(p.relative_path).parent.as_posix()).rstrip(".") for p in step_projects]
    normalized_dirs = [("" if d == "." else f"{d}/") for d in project_dirs]

    phase_instructions = {
        "libraries": (
            "### Phase Focus: Class Libraries / Shared Projects\n"
            "1. Convert each listed `.csproj` to SDK-style (`<Project Sdk=\"Microsoft.NET.Sdk\">`) targeting `<TargetFramework>net10.0</TargetFramework>`.\n"
            "2. Remove `packages.config` and legacy `Properties/AssemblyInfo.cs` (unless custom non-SDK attributes must stay with `<GenerateAssemblyInfo>false</GenerateAssemblyInfo>`).\n"
            "3. Replace `System.Configuration.ConfigurationManager` with `Microsoft.Extensions.Configuration.Abstractions` (`IConfiguration`) / `IOptions<T>`.\n"
            "4. Remove all `System.Web` dependencies (pass abstractions/DTOs or use `Microsoft.AspNetCore.Http.Abstractions` / `IHttpContextAccessor` only if strictly needed).\n"
            "5. Replace `System.Data.SqlClient` with `Microsoft.Data.SqlClient` and eliminate all CVE-flagged packages.\n"
            "6. Keep public class/method signatures and business logic behavior identical so downstream projects migrate cleanly.\n"
        ),
        "data": (
            "### Phase Focus: Data Access / Entity Framework 6 -> EF Core 10\n"
            "1. Convert the project to SDK-style `net10.0`.\n"
            "2. Upgrade Entity Framework 6 (`EntityFramework`) to `Microsoft.EntityFrameworkCore` (`10.0.*`) and `Microsoft.EntityFrameworkCore.SqlServer` (or appropriate provider) + `Microsoft.Data.SqlClient`.\n"
            "3. Migrate `DbModelBuilder` -> `ModelBuilder` in `OnModelCreating`, update `DbContext(DbContextOptions<T> options)`, and preserve table/column/relationship mappings.\n"
            "4. Preserve all connection string names from `Web.config`/`App.config`.\n"
            "5. Ensure queries, transactions, and async behavior preserve exact semantics.\n"
        ),
        "web_host": (
            "### Phase Focus: ASP.NET Core 10 Web Host (`Program.cs`, Controllers, Auth, Config)\n"
            "1. Convert the web `.csproj` to `<Project Sdk=\"Microsoft.NET.Sdk.Web\">` with `<TargetFramework>net10.0</TargetFramework>`.\n"
            "2. Remove `packages.config`, `Web.config` runtime bindings, `Global.asax` / `Global.asax.cs`, `App_Start/*` (`RouteConfig`, `WebApiConfig`, `FilterConfig`, `BundleConfig`), and OWIN `Startup.cs` after porting all logic into `Program.cs`.\n"
            "3. Create `appsettings.json` (and `appsettings.Development.json`) preserving EVERY `appSettings` key and `connectionStrings` name from `Web.config`.\n"
            "4. In `Program.cs`, wire up DI (`AddControllersWithViews()` / `AddControllers()`), DbContext, authentication/authorization, CORS, global filters, static files (`wwwroot/`), and routing (preserving legacy route templates and JSON casing conventions!).\n"
            "5. Migrate MVC 5 `Controller` and Web API 2 `ApiController` classes to ASP.NET Core `Controller` / `ControllerBase`, replacing `IHttpActionResult`/`HttpResponseMessage` with `IActionResult`/`ActionResult<T>`, `[FromUri]`->`[FromQuery]`, `HttpPostedFileBase`->`IFormFile`, `HttpContext.Current`->`HttpContext`/`IHttpContextAccessor`.\n"
            "6. Verify EVERY endpoint in the Behavioral Preservation Inventory below exists with matching route template, HTTP verb, auth attributes, and functional behavior.\n"
        ),
        "tests": (
            "### Phase Focus: Test Projects & Behavioral Parity Tests\n"
            "1. Convert existing test `.csproj` files to SDK-style `net10.0` with `Microsoft.NET.Test.Sdk` and latest CVE-free xUnit/NUnit/MSTest packages.\n"
            "2. Update mocks/fixtures for ASP.NET Core types (`ControllerContext`, `HttpContext`, `DefaultHttpContext`, EF Core InMemory/Sqlite or repository mocks).\n"
            "3. Add integration tests using `Microsoft.AspNetCore.Mvc.Testing` (`WebApplicationFactory<Program>`) verifying key routes, status codes, auth enforcement, and JSON responses from the Behavioral Manifest.\n"
            "4. Ensure `dotnet test` passes 100%.\n"
        ),
    }

    lines = [
        f"# Elevate Migration Step: {step.title}",
        f"- **Step ID**: `{step.step_id}`",
        f"- **Phase**: `{step.phase}`",
        f"- **Target Framework**: `{target_tfm}`",
        f"- **Application**: `{assessment.app_name}`",
        "",
        "## Non-Negotiable Migration Rules",
        "1. **Preserve 100% of application functionality**, routes, business rules, validation, auth rules, and API contracts.",
        "2. **Remediate all CVEs & legacy EOL packages**: do not retain vulnerable versions or .NET Framework-only packages.",
        "3. **Cross-platform (Linux & Windows) compatibility**: no `System.Drawing`, no hardcoded `C:\\` paths, no unguarded Windows Registry/EventLog, use `Path.Combine` and `Microsoft.Data.SqlClient`.",
        "4. **Keep `.elevate/` artifacts intact**: do not modify files inside `.elevate/`.",
        "",
        phase_instructions.get(step.phase, ""),
        "## Projects in Scope for This Step",
        _format_project_summary(step_projects),
        "",
        "## CVE & Package Replacements Required",
        _format_cve_guidance(assessment, project_names),
        "",
        "## API Compatibility Hotspots in Scope",
        _format_hotspots(assessment, normalized_dirs),
        "",
        "## Behavioral Preservation Inventory (Reference)",
        _format_manifest_excerpt(assessment),
        "",
        "## Completion Checklist",
        "- Apply all file changes directly in the workspace.",
        "- If `dotnet` SDK 10 is available in your environment, run `dotnet build` (and `dotnet test` if applicable) and resolve any compiler/test errors before finishing.",
        "- Provide a concise summary of migrated files, package upgrades, and any notable behavior-preservation decisions.",
    ]
    return "\n".join(lines)


def build_fix_prompt(
    step: MigrationStep,
    assessment: SolutionAssessment,
    build_output: str,
    verification: VerificationReport | None = None,
    target_tfm: str = "net10.0",
) -> str:
    """Create a targeted repair prompt when build, tests, or parity verification fails."""
    issues: list[str] = []
    if build_output.strip():
        issues.append("### Build / Test Errors\n```\n" + build_output.strip()[-6000:] + "\n```")
    if verification and not verification.passed:
        failed_checks = [c for c in verification.checks if not c.passed]
        check_lines = [f"- **{c.name}** [{c.severity}]: {c.details}" for c in failed_checks]
        if verification.missing_endpoints:
            check_lines.append("- **Missing endpoints**: " + ", ".join(verification.missing_endpoints[:30]))
        if verification.remaining_legacy_packages:
            check_lines.append("- **Remaining legacy/CVE packages**: " + ", ".join(verification.remaining_legacy_packages))
        if verification.remaining_system_web_files:
            check_lines.append("- **Remaining System.Web files**: " + ", ".join(verification.remaining_system_web_files[:20]))
        issues.append("### Parity & Security Verification Failures\n" + "\n".join(check_lines))

    return "\n\n".join(
        [
            f"# Elevate Repair Step: {step.title} ({step.step_id})",
            f"Target Framework: `{target_tfm}`. Fix all errors and verification gaps below while preserving all application functionality and Linux/Windows cross-platform compatibility.",
            *issues,
            "## Behavioral Manifest Reference\n" + json.dumps(
                {
                    "endpoints": [
                        {
                            "controller": e.controller,
                            "action": e.action,
                            "methods": e.http_methods,
                            "route": e.route_template,
                            "auth": e.auth_attributes,
                        }
                        for e in assessment.behavioral_manifest.endpoints[:60]
                    ],
                    "app_settings_keys": assessment.behavioral_manifest.app_settings_keys,
                    "connection_string_names": assessment.behavioral_manifest.connection_string_names,
                },
                indent=2,
            ),
            "Apply fixes directly in the workspace and verify compilation/tests if `dotnet` SDK is available.",
        ]
    )
