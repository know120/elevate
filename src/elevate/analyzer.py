"""Deterministic static analyzer for .NET Framework solutions and ASP.NET apps."""

from __future__ import annotations

import os
import re
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Iterable

from .cve_db import evaluate_packages, run_dotnet_vulnerable_audit
from .models import (
    ApiHotspot,
    BehavioralManifest,
    ConfigEntry,
    EndpointSpec,
    PackageRef,
    ProjectInfo,
    SolutionAssessment,
)
from .platform_utils import normalize_rel_path, utc_now_iso

IGNORED_DIRS = {
    ".git",
    ".vs",
    ".vscode",
    ".idea",
    ".elevate",
    "bin",
    "obj",
    "packages",
    "node_modules",
    "TestResults",
}

SLN_PROJECT_RE = re.compile(
    r'^Project\("\{[^"]+\}"\)\s*=\s*"(?P<name>[^"]+)"\s*,\s*"(?P<path>[^"]+)"\s*,\s*"(?P<guid>\{[^"]+\})"',
    re.MULTILINE,
)

CS_CONTROLLER_RE = re.compile(
    r"public\s+(?:sealed\s+|abstract\s+|partial\s+)?class\s+(?P<name>[A-Za-z0-9_]+)\s*:\s*(?P<base>[A-Za-z0-9_<>,.\s]+)"
)
CS_METHOD_RE = re.compile(
    r"public\s+(?:async\s+)?(?P<ret>[A-Za-z0-9_<>\[\],\s?]+?)\s+(?P<name>[A-Za-z0-9_]+)\s*\("
)
CS_ATTR_ROUTE_RE = re.compile(r'\[(?:Route|RoutePrefix)\(\s*"([^"]+)"')
CS_HTTP_VERB_RE = re.compile(r"\[(HttpGet|HttpPost|HttpPut|HttpDelete|HttpPatch|AcceptVerbs)(?:\(([^)]*)\))?\]")
CS_AUTH_ATTR_RE = re.compile(r"\[(Authorize(?:\([^)]*\))?|AllowAnonymous|ValidateAntiForgeryToken)\]")
MAP_ROUTE_RE = re.compile(r'(?:MapRoute|MapHttpRoute)\s*\([^)]*name:\s*"([^"]+)"|MapHttpAttributeRoutes\s*\(')
FILTER_ADD_RE = re.compile(r"filters\.Add\s*\(\s*new\s+([A-Za-z0-9_.<>]+)")
BUNDLE_ADD_RE = re.compile(r'bundles\.Add\s*\(\s*new\s+[A-Za-z0-9_.]+\(\s*"([^"]+)"')

HOTSPOT_PATTERNS: list[tuple[str, str, re.Pattern[str], str, str, bool]] = [
    (
        "system_web",
        "HttpContext.Current",
        re.compile(r"\bHttpContext\.Current\b"),
        "high",
        "Replace HttpContext.Current with injected IHttpContextAccessor or pass request data explicitly.",
        False,
    ),
    (
        "system_web",
        "System.Web namespace",
        re.compile(r"^\s*using\s+System\.Web(?:\.[A-Za-z0-9_]+)*\s*;", re.MULTILINE),
        "high",
        "Migrate System.Web / System.Web.Mvc / System.Web.Http usages to Microsoft.AspNetCore.*.",
        False,
    ),
    (
        "system_web",
        "HttpRuntime.Cache / HttpContext.Cache",
        re.compile(r"\b(?:HttpRuntime\.Cache|HttpContext\.Current\.Cache)\b"),
        "medium",
        "Replace with IMemoryCache or IDistributedCache via ASP.NET Core DI.",
        False,
    ),
    (
        "system_web",
        "Server.MapPath / HostingEnvironment.MapPath",
        re.compile(r"\b(?:Server|HostingEnvironment)\.MapPath\b"),
        "medium",
        "Replace with IWebHostEnvironment.ContentRootPath / WebRootPath + Path.Combine.",
        False,
    ),
    (
        "system_web",
        "HttpPostedFileBase",
        re.compile(r"\bHttpPostedFileBase\b"),
        "medium",
        "Replace HttpPostedFileBase with Microsoft.AspNetCore.Http.IFormFile.",
        False,
    ),
    (
        "system_web",
        "FormsAuthentication",
        re.compile(r"\bFormsAuthentication\b"),
        "high",
        "Replace FormsAuthentication with ASP.NET Core Cookie Authentication (AddAuthentication().AddCookie()).",
        False,
    ),
    (
        "system_web",
        "HttpResponseMessage / IHttpActionResult",
        re.compile(r"\b(?:HttpResponseMessage|IHttpActionResult)\b|(?<!\[)\bApiController\b"),
        "high",
        "Migrate Web API 2 ApiController/IHttpActionResult/HttpResponseMessage to ControllerBase + ActionResult<T> / IActionResult.",
        False,
    ),
    (
        "configuration",
        "ConfigurationManager",
        re.compile(r"\bConfigurationManager\.(?:AppSettings|ConnectionStrings|GetSection)\b"),
        "medium",
        "Replace ConfigurationManager with IConfiguration / IOptions<T> bound to appsettings.json.",
        False,
    ),
    (
        "ef6",
        "Entity Framework 6 (System.Data.Entity)",
        re.compile(r"\bSystem\.Data\.Entity\b|\bDbModelBuilder\b|\bEntityState\b"),
        "high",
        "Migrate EF6 DbContext/DbModelBuilder to EF Core 10 (Microsoft.EntityFrameworkCore, OnModelCreating(ModelBuilder)).",
        False,
    ),
    (
        "owin",
        "OWIN IAppBuilder / OwinStartup",
        re.compile(r"\bIAppBuilder\b|\bOwinStartup\b"),
        "medium",
        "Port OWIN Startup middleware configuration into ASP.NET Core Program.cs (app.Use* / builder.Services.Add*).",
        False,
    ),
    (
        "wcf",
        "WCF ServiceModel",
        re.compile(r"\b(?:System\.ServiceModel|ServiceHost|OperationContract|ServiceContract|ChannelFactory)\b"),
        "high",
        "Migrate WCF endpoints/clients to CoreWCF, gRPC, or ASP.NET Core HTTP/REST + HttpClient.",
        False,
    ),
    (
        "windows_only",
        "System.Drawing (GDI+)",
        re.compile(r"\bSystem\.Drawing\b"),
        "high",
        "System.Drawing.Common fails on Linux in .NET 6+; replace with SixLabors.ImageSharp or SkiaSharp.",
        True,
    ),
    (
        "windows_only",
        "Windows Registry",
        re.compile(r"\bMicrosoft\.Win32\.Registry\b|\bRegistryKey\b"),
        "high",
        "Replace Windows Registry access with IConfiguration/environment variables/file config, or guard with OperatingSystem.IsWindows().",
        True,
    ),
    (
        "windows_only",
        "Windows ServiceBase / EventLog",
        re.compile(r"\b(?:System\.ServiceProcess|ServiceBase|System\.Diagnostics\.EventLog)\b"),
        "medium",
        "Use BackgroundService + Microsoft.Extensions.Hosting.WindowsServices/Systemd and ILogger for cross-platform hosting.",
        True,
    ),
    (
        "windows_only",
        "System.DirectoryServices",
        re.compile(r"\bSystem\.DirectoryServices\b"),
        "medium",
        "System.DirectoryServices is Windows-only; consider Novell.Directory.Ldap.NETStandard or System.DirectoryServices.Protocols.",
        True,
    ),
    (
        "windows_only",
        "Windows-specific drive path literal",
        re.compile(r'@?"[A-Za-z]:\\\\[^"\r\n]+"'),
        "medium",
        "Avoid hardcoded Windows drive paths; use configuration + Path.Combine() for Linux & Windows portability.",
        True,
    ),
    (
        "serialization",
        "BinaryFormatter (removed / insecure CVE)",
        re.compile(r"\bBinaryFormatter\b"),
        "critical",
        "BinaryFormatter is removed in .NET 9/10 due to RCE CVEs; replace with System.Text.Json or MessagePack.",
        False,
    ),
]


def _walk_files(root: Path, suffixes: tuple[str, ...] | None = None, filenames: tuple[str, ...] | None = None) -> Iterable[Path]:
    for dirpath, dirnames, filenames_in_dir in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in IGNORED_DIRS)
        for fname in sorted(filenames_in_dir):
            lower = fname.lower()
            if suffixes and any(lower.endswith(s) for s in suffixes):
                yield Path(dirpath) / fname
            elif filenames and lower in filenames:
                yield Path(dirpath) / fname


def discover_applications(root_path: Path) -> list[Path]:
    """Discover distinct .NET application roots under a workspace directory.

    If `root_path` itself contains a `.sln`/`.slnx` or `.csproj`, returns `[root_path]`.
    Otherwise scans subdirectories for top-level app directories containing solutions or projects.
    """
    root = Path(root_path).resolve()
    if not root.exists():
        raise FileNotFoundError(f"Path does not exist: {root}")

    direct_sln = list(root.glob("*.sln")) + list(root.glob("*.slnx")) + list(root.glob("*.csproj"))
    if direct_sln:
        return [root]

    apps: list[Path] = []
    for child in sorted(root.iterdir()):
        if not child.is_dir() or child.name in IGNORED_DIRS or child.name.startswith("."):
            continue
        has_sln = any(child.glob("*.sln")) or any(child.glob("*.slnx"))
        has_csproj = any(_walk_files(child, suffixes=(".csproj",)))
        if has_sln or has_csproj:
            apps.append(child)
    return apps


def _strip_xml_ns(tag: str) -> str:
    if "}" in tag:
        return tag.split("}", 1)[1]
    return tag


def _parse_packages_config(pkg_cfg_path: Path, project_name: str) -> list[PackageRef]:
    packages: list[PackageRef] = []
    try:
        tree = ET.parse(pkg_cfg_path)
    except ET.ParseError:
        return packages

    root = tree.getroot()
    for elem in root.iter():
        if _strip_xml_ns(elem.tag) == "package":
            pkg_id = elem.attrib.get("id", "").strip()
            version = elem.attrib.get("version", "").strip()
            tfm = elem.attrib.get("targetFramework", "").strip()
            if pkg_id:
                packages.append(
                    PackageRef(
                        name=pkg_id,
                        version=version,
                        source="packages.config",
                        target_framework=tfm,
                        project_name=project_name,
                    )
                )
    return packages


def _extract_package_from_hintpath(hint_path: str) -> tuple[str, str] | None:
    # Matches patterns like ..\packages\Newtonsoft.Json.12.0.3\lib\net45\Newtonsoft.Json.dll
    normalized = hint_path.replace("\\", "/")
    m = re.search(r"(?:^|/)packages/([A-Za-z0-9_.-]+?)\.(\d+(?:\.\d+)+[^/]*)/", normalized, re.IGNORECASE)
    if m:
        return m.group(1), m.group(2)
    return None


def parse_csproj(csproj_path: Path, app_root: Path) -> ProjectInfo:
    """Parse legacy MSBuild or SDK-style .csproj into a ProjectInfo."""
    rel_path = normalize_rel_path(csproj_path, app_root)
    proj_name = csproj_path.stem
    proj_dir = csproj_path.parent

    try:
        tree = ET.parse(csproj_path)
        root = tree.getroot()
    except ET.ParseError:
        return ProjectInfo(name=proj_name, path=str(csproj_path.resolve()), relative_path=rel_path)

    sdk_attr = root.attrib.get("Sdk", "")
    sdk_style = bool(sdk_attr)

    target_frameworks: list[str] = []
    project_guid = ""
    output_type = ""
    project_type_guids = ""
    project_refs: list[str] = []
    packages: list[PackageRef] = []
    framework_refs: list[str] = []

    for elem in root.iter():
        tag = _strip_xml_ns(elem.tag)
        text = (elem.text or "").strip()

        if tag == "TargetFrameworkVersion" and text:
            target_frameworks.append(text)
        elif tag == "TargetFramework" and text:
            target_frameworks.append(text)
        elif tag == "TargetFrameworks" and text:
            target_frameworks.extend(t.strip() for t in text.split(";") if t.strip())
        elif tag == "ProjectGuid" and text:
            project_guid = text
        elif tag == "OutputType" and text:
            output_type = text
        elif tag == "ProjectTypeGuids" and text:
            project_type_guids = text
        elif tag == "ProjectReference":
            inc = elem.attrib.get("Include", "").strip()
            if inc:
                ref_abs = (proj_dir / inc.replace("\\", "/")).resolve()
                project_refs.append(normalize_rel_path(ref_abs, app_root))
        elif tag == "PackageReference":
            inc = elem.attrib.get("Include", "").strip()
            ver = elem.attrib.get("Version", "").strip()
            if not ver:
                for child in elem:
                    if _strip_xml_ns(child.tag) == "Version" and child.text:
                        ver = child.text.strip()
                        break
            if inc:
                packages.append(
                    PackageRef(
                        name=inc,
                        version=ver,
                        source="PackageReference",
                        project_name=proj_name,
                    )
                )
        elif tag == "Reference":
            inc = elem.attrib.get("Include", "").strip()
            asm_name = inc.split(",", 1)[0].strip() if inc else ""
            hint_path = ""
            for child in elem:
                if _strip_xml_ns(child.tag) == "HintPath" and child.text:
                    hint_path = child.text.strip()
                    break
            if hint_path:
                extracted = _extract_package_from_hintpath(hint_path)
                if extracted:
                    pkg_id, pkg_ver = extracted
                    packages.append(
                        PackageRef(
                            name=pkg_id,
                            version=pkg_ver,
                            source="HintPath",
                            project_name=proj_name,
                        )
                    )
            elif asm_name and asm_name.startswith("System."):
                framework_refs.append(asm_name)

    pkg_cfg = proj_dir / "packages.config"
    has_pkg_cfg = pkg_cfg.is_file()
    if has_pkg_cfg:
        existing_keys = {(p.name.lower(), p.version) for p in packages}
        for p in _parse_packages_config(pkg_cfg, proj_name):
            if (p.name.lower(), p.version) not in existing_keys:
                packages.append(p)
                existing_keys.add((p.name.lower(), p.version))

    has_web_config = (proj_dir / "Web.config").is_file() or (proj_dir / "web.config").is_file()
    has_app_config = (proj_dir / "App.config").is_file() or (proj_dir / "app.config").is_file()
    cs_files = list(_walk_files(proj_dir, suffixes=(".cs",)))
    aspx_files = list(_walk_files(proj_dir, suffixes=(".aspx", ".ascx", ".master")))
    svc_files = list(_walk_files(proj_dir, suffixes=(".svc",)))

    pkg_names_lower = {p.name.lower() for p in packages}
    test_framework = ""
    if any("xunit" in n for n in pkg_names_lower):
        test_framework = "xunit"
    elif any("nunit" in n for n in pkg_names_lower):
        test_framework = "nunit"
    elif any("mstest" in n or "microsoft.visualstudio.testplatform" in n or "unittestframework" in " ".join(framework_refs).lower() for n in pkg_names_lower) or "Test" in proj_name and any("UnitTest" in f.read_text(encoding="utf-8", errors="ignore") for f in cs_files[:15]):
        test_framework = "mstest"

    # Classify project type
    guid_upper = project_type_guids.upper()
    project_type = "class-library"
    if test_framework:
        project_type = "test-project"
    elif svc_files or "3D9AD99F-2412-4246-B90B-4EAA41C64699" in guid_upper:
        project_type = "wcf-service"
    elif aspx_files:
        project_type = "aspnet-webforms"
    elif (
        "Microsoft.NET.Sdk.Web" in sdk_attr
        or "349C5851-65DF-11DA-9384-00065B846F21" in guid_upper
        or has_web_config
        or any(n.startswith("microsoft.aspnet.") for n in pkg_names_lower)
        or "System.Web" in framework_refs
    ):
        if any("webapi" in n for n in pkg_names_lower) and not any("aspnet.mvc" in n for n in pkg_names_lower):
            project_type = "aspnet-webapi"
        elif any("microsoft.owin" in n for n in pkg_names_lower) and not any("aspnet.mvc" in n for n in pkg_names_lower):
            project_type = "owin-host"
        else:
            project_type = "aspnet-mvc"
    elif output_type.lower() in ("exe", "winexe"):
        project_type = "console-or-service"

    # Deduplicate target frameworks preserving order
    dedup_tfms = list(dict.fromkeys(target_frameworks))

    return ProjectInfo(
        name=proj_name,
        path=str(csproj_path.resolve()),
        relative_path=rel_path,
        project_guid=project_guid,
        project_type=project_type,
        sdk_style=sdk_style,
        target_frameworks=dedup_tfms,
        project_references=sorted(set(project_refs)),
        packages=packages,
        framework_references=sorted(set(framework_refs)),
        source_files_count=len(cs_files),
        has_packages_config=has_pkg_cfg,
        has_web_config=has_web_config,
        has_app_config=has_app_config,
        test_framework=test_framework,
    )


def _parse_solution_projects(sln_path: Path, app_root: Path) -> list[Path]:
    paths: list[Path] = []
    if sln_path.suffix.lower() == ".slnx":
        try:
            tree = ET.parse(sln_path)
            for elem in tree.getroot().iter():
                if _strip_xml_ns(elem.tag) == "Project":
                    p = elem.attrib.get("Path", "").strip()
                    if p.lower().endswith(".csproj"):
                        cand = (sln_path.parent / p.replace("\\", "/")).resolve()
                        if cand.is_file():
                            paths.append(cand)
        except ET.ParseError:
            pass
        return paths

    content = sln_path.read_text(encoding="utf-8", errors="replace")
    for m in SLN_PROJECT_RE.finditer(content):
        raw_path = m.group("path").replace("\\", "/")
        if raw_path.lower().endswith(".csproj"):
            cand = (sln_path.parent / raw_path).resolve()
            if cand.is_file():
                paths.append(cand)
    return paths


def compute_migration_order(projects: list[ProjectInfo]) -> list[str]:
    """Topological sort of projects so dependencies migrate before dependents."""
    by_rel = {p.relative_path: p for p in projects}
    type_priority = {
        "class-library": 0,
        "console-or-service": 1,
        "wcf-service": 2,
        "owin-host": 3,
        "aspnet-webapi": 4,
        "aspnet-mvc": 5,
        "aspnet-webforms": 6,
        "test-project": 7,
    }

    in_degree: dict[str, int] = {rel: 0 for rel in by_rel}
    dependents: dict[str, list[str]] = {rel: [] for rel in by_rel}

    for rel, proj in by_rel.items():
        for dep_rel in proj.project_references:
            if dep_rel in by_rel and dep_rel != rel:
                in_degree[rel] += 1
                dependents[dep_rel].append(rel)

    ready = [rel for rel, deg in in_degree.items() if deg == 0]
    ready.sort(key=lambda r: (type_priority.get(by_rel[r].project_type, 9), r))

    order: list[str] = []
    while ready:
        cur = ready.pop(0)
        order.append(cur)
        for nxt in dependents[cur]:
            in_degree[nxt] -= 1
            if in_degree[nxt] == 0:
                ready.append(nxt)
                ready.sort(key=lambda r: (type_priority.get(by_rel[r].project_type, 9), r))

    # Append any cyclic leftovers deterministically
    if len(order) < len(by_rel):
        remaining = sorted(
            (r for r in by_rel if r not in order),
            key=lambda r: (type_priority.get(by_rel[r].project_type, 9), r),
        )
        order.extend(remaining)
    return order


def _parse_web_or_app_config(cfg_path: Path, app_root: Path) -> tuple[list[ConfigEntry], list[str]]:
    entries: list[ConfigEntry] = []
    auth_modes: list[str] = []
    rel = normalize_rel_path(cfg_path, app_root)
    try:
        tree = ET.parse(cfg_path)
    except ET.ParseError:
        return entries, auth_modes

    root = tree.getroot()
    for elem in root.iter():
        tag = _strip_xml_ns(elem.tag)
        if tag == "appSettings":
            for child in elem:
                if _strip_xml_ns(child.tag) == "add":
                    key = child.attrib.get("key", "").strip()
                    val = child.attrib.get("value", "")
                    if key:
                        masked = "***" if any(s in key.lower() for s in ("secret", "password", "key", "token")) else val[:60]
                        entries.append(
                            ConfigEntry(
                                section="appSettings",
                                key=key,
                                value_hint=masked,
                                source_file=rel,
                            )
                        )
        elif tag == "connectionStrings":
            for child in elem:
                if _strip_xml_ns(child.tag) == "add":
                    name = child.attrib.get("name", "").strip()
                    provider = child.attrib.get("providerName", "").strip()
                    if name:
                        entries.append(
                            ConfigEntry(
                                section="connectionStrings",
                                key=name,
                                value_hint="<connection-string>",
                                provider_name=provider,
                                source_file=rel,
                            )
                        )
        elif tag == "authentication":
            mode = elem.attrib.get("mode", "").strip()
            if mode:
                auth_modes.append(mode)
                entries.append(
                    ConfigEntry(
                        section="authentication",
                        key="mode",
                        value_hint=mode,
                        source_file=rel,
                    )
                )
    return entries, auth_modes


def _scan_source_file(
    file_path: Path,
    app_root: Path,
    hotspots: list[ApiHotspot],
    manifest: BehavioralManifest,
) -> None:
    rel = normalize_rel_path(file_path, app_root)
    text = file_path.read_text(encoding="utf-8", errors="replace")
    lines = text.splitlines()

    # Scan API hotspots
    for category, symbol, pattern, severity, guidance, xplat in HOTSPOT_PATTERNS:
        for m in pattern.finditer(text):
            line_no = text[: m.start()].count("\n") + 1
            hotspots.append(
                ApiHotspot(
                    category=category,
                    symbol=symbol,
                    file_path=rel,
                    line=line_no,
                    severity=severity,
                    migration_guidance=guidance,
                    cross_platform_risk=xplat,
                )
            )
            # Record at most 3 occurrences per rule per file to keep reports readable
            if sum(1 for h in hotspots if h.file_path == rel and h.symbol == symbol) >= 3:
                break

    lower_name = file_path.name.lower()
    if lower_name == "global.asax.cs" and rel not in manifest.global_asax_files:
        manifest.global_asax_files.append(rel)
    if "startup" in lower_name and "IAppBuilder" in text and rel not in manifest.owin_startup_files:
        manifest.owin_startup_files.append(rel)

    for m in MAP_ROUTE_RE.finditer(text):
        route_name = m.group(1) or "MapHttpAttributeRoutes"
        manifest.route_registrations.append(f"{rel}:{route_name}")

    for m in FILTER_ADD_RE.finditer(text):
        manifest.global_filters.append(m.group(1))

    for m in BUNDLE_ADD_RE.finditer(text):
        manifest.static_bundles.append(m.group(1))

    if any(k in text for k in ("QueueBackgroundWorkItem", "IBackgroundTask", "IHostedService", "BackgroundService", "RecurringJob.", "IScheduler")):
        manifest.background_jobs.append(rel)

    # Extract Controllers & Actions
    ctrl_match = CS_CONTROLLER_RE.search(text)
    if ctrl_match and (
        ctrl_match.group("name").endswith("Controller")
        or any(b in ctrl_match.group("base") for b in ("Controller", "ApiController", "ControllerBase"))
    ):
        ctrl_name = ctrl_match.group("name")
        base_name = ctrl_match.group("base").strip()
        kind = "webapi" if "ApiController" in base_name else "mvc"

        ctrl_line_idx = text[: ctrl_match.start()].count("\n")
        ctrl_header_window = "\n".join(lines[max(0, ctrl_line_idx - 8) : ctrl_line_idx + 1])
        prefix_m = CS_ATTR_ROUTE_RE.search(ctrl_header_window)
        route_prefix = prefix_m.group(1) if prefix_m else ""
        ctrl_auth = [a.group(1) for a in CS_AUTH_ATTR_RE.finditer(ctrl_header_window)]

        for idx, line in enumerate(lines):
            if idx <= ctrl_line_idx:
                continue
            m_method = CS_METHOD_RE.search(line)
            if not m_method:
                continue
            ret_type = m_method.group("ret").strip()
            method_name = m_method.group("name").strip()
            if method_name in {"Dispose", "Equals", "GetHashCode", "ToString"}:
                continue
            # Ignore property getters or non-action helper methods only if clearly private/override
            if "override " in line:
                continue

            attr_window = "\n".join(lines[max(0, idx - 6) : idx])
            verbs = [v.group(1).replace("Http", "").upper() for v in CS_HTTP_VERB_RE.finditer(attr_window)]
            if not verbs:
                # Infer standard MVC/WebAPI convention
                upper = method_name.upper()
                if upper.startswith("GET"):
                    verbs = ["GET"]
                elif upper.startswith("POST") or upper.startswith("CREATE"):
                    verbs = ["POST"]
                elif upper.startswith("PUT") or upper.startswith("UPDATE"):
                    verbs = ["PUT"]
                elif upper.startswith("DELETE") or upper.startswith("REMOVE"):
                    verbs = ["DELETE"]
                else:
                    verbs = ["GET"]

            action_route_m = CS_ATTR_ROUTE_RE.search(attr_window)
            if action_route_m:
                sub = action_route_m.group(1).lstrip("/")
                if route_prefix:
                    route_tpl = f"{route_prefix.rstrip('/')}/{sub}".lstrip("/")
                else:
                    route_tpl = sub
            else:
                short_ctrl = ctrl_name[:-10] if ctrl_name.endswith("Controller") else ctrl_name
                if kind == "webapi":
                    route_tpl = f"{route_prefix.rstrip('/') or ('api/' + short_ctrl)}/{method_name}"
                else:
                    route_tpl = f"{route_prefix.rstrip('/')}/{short_ctrl}/{method_name}".lstrip("/")

            auth_attrs = list(dict.fromkeys(ctrl_auth + [a.group(1) for a in CS_AUTH_ATTR_RE.finditer(attr_window)]))
            manifest.endpoints.append(
                EndpointSpec(
                    controller=ctrl_name,
                    action=method_name,
                    kind=kind,
                    http_methods=list(dict.fromkeys(verbs)),
                    route_template=route_tpl,
                    auth_attributes=auth_attrs,
                    return_type=ret_type,
                    file_path=rel,
                    line=idx + 1,
                )
            )


def assess_application(app_root: Path, run_live_vuln_check: bool = False) -> SolutionAssessment:
    """Perform a complete deterministic assessment of a .NET Framework application."""
    root = Path(app_root).resolve()
    if not root.exists():
        raise FileNotFoundError(f"Application path does not exist: {root}")

    sln_files = sorted(list(_walk_files(root, suffixes=(".sln", ".slnx"))))
    discovered_csproj: set[Path] = set()
    for sln in sln_files:
        for p in _parse_solution_projects(sln, root):
            discovered_csproj.add(p.resolve())

    for p in _walk_files(root, suffixes=(".csproj",)):
        discovered_csproj.add(p.resolve())

    projects = [parse_csproj(p, root) for p in sorted(discovered_csproj)]
    migration_order = compute_migration_order(projects)

    all_packages: list[PackageRef] = []
    for proj in projects:
        all_packages.extend(proj.packages)

    cve_findings = evaluate_packages(all_packages)
    if run_live_vuln_check and sln_files:
        live = run_dotnet_vulnerable_audit(sln_files[0])
        seen = {(c.package_id.lower(), c.installed_version) for c in cve_findings}
        for item in live:
            if (item.package_id.lower(), item.installed_version) not in seen:
                cve_findings.append(item)

    hotspots: list[ApiHotspot] = []
    config_entries: list[ConfigEntry] = []
    manifest = BehavioralManifest()

    for proj in projects:
        if proj.project_type == "test-project":
            manifest.test_projects.append(proj.relative_path)

    for cfg in _walk_files(root, filenames=("web.config", "app.config")):
        entries, auth_modes = _parse_web_or_app_config(cfg, root)
        config_entries.extend(entries)
        for m in auth_modes:
            if m not in manifest.auth_modes:
                manifest.auth_modes.append(m)

    for entry in config_entries:
        if entry.section == "appSettings" and entry.key not in manifest.app_settings_keys:
            manifest.app_settings_keys.append(entry.key)
        elif entry.section == "connectionStrings" and entry.key not in manifest.connection_string_names:
            manifest.connection_string_names.append(entry.key)

    for cs_file in _walk_files(root, suffixes=(".cs",)):
        _scan_source_file(cs_file, root, hotspots, manifest)

    # Check WebForms (.aspx) and WCF (.svc) endpoints
    for aspx in _walk_files(root, suffixes=(".aspx",)):
        rel = normalize_rel_path(aspx, root)
        manifest.endpoints.append(
            EndpointSpec(
                controller=aspx.stem,
                action="Page_Load",
                kind="webforms",
                http_methods=["GET", "POST"],
                route_template=rel,
                file_path=rel,
                line=1,
            )
        )
    for svc in _walk_files(root, suffixes=(".svc",)):
        rel = normalize_rel_path(svc, root)
        manifest.endpoints.append(
            EndpointSpec(
                controller=svc.stem,
                action="ServiceContract",
                kind="wcf",
                http_methods=["POST"],
                route_template=rel,
                file_path=rel,
                line=1,
            )
        )

    windows_only_risks = sorted({f"{h.symbol} ({h.file_path}:{h.line})" for h in hotspots if h.cross_platform_risk})

    blockers: list[str] = []
    if any(p.project_type == "aspnet-webforms" for p in projects):
        blockers.append(
            "Contains ASP.NET WebForms (.aspx); requires Razor Pages / Blazor / MVC rewrite or YARP incremental migration."
        )
    if any(p.project_type == "wcf-service" for p in projects):
        blockers.append(
            "Contains WCF (.svc) services; requires CoreWCF or porting contracts to ASP.NET Core REST/gRPC."
        )
    if not projects:
        blockers.append("No .csproj files found under application root.")

    return SolutionAssessment(
        app_name=root.name,
        root_path=str(root),
        solutions=[normalize_rel_path(s, root) for s in sln_files],
        projects=projects,
        migration_order=migration_order,
        cve_findings=cve_findings,
        hotspots=hotspots,
        config_entries=config_entries,
        behavioral_manifest=manifest,
        windows_only_risks=windows_only_risks,
        blockers=blockers,
        assessed_at=utc_now_iso(),
    )


def render_assessment_markdown(assessment: SolutionAssessment) -> str:
    """Render a concise, actionable Markdown assessment report."""
    lines: list[str] = [
        f"# Migration Assessment: {assessment.app_name}",
        "",
        f"- **Root Path**: `{assessment.root_path}`",
        f"- **Assessed At**: `{assessment.assessed_at}`",
        f"- **Solutions**: {', '.join(f'`{s}`' for s in assessment.solutions) or 'None (project-only)'}",
        f"- **Projects**: {len(assessment.projects)}",
        f"- **CVE / Legacy Package Findings**: {len(assessment.cve_findings)}",
        f"- **API Compatibility Hotspots**: {len(assessment.hotspots)}",
        f"- **Behavioral Endpoints Inventoried**: {len(assessment.behavioral_manifest.endpoints)}",
        "",
    ]

    if assessment.blockers:
        lines.append("## Attention / Architectural Blockers")
        for b in assessment.blockers:
            lines.append(f"- {b}")
        lines.append("")

    lines.append("## Projects (Topological Migration Order)")
    lines.append("")
    lines.append("| Order | Project | Type | Current TFMs | SDK-Style | Path |")
    lines.append("|---:|---|---|---|---|---|")
    by_rel = {p.relative_path: p for p in assessment.projects}
    for idx, rel in enumerate(assessment.migration_order, start=1):
        p = by_rel[rel]
        tfms = ", ".join(p.target_frameworks) or "unknown"
        lines.append(f"| {idx} | {p.name} | `{p.project_type}` | `{tfms}` | `{p.sdk_style}` | `{p.relative_path}` |")
    lines.append("")

    lines.append("## CVE & Legacy Package Findings")
    lines.append("")
    if not assessment.cve_findings:
        lines.append("No known CVE or legacy ASP.NET 4.x packages detected in static scan.")
    else:
        lines.append("| Severity | Package | Installed | CVEs | Recommended Replacement |")
        lines.append("|---|---|---|---|---|")
        for f in assessment.cve_findings:
            cves = ", ".join(f.cves) if f.cves else "-"
            lines.append(
                f"| `{f.severity}` | `{f.package_id}` | `{f.installed_version}` | {cves} | {f.recommended_replacement} ({f.recommended_version}) |"
            )
    lines.append("")

    lines.append("## Behavioral Preservation Inventory")
    lines.append("")
    bm = assessment.behavioral_manifest
    lines.append(f"- **Auth Modes**: {', '.join(bm.auth_modes) or 'None detected'}")
    lines.append(f"- **AppSettings Keys ({len(bm.app_settings_keys)})**: {', '.join(f'`{k}`' for k in bm.app_settings_keys[:20]) or 'None'}")
    lines.append(f"- **ConnectionStrings ({len(bm.connection_string_names)})**: {', '.join(f'`{k}`' for k in bm.connection_string_names) or 'None'}")
    lines.append(f"- **Global Filters**: {', '.join(f'`{f}`' for f in sorted(set(bm.global_filters))) or 'None'}")
    lines.append(f"- **Test Projects**: {', '.join(f'`{t}`' for t in bm.test_projects) or 'None'}")
    lines.append("")

    if bm.endpoints:
        lines.append("### Inventoried Endpoints")
        lines.append("")
        lines.append("| Kind | Methods | Route | Controller.Action | Auth |")
        lines.append("|---|---|---|---|---|")
        for ep in bm.endpoints[:100]:
            methods = ",".join(ep.http_methods)
            auth = ", ".join(ep.auth_attributes) or "-"
            lines.append(f"| `{ep.kind}` | `{methods}` | `{ep.route_template}` | `{ep.controller}.{ep.action}` | `{auth}` |")
        lines.append("")

    if assessment.windows_only_risks:
        lines.append("## Cross-Platform (Linux + Windows) Risks")
        for r in assessment.windows_only_risks:
            lines.append(f"- `{r}`")
        lines.append("")

    return "\n".join(lines)
