"""Offline + optional live CVE and .NET Framework package migration advisor."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Sequence

from .models import CveFinding, PackageRef
from .platform_utils import resolve_executable, run_subprocess


@dataclass(frozen=True)
class PackageRule:
    package_id: str
    severity: str  # critical | high | medium | low | info
    cves: tuple[str, ...]
    vulnerable_below: str | None  # exclusive upper bound; None means always replace/EOL
    reason: str
    recommended_replacement: str
    recommended_version: str
    notes: str = ""


def parse_version(version_str: str) -> tuple[int, ...]:
    """Parse a NuGet/Assembly version string like '12.0.3-beta1' into a comparable int tuple."""
    if not version_str:
        return (0,)
    clean = version_str.strip().lstrip("vV")
    # Strip NuGet range brackets if present (e.g. [13.0.3])
    clean = clean.strip("[]() ").split(",")[0].strip()
    core = clean.split("-", 1)[0].split("+", 1)[0]
    parts = [int(p) for p in re.findall(r"\d+", core)]
    return tuple(parts) if parts else (0,)


def version_lt(a: str, b: str) -> bool:
    va = parse_version(a)
    vb = parse_version(b)
    max_len = max(len(va), len(vb))
    va_pad = va + (0,) * (max_len - len(va))
    vb_pad = vb + (0,) * (max_len - len(vb))
    return va_pad < vb_pad


# Curated rules covering common .NET Framework CVEs and EOL ASP.NET 4.x packages.
PACKAGE_RULES: dict[str, PackageRule] = {
    "newtonsoft.json": PackageRule(
        package_id="Newtonsoft.Json",
        severity="high",
        cves=("CVE-2024-21907",),
        vulnerable_below="13.0.1",
        reason="Versions < 13.0.1 are vulnerable to improper handling of exceptional conditions (DoS via nested JSON).",
        recommended_replacement="System.Text.Json (inbox in net10.0) or Newtonsoft.Json / Microsoft.AspNetCore.Mvc.NewtonsoftJson",
        recommended_version="13.0.3+ (or 10.0.x for Mvc.NewtonsoftJson)",
        notes="Prefer System.Text.Json unless custom Newtonsoft converters/contract resolvers require Mvc.NewtonsoftJson.",
    ),
    "system.text.json": PackageRule(
        package_id="System.Text.Json",
        severity="high",
        cves=("CVE-2024-43485",),
        vulnerable_below="8.0.5",
        reason="Versions < 8.0.5 are vulnerable to Denial of Service.",
        recommended_replacement="Built-in System.Text.Json in net10.0 (remove explicit legacy package pin or upgrade to >= 10.0.0)",
        recommended_version="10.0.0",
    ),
    "system.formats.asn1": PackageRule(
        package_id="System.Formats.Asn1",
        severity="high",
        cves=("CVE-2024-38095",),
        vulnerable_below="8.0.1",
        reason="Versions < 8.0.1 have a DoS vulnerability parsing malformed ASN.1 data.",
        recommended_replacement="Built-in net10.0 runtime (remove explicit old package pin)",
        recommended_version="10.0.0",
    ),
    "system.data.sqlclient": PackageRule(
        package_id="System.Data.SqlClient",
        severity="high",
        cves=("CVE-2024-37371",),
        vulnerable_below=None,
        reason="System.Data.SqlClient is deprecated/EOL on modern .NET and older versions are affected by TDS encryption bypass CVE-2024-37371.",
        recommended_replacement="Microsoft.Data.SqlClient",
        recommended_version="6.0.1+",
        notes="Update namespaces from System.Data.SqlClient to Microsoft.Data.SqlClient.",
    ),
    "microsoft.data.sqlclient": PackageRule(
        package_id="Microsoft.Data.SqlClient",
        severity="high",
        cves=("CVE-2024-37371",),
        vulnerable_below="5.1.5",
        reason="Versions < 5.1.5 are affected by SQL Server TDS encryption vulnerability.",
        recommended_replacement="Microsoft.Data.SqlClient",
        recommended_version="6.0.1+",
    ),
    "system.identitymodel.tokens.jwt": PackageRule(
        package_id="System.IdentityModel.Tokens.Jwt",
        severity="high",
        cves=("CVE-2024-21319",),
        vulnerable_below="7.1.2",
        reason="Older 5.x/6.x/7.0.x versions are vulnerable to DoS when validating malformed JWT tokens.",
        recommended_replacement="System.IdentityModel.Tokens.Jwt",
        recommended_version="8.x+",
    ),
    "microsoft.identitymodel.jsonwebtokens": PackageRule(
        package_id="Microsoft.IdentityModel.JsonWebTokens",
        severity="high",
        cves=("CVE-2024-21319",),
        vulnerable_below="7.1.2",
        reason="Older versions are vulnerable to DoS when validating crafted JWT tokens.",
        recommended_replacement="Microsoft.IdentityModel.JsonWebTokens",
        recommended_version="8.x+",
    ),
    "restsharp": PackageRule(
        package_id="RestSharp",
        severity="high",
        cves=("CVE-2024-45302",),
        vulnerable_below="112.0.0",
        reason="Versions < 112.0.0 have CRLF header injection vulnerabilities; consider HttpClient/IHttpClientFactory.",
        recommended_replacement="IHttpClientFactory (inbox) or RestSharp >= 112.1.0",
        recommended_version="112.1.0+",
    ),
    "sharpziplib": PackageRule(
        package_id="SharpZipLib",
        severity="high",
        cves=("CVE-2021-32840", "CVE-2021-32841"),
        vulnerable_below="1.3.3",
        reason="Older versions suffer from Zip Slip path traversal vulnerabilities.",
        recommended_replacement="System.IO.Compression.ZipFile (inbox) or SharpZipLib >= 1.4.2",
        recommended_version="1.4.2+",
    ),
    "log4net": PackageRule(
        package_id="log4net",
        severity="critical",
        cves=("CVE-2018-1285",),
        vulnerable_below="2.0.10",
        reason="log4net < 2.0.10 allows XML External Entity (XXE) injection in config parsing.",
        recommended_replacement="Microsoft.Extensions.Logging / Serilog.AspNetCore or log4net >= 3.0.0",
        recommended_version="3.0.3+",
    ),
    "bouncycastle": PackageRule(
        package_id="BouncyCastle",
        severity="high",
        cves=("CVE-2023-33201", "CVE-2024-29857"),
        vulnerable_below=None,
        reason="Legacy BouncyCastle package is unmaintained and carries multiple CVEs.",
        recommended_replacement="BouncyCastle.Cryptography",
        recommended_version="2.5.0+",
    ),
    "system.drawing.common": PackageRule(
        package_id="System.Drawing.Common",
        severity="high",
        cves=("CVE-2021-24112",),
        vulnerable_below=None,
        reason="System.Drawing.Common is Windows-only on .NET 6+ (throws PlatformNotSupportedException on Linux) and legacy versions have GDI+ RCE CVEs.",
        recommended_replacement="SixLabors.ImageSharp or SkiaSharp",
        recommended_version="3.x+",
        notes="Required for cross-platform Linux + Windows execution.",
    ),
    "system.net.http": PackageRule(
        package_id="System.Net.Http",
        severity="high",
        cves=("CVE-2018-8292",),
        vulnerable_below=None,
        reason="Legacy NuGet System.Net.Http is for .NET Framework and carries security/binding issues.",
        recommended_replacement="Built-in System.Net.Http / IHttpClientFactory in net10.0 (remove NuGet reference)",
        recommended_version="inbox",
    ),
    "entityframework": PackageRule(
        package_id="EntityFramework",
        severity="medium",
        cves=(),
        vulnerable_below=None,
        reason="EF6 is legacy .NET Framework tech without active security/feature support for modern ASP.NET Core DI/async.",
        recommended_replacement="Microsoft.EntityFrameworkCore (+ provider e.g. Microsoft.EntityFrameworkCore.SqlServer)",
        recommended_version="10.0.x",
    ),
    "microsoft.aspnet.mvc": PackageRule(
        package_id="Microsoft.AspNet.Mvc",
        severity="high",
        cves=("EOL-ASPNET4",),
        vulnerable_below=None,
        reason="ASP.NET MVC 5 relies on System.Web (.NET Framework only) and is incompatible with .NET 10.",
        recommended_replacement="Microsoft.AspNetCore.App (FrameworkReference via Microsoft.NET.Sdk.Web)",
        recommended_version="net10.0",
    ),
    "microsoft.aspnet.webapi": PackageRule(
        package_id="Microsoft.AspNet.WebApi",
        severity="high",
        cves=("EOL-ASPNET4",),
        vulnerable_below=None,
        reason="ASP.NET Web API 2 relies on System.Web / legacy OWIN and is incompatible with .NET 10.",
        recommended_replacement="Microsoft.AspNetCore.App (FrameworkReference via Microsoft.NET.Sdk.Web)",
        recommended_version="net10.0",
    ),
    "microsoft.aspnet.webapi.core": PackageRule(
        package_id="Microsoft.AspNet.WebApi.Core",
        severity="high",
        cves=("EOL-ASPNET4",),
        vulnerable_below=None,
        reason="ASP.NET Web API 2 Core is .NET Framework-only.",
        recommended_replacement="Microsoft.AspNetCore.App (FrameworkReference via Microsoft.NET.Sdk.Web)",
        recommended_version="net10.0",
    ),
    "microsoft.aspnet.webapi.webhost": PackageRule(
        package_id="Microsoft.AspNet.WebApi.WebHost",
        severity="high",
        cves=("EOL-ASPNET4",),
        vulnerable_below=None,
        reason="WebApi.WebHost couples to IIS System.Web.",
        recommended_replacement="Microsoft.AspNetCore.App (Kestrel + IIS in-process/out-of-process)",
        recommended_version="net10.0",
    ),
    "microsoft.owin": PackageRule(
        package_id="Microsoft.Owin",
        severity="medium",
        cves=("EOL-OWIN",),
        vulnerable_below=None,
        reason="OWIN 3.x/4.x is legacy Katana middleware for .NET Framework.",
        recommended_replacement="ASP.NET Core Middleware pipeline in Program.cs",
        recommended_version="net10.0",
    ),
    "microsoft.aspnet.identity.core": PackageRule(
        package_id="Microsoft.AspNet.Identity.Core",
        severity="medium",
        cves=("EOL-ASPNET4",),
        vulnerable_below=None,
        reason="ASP.NET Identity 2.x is .NET Framework-only.",
        recommended_replacement="Microsoft.AspNetCore.Identity.EntityFrameworkCore",
        recommended_version="10.0.x",
    ),
    "microsoft.aspnet.identity.owin": PackageRule(
        package_id="Microsoft.AspNet.Identity.Owin",
        severity="medium",
        cves=("EOL-ASPNET4",),
        vulnerable_below=None,
        reason="ASP.NET Identity OWIN is .NET Framework-only.",
        recommended_replacement="Microsoft.AspNetCore.Identity.EntityFrameworkCore + ASP.NET Core Authentication",
        recommended_version="10.0.x",
    ),
    "microsoft.aspnet.web.optimization": PackageRule(
        package_id="Microsoft.AspNet.Web.Optimization",
        severity="medium",
        cves=("EOL-ASPNET4",),
        vulnerable_below=None,
        reason="System.Web.Optimization bundling is unsupported in .NET 10.",
        recommended_replacement="Static files in wwwroot/ (or WebOptimizer.Core / build-time bundling)",
        recommended_version="net10.0",
    ),
    "microsoft.codedom.providers.dotnetcompilerplatform": PackageRule(
        package_id="Microsoft.CodeDom.Providers.DotNetCompilerPlatform",
        severity="low",
        cves=(),
        vulnerable_below=None,
        reason="Legacy Roslyn CodeDom provider for IIS ASP.NET 4.x; not used in SDK-style .NET 10.",
        recommended_replacement="Remove package reference (SDK handles compilation)",
        recommended_version="remove",
    ),
    "microsoft.net.compilers": PackageRule(
        package_id="Microsoft.Net.Compilers",
        severity="low",
        cves=(),
        vulnerable_below=None,
        reason="Legacy compiler package; replaced by .NET 10 SDK.",
        recommended_replacement="Remove package reference",
        recommended_version="remove",
    ),
    "swashbuckle": PackageRule(
        package_id="Swashbuckle",
        severity="medium",
        cves=("EOL-ASPNET4",),
        vulnerable_below=None,
        reason="Swashbuckle 5.x is for ASP.NET Web API 2 / System.Web.",
        recommended_replacement="Microsoft.AspNetCore.OpenApi or Swashbuckle.AspNetCore",
        recommended_version="10.0.x / 7.x+",
    ),
    "automapper": PackageRule(
        package_id="AutoMapper",
        severity="medium",
        cves=(),
        vulnerable_below="13.0.0",
        reason="Legacy AutoMapper versions (< 13) require API updates and lack .NET 10 support.",
        recommended_replacement="AutoMapper >= 13.0.1 (or explicit mapping methods)",
        recommended_version="13.0.1+",
    ),
    "nlog": PackageRule(
        package_id="NLog",
        severity="medium",
        cves=(),
        vulnerable_below="5.0.0",
        reason="NLog < 5.0 uses legacy .NET Framework config/extensions.",
        recommended_replacement="NLog.Web.AspNetCore",
        recommended_version="5.3.x+",
    ),
    "jquery": PackageRule(
        package_id="jQuery",
        severity="medium",
        cves=("CVE-2020-11022", "CVE-2020-11023"),
        vulnerable_below="3.5.0",
        reason="jQuery < 3.5.0 has known XSS vulnerabilities in HTML manipulation.",
        recommended_replacement="jQuery >= 3.7.1 in wwwroot/lib (or LibMan/CDN)",
        recommended_version="3.7.1",
    ),
    "bootstrap": PackageRule(
        package_id="bootstrap",
        severity="medium",
        cves=("CVE-2019-8331", "CVE-2024-6484"),
        vulnerable_below="5.3.3",
        reason="Legacy Bootstrap 3.x/4.x packages carry XSS vulnerabilities in tooltip/popover/carousel.",
        recommended_replacement="Bootstrap 5.3.3+ in wwwroot/lib (verify UI compatibility)",
        recommended_version="5.3.3+",
    ),
}

# Prefix rules for Microsoft.AspNet.* and Microsoft.Owin.* packages not listed individually
PREFIX_RULES: tuple[tuple[str, PackageRule], ...] = (
    (
        "microsoft.aspnet.webapi.",
        PackageRule(
            package_id="Microsoft.AspNet.WebApi.*",
            severity="high",
            cves=("EOL-ASPNET4",),
            vulnerable_below=None,
            reason="ASP.NET Web API 2 package depends on .NET Framework / System.Web.",
            recommended_replacement="Microsoft.AspNetCore.App",
            recommended_version="net10.0",
        ),
    ),
    (
        "microsoft.aspnet.",
        PackageRule(
            package_id="Microsoft.AspNet.*",
            severity="high",
            cves=("EOL-ASPNET4",),
            vulnerable_below=None,
            reason="Legacy ASP.NET 4.x package is incompatible with .NET 10.",
            recommended_replacement="ASP.NET Core 10 built-in / Microsoft.AspNetCore.*",
            recommended_version="10.0.x",
        ),
    ),
    (
        "microsoft.owin.",
        PackageRule(
            package_id="Microsoft.Owin.*",
            severity="medium",
            cves=("EOL-OWIN",),
            vulnerable_below=None,
            reason="Legacy OWIN middleware package.",
            recommended_replacement="ASP.NET Core middleware / Microsoft.AspNetCore.Authentication.*",
            recommended_version="10.0.x",
        ),
    ),
)


def evaluate_packages(packages: Sequence[PackageRef]) -> list[CveFinding]:
    """Evaluate PackageRef objects against known CVEs and .NET Framework EOL rules."""
    grouped: dict[tuple[str, str], CveFinding] = {}

    for pkg in packages:
        key_lower = pkg.name.lower()
        rule = PACKAGE_RULES.get(key_lower)
        if rule is None:
            for prefix, prefix_rule in PREFIX_RULES:
                if key_lower.startswith(prefix):
                    rule = prefix_rule
                    break

        if rule is None:
            continue

        triggered = False
        if rule.vulnerable_below is None:
            triggered = True
        elif pkg.version and version_lt(pkg.version, rule.vulnerable_below):
            triggered = True

        if not triggered:
            continue

        group_key = (pkg.name, pkg.version)
        if group_key not in grouped:
            grouped[group_key] = CveFinding(
                package_id=pkg.name,
                installed_version=pkg.version or "unknown",
                severity=rule.severity,
                cves=list(rule.cves),
                reason=rule.reason,
                recommended_replacement=rule.recommended_replacement,
                recommended_version=rule.recommended_version,
                project_names=[pkg.project_name] if pkg.project_name else [],
                notes=rule.notes,
            )
        else:
            if pkg.project_name and pkg.project_name not in grouped[group_key].project_names:
                grouped[group_key].project_names.append(pkg.project_name)

    severity_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    return sorted(
        grouped.values(),
        key=lambda f: (severity_rank.get(f.severity, 9), f.package_id.lower()),
    )


def run_dotnet_vulnerable_audit(target_path: Path) -> list[CveFinding]:
    """Optionally run `dotnet list package --vulnerable --format json` if SDK supports it."""
    dotnet_exe = resolve_executable("dotnet")
    if not dotnet_exe:
        return []

    res = run_subprocess(
        dotnet_exe,
        ["list", str(target_path), "package", "--vulnerable", "--include-transitive", "--format", "json"],
        cwd=target_path if target_path.is_dir() else target_path.parent,
        timeout=60,
    )
    if res.returncode != 0 or not res.stdout.strip():
        return []

    try:
        payload = json.loads(res.stdout)
    except json.JSONDecodeError:
        return []

    findings: list[CveFinding] = []
    for proj in payload.get("projects", []):
        proj_name = Path(proj.get("path", "")).stem
        for fw in proj.get("frameworks", []):
            for section in ("topLevelPackages", "transitivePackages"):
                for pkg in fw.get(section, []):
                    vulns = pkg.get("vulnerabilities", [])
                    if not vulns:
                        continue
                    cves = [v.get("advisoryurl", "") for v in vulns if v.get("advisoryurl")]
                    severities = [v.get("severity", "high").lower() for v in vulns]
                    sev = "critical" if "critical" in severities else ("high" if "high" in severities else "medium")
                    findings.append(
                        CveFinding(
                            package_id=pkg.get("id", "unknown"),
                            installed_version=pkg.get("resolvedVersion") or pkg.get("requestedVersion") or "unknown",
                            severity=sev,
                            cves=cves,
                            reason="Reported vulnerable by `dotnet list package --vulnerable`.",
                            recommended_replacement=pkg.get("id", ""),
                            recommended_version="latest patched",
                            project_names=[proj_name] if proj_name else [],
                        )
                    )
    return findings
