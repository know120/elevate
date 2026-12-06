"""Data models for Elevate static analysis, migration planning, and state tracking."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass
class PackageRef:
    name: str
    version: str
    source: str  # packages.config | PackageReference | HintPath
    target_framework: str = ""
    project_name: str = ""


@dataclass
class CveFinding:
    package_id: str
    installed_version: str
    severity: str  # critical | high | medium | low | info
    cves: list[str] = field(default_factory=list)
    reason: str = ""
    recommended_replacement: str = ""
    recommended_version: str = ""
    project_names: list[str] = field(default_factory=list)
    notes: str = ""


@dataclass
class ApiHotspot:
    category: str  # system_web | configuration | ef6 | wcf | windows_only | serialization | logging | owin
    symbol: str
    file_path: str
    line: int
    severity: str  # high | medium | low
    migration_guidance: str
    cross_platform_risk: bool = False


@dataclass
class EndpointSpec:
    controller: str
    action: str
    kind: str  # mvc | webapi | minimal | wcf | webforms
    http_methods: list[str] = field(default_factory=list)
    route_template: str = ""
    auth_attributes: list[str] = field(default_factory=list)
    filters: list[str] = field(default_factory=list)
    return_type: str = ""
    file_path: str = ""
    line: int = 0


@dataclass
class ConfigEntry:
    section: str  # appSettings | connectionStrings | system.web | system.webServer | authentication | other
    key: str
    value_hint: str
    provider_name: str = ""
    source_file: str = ""


@dataclass
class BehavioralManifest:
    endpoints: list[EndpointSpec] = field(default_factory=list)
    global_filters: list[str] = field(default_factory=list)
    route_registrations: list[str] = field(default_factory=list)
    owin_startup_files: list[str] = field(default_factory=list)
    global_asax_files: list[str] = field(default_factory=list)
    app_settings_keys: list[str] = field(default_factory=list)
    connection_string_names: list[str] = field(default_factory=list)
    auth_modes: list[str] = field(default_factory=list)
    static_bundles: list[str] = field(default_factory=list)
    background_jobs: list[str] = field(default_factory=list)
    test_projects: list[str] = field(default_factory=list)


@dataclass
class ProjectInfo:
    name: str
    path: str
    relative_path: str
    project_guid: str = ""
    project_type: str = "class-library"  # aspnet-mvc | aspnet-webapi | aspnet-webforms | owin-host | wcf-service | class-library | console-or-service | test-project
    sdk_style: bool = False
    target_frameworks: list[str] = field(default_factory=list)
    project_references: list[str] = field(default_factory=list)  # relative paths to referenced csproj
    packages: list[PackageRef] = field(default_factory=list)
    framework_references: list[str] = field(default_factory=list)
    source_files_count: int = 0
    has_packages_config: bool = False
    has_web_config: bool = False
    has_app_config: bool = False
    test_framework: str = ""


@dataclass
class SolutionAssessment:
    app_name: str
    root_path: str
    solutions: list[str] = field(default_factory=list)
    projects: list[ProjectInfo] = field(default_factory=list)
    migration_order: list[str] = field(default_factory=list)  # project relative paths in topological order
    cve_findings: list[CveFinding] = field(default_factory=list)
    hotspots: list[ApiHotspot] = field(default_factory=list)
    config_entries: list[ConfigEntry] = field(default_factory=list)
    behavioral_manifest: BehavioralManifest = field(default_factory=BehavioralManifest)
    windows_only_risks: list[str] = field(default_factory=list)
    blockers: list[str] = field(default_factory=list)
    assessed_at: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class MigrationStep:
    step_id: str
    title: str
    phase: str  # assess | libraries | data | web_host | tests | verify
    project_paths: list[str] = field(default_factory=list)
    status: str = "pending"  # pending | in_progress | completed | failed | skipped
    prompt_file: str = ""
    harness_name: str = ""
    attempts: int = 0
    last_error: str = ""
    summary: str = ""
    verification_passed: bool = False


@dataclass
class MigrationState:
    run_id: str
    app_name: str
    app_path: str
    work_path: str
    target_tfm: str = "net10.0"
    harness_name: str = ""
    safety_mode: str = "backup"  # git-branch | copy | backup | none
    branch_name: str = ""
    backup_path: str = ""
    status: str = "initialized"  # initialized | running | completed | failed
    steps: list[MigrationStep] = field(default_factory=list)
    created_at: str = ""
    updated_at: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "MigrationState":
        steps = [MigrationStep(**s) for s in data.get("steps", [])]
        payload = dict(data)
        payload["steps"] = steps
        return cls(**payload)


@dataclass
class VerificationCheck:
    name: str
    passed: bool
    severity: str  # error | warning | info
    details: str
    files: list[str] = field(default_factory=list)


@dataclass
class VerificationReport:
    app_name: str
    target_path: str
    target_tfm: str
    passed: bool
    checks: list[VerificationCheck] = field(default_factory=list)
    preserved_endpoints: int = 0
    total_manifest_endpoints: int = 0
    missing_endpoints: list[str] = field(default_factory=list)
    remaining_legacy_packages: list[str] = field(default_factory=list)
    remaining_system_web_files: list[str] = field(default_factory=list)
    windows_only_warnings: list[str] = field(default_factory=list)
    build_succeeded: bool | None = None
    tests_succeeded: bool | None = None
    verified_at: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
