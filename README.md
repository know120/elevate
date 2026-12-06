# Elevate — .NET Framework to .NET 10 ASP.NET Core Migration Orchestrator

**Elevate** is a cross-platform (**Linux & Windows**) CLI tool that assesses, plans, executes, and verifies migrations of legacy **.NET Framework (4.x)** ASP.NET applications (MVC 5, Web API 2, OWIN, EF6, Class Libraries, Tests) to **.NET 10 (`net10.0`) ASP.NET Core** — remediating CVEs and preserving 100% of application functionality using the coding harness installed on your machine.

## Key Capabilities

- **Cross-Platform (Linux & Windows)**: Pure Python 3.10+ standard library core with `.exe`/`.cmd`/`.bat`/`.ps1` handling on Windows and native launchers (`elevate.py`, `elevate.sh`, `elevate.ps1`, `pip install -e .`).
- **Automatic Coding Harness Discovery**:
  - Auto-detects and drives `agy` (Antigravity CLI), `opencode`, `goose`, `claude`, `codex`, `gemini`, `copilot`, or any `--harness-cmd` custom template.
  - Passes file-based prompts so large migration contexts never overflow Windows command-line limits.
- **Deterministic Assessment & CVE Audit**:
  - Parses `.sln` / `.slnx`, legacy MSBuild & SDK-style `.csproj`, `packages.config`, `<HintPath>`, `Web.config`, `App.config`, and C# sources.
  - Builds a topological dependency DAG (`libraries -> data -> web_host -> tests`).
  - Flags known CVE-affected and EOL packages (e.g., `Newtonsoft.Json < 13.0.1`, `System.Data.SqlClient`, `log4net < 2.0.10`, `RestSharp`, `SharpZipLib`, `System.Drawing.Common`, `Microsoft.AspNet.*`, `EntityFramework` 6).
- **Behavioral Preservation Manifest**:
  - Inventories controllers, actions, HTTP methods, route templates, `[Authorize]`/`[AllowAnonymous]` attributes, `appSettings` keys, `connectionStrings` names, filters, OWIN startups, and background jobs before edits begin.
  - Verifies endpoint & configuration parity, `.NET 10` targeting, `System.Web` removal, CVE remediation, Linux/Windows portability, and `dotnet build` / `dotnet test` after migration.
- **Safe & Resumable Batch Migration**:
  - Supports `--safety backup` (default), `--safety git-branch`, `--safety copy --output-dir <dir>`, and `--resume` via `.elevate/state.json`.
  - Migrate a single app or all apps under a parent directory (`elevate migrate` / `elevate batch`).

---

## Quick Start

### 1. Run Directly (No Installation Required)

**Linux / macOS:**
```bash
./elevate.sh doctor
python3 elevate.py doctor
```

**Windows (PowerShell):**
```powershell
.\elevate.ps1 doctor
python elevate.py doctor
```

### 2. Optional Editable / Global Install

```bash
pip install -e .
# or with uv:
uv tool install .
```

---

## Workflow Commands

### Check System & Available Coding Harnesses
```bash
python3 elevate.py doctor
```

### Assess One or Multiple .NET Framework Apps
```bash
python3 elevate.py assess /path/to/MyLegacyApp
```
Generates `.elevate/assessment.md`, `.elevate/assessment.json`, and `.elevate/behavioral_manifest.json`.

### Preview Topological Migration Plan
```bash
python3 elevate.py plan /path/to/MyLegacyApp
```

### Migrate a Single App (Safe Copy or Snapshot Backup)
```bash
# Dry-run first (writes plan and prompts without editing source files):
python3 elevate.py migrate /path/to/MyLegacyApp --dry-run

# Migrate into a separate output directory using auto-detected harness (e.g., agy, opencode, goose):
python3 elevate.py migrate /path/to/MyLegacyApp --safety copy --output-dir ./migrated-apps

# Or specify harness & model explicitly:
python3 elevate.py migrate /path/to/MyLegacyApp --harness agy --safety git-branch
python3 elevate.py migrate /path/to/MyLegacyApp --harness opencode --model anthropic/claude-sonnet-4
python3 elevate.py migrate /path/to/MyLegacyApp --harness goose
```

### Resume an Interrupted Migration
```bash
python3 elevate.py migrate /path/to/MyLegacyApp --resume
```

### Batch Migrate All .NET Applications
```bash
# Discover all .NET apps under a root folder:
python3 elevate.py batch --root /path/to/dotnet-portfolio --safety copy --output-dir ./migrated-portfolio

# Or pass explicit app paths:
python3 elevate.py batch --app ./AppOne --app ./AppTwo --app ./AppThree --harness agy
```

### Verify Post-Migration Parity, CVEs & .NET 10 Build
```bash
python3 elevate.py verify /path/to/migrated/MyLegacyApp
```

---

## Running Tests

```bash
python3 -m unittest discover -s tests -v
```
