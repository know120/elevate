# How Elevate Works

**Elevate** upgrades old **.NET Framework** apps to **.NET 10 ASP.NET Core** (on **Linux and Windows**) without breaking existing features.

## 5 Simple Steps

1. **Check Tools (`doctor`)**
   Finds Python, `.NET 10 SDK`, `git`, and any local AI coding tool (`agy`, `opencode`, `goose`, `claude`, `codex`, `gemini`, `copilot`, or a custom command).

2. **Scan & Save What Matters (`assess`)**
   Reads your `.sln`, `.csproj`, `packages.config`, `Web.config`, and C# files to list:
   - Project dependency order (libraries first, web app later, tests last)
   - Vulnerable (CVE) or old packages to replace
   - All routes, controllers, auth rules, and config keys that must stay working

3. **Create a Safe Workspace**
   Before changing any code, Elevate either:
   - Makes a backup snapshot (`--safety backup`)
   - Creates a git branch `chore/migrate-net10-<run_id>` (`--safety git-branch`)
   - Copies the repo to a new folder (`--safety copy`)

4. **Migrate Layer by Layer (`migrate` / `batch`)**
   Runs your local AI coding tool one layer at a time (`libraries` -> `data` -> `web_host` -> `tests`) using prompt files saved on disk.
   After each step, it runs `dotnet build` / `dotnet test` (when `.NET 10 SDK` is installed) and asks the tool to fix any errors automatically. Progress is saved so you can `--resume` anytime.

5. **Verify Everything (`verify`)**
   Checks that:
   - Every project targets `net10.0` (SDK-style)
   - Old `packages.config`, `System.Web`, and CVE-flagged packages are gone
   - Original endpoints and `appsettings.json` keys are preserved
   - No unguarded Windows-only APIs break Linux support
   - `dotnet build` and `dotnet test` pass

## Quick Commands

```bash
python3 elevate.py doctor
python3 elevate.py assess /path/to/app
python3 elevate.py migrate /path/to/app --safety copy --output-dir ./migrated
python3 elevate.py verify /path/to/migrated/app
```
