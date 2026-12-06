"""Cross-platform utilities for Linux and Windows."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Mapping, Sequence


def is_windows() -> bool:
    return os.name == "nt" or sys.platform.startswith("win")


def is_linux() -> bool:
    return sys.platform.startswith("linux")


def current_os() -> str:
    if is_windows():
        return "windows"
    if is_linux():
        return "linux"
    return sys.platform


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def normalize_rel_path(path: Path | str, root: Path | str) -> str:
    """Return a deterministic POSIX-style relative path across Linux and Windows."""
    p = Path(path).resolve()
    r = Path(root).resolve()
    try:
        rel = p.relative_to(r)
        return rel.as_posix()
    except ValueError:
        return Path(os.path.relpath(p, r)).as_posix()


def default_extra_bin_dirs() -> list[Path]:
    """Return common user-level CLI install directories on Linux and Windows."""
    home = Path.home()
    dirs: list[Path] = [
        home / ".local" / "bin",
        home / ".gemini" / "antigravity-cli" / "bin",
        home / ".dotnet" / "tools",
    ]
    if is_windows():
        local_app = os.environ.get("LOCALAPPDATA")
        app_data = os.environ.get("APPDATA")
        user_profile = os.environ.get("USERPROFILE")
        program_files = os.environ.get("ProgramFiles")
        if local_app:
            dirs.extend([
                Path(local_app) / "Programs",
                Path(local_app) / "Microsoft" / "WinGet" / "Links",
                Path(local_app) / "Volta" / "bin",
                Path(local_app) / "pnpm",
            ])
        if app_data:
            dirs.append(Path(app_data) / "npm")
        if user_profile:
            dirs.extend([
                Path(user_profile) / ".local" / "bin",
                Path(user_profile) / "scoop" / "shims",
                Path(user_profile) / ".cargo" / "bin",
            ])
        if program_files:
            dirs.append(Path(program_files) / "dotnet")
    else:
        dirs.extend([
            Path("/usr/local/bin"),
            Path("/usr/bin"),
            home / ".cargo" / "bin",
            home / ".npm-global" / "bin",
        ])
    return [d for d in dirs if d.exists()]


def resolve_executable(name: str, extra_dirs: Sequence[Path] | None = None) -> str | None:
    """Resolve an executable across PATH and common Linux/Windows install dirs."""
    # Check explicit path first
    candidate = Path(name)
    if candidate.is_file():
        return str(candidate.resolve())

    search_dirs = list(extra_dirs) if extra_dirs else default_extra_bin_dirs()
    current_path = os.environ.get("PATH", "")
    extra_path_str = os.pathsep.join(str(d) for d in search_dirs if str(d) not in current_path)
    combined_path = f"{current_path}{os.pathsep}{extra_path_str}" if extra_path_str else current_path

    found = shutil.which(name, path=combined_path)
    if found:
        return found

    if is_windows():
        for ext in (".exe", ".cmd", ".bat", ".ps1"):
            if not name.lower().endswith(ext):
                found = shutil.which(f"{name}{ext}", path=combined_path)
                if found:
                    return found
    return None


def build_command(executable: str, args: Sequence[str]) -> list[str]:
    """Build a subprocess argv list safely without shell=True on Linux or Windows."""
    if is_windows():
        lower = executable.lower()
        if lower.endswith((".cmd", ".bat")):
            cmd_exe = shutil.which("cmd.exe") or "cmd.exe"
            return [cmd_exe, "/d", "/c", executable, *args]
        if lower.endswith(".ps1"):
            ps_exe = shutil.which("pwsh") or shutil.which("powershell.exe") or "powershell.exe"
            return [ps_exe, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", executable, *args]
    return [executable, *args]


@dataclass
class CommandResult:
    returncode: int
    stdout: str
    stderr: str
    command: list[str]
    timed_out: bool = False


def run_subprocess(
    executable: str,
    args: Sequence[str],
    cwd: Path | str | None = None,
    timeout: int | None = 600,
    stdin_text: str | None = None,
    env_overrides: Mapping[str, str] | None = None,
) -> CommandResult:
    """Execute a command cross-platform with UTF-8 decoding and timeout safety."""
    cmd = build_command(executable, args)
    env = os.environ.copy()
    env.setdefault("PYTHONUTF8", "1")
    if env_overrides:
        env.update(env_overrides)

    try:
        proc = subprocess.run(
            cmd,
            cwd=str(cwd) if cwd else None,
            input=stdin_text,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            env=env,
            shell=False,
        )
        return CommandResult(
            returncode=proc.returncode,
            stdout=proc.stdout or "",
            stderr=proc.stderr or "",
            command=cmd,
            timed_out=False,
        )
    except subprocess.TimeoutExpired as exc:
        return CommandResult(
            returncode=124,
            stdout=exc.stdout if isinstance(exc.stdout, str) else (exc.stdout.decode("utf-8", errors="replace") if exc.stdout else ""),
            stderr=f"Command timed out after {timeout}s\n" + (
                exc.stderr if isinstance(exc.stderr, str) else (exc.stderr.decode("utf-8", errors="replace") if exc.stderr else "")
            ),
            command=cmd,
            timed_out=True,
        )
    except FileNotFoundError as exc:
        return CommandResult(
            returncode=127,
            stdout="",
            stderr=f"Executable not found: {executable} ({exc})",
            command=cmd,
            timed_out=False,
        )


def create_backup_copy(src: Path, dst: Path, ignore_dirs: Sequence[str] = (".git", ".elevate", "bin", "obj", "packages")) -> Path:
    """Copy an application directory safely, ignoring build/cache directories."""
    if dst.exists():
        raise FileExistsError(f"Destination directory already exists: {dst}")

    ignore_set = {d.lower() for d in ignore_dirs}

    def _ignore(_dir: str, entries: list[str]) -> list[str]:
        return [e for e in entries if e.lower() in ignore_set]

    shutil.copytree(src, dst, ignore=_ignore)
    return dst


def is_git_repo(path: Path) -> bool:
    git_exe = resolve_executable("git")
    if not git_exe:
        return False
    res = run_subprocess(git_exe, ["rev-parse", "--is-inside-work-tree"], cwd=path, timeout=15)
    return res.returncode == 0 and res.stdout.strip().lower() == "true"


def ensure_git_safety_branch(path: Path, branch_name: str) -> tuple[bool, str]:
    """Create and check out a dedicated migration branch if inside a git repo."""
    git_exe = resolve_executable("git")
    if not git_exe:
        return False, "git not found on PATH"
    if not is_git_repo(path):
        return False, "target directory is not a git repository"

    # Check if branch exists
    check = run_subprocess(git_exe, ["rev-parse", "--verify", branch_name], cwd=path, timeout=15)
    if check.returncode == 0:
        co = run_subprocess(git_exe, ["checkout", branch_name], cwd=path, timeout=15)
        if co.returncode != 0:
            return False, co.stderr.strip() or co.stdout.strip()
        return True, f"Checked out existing branch {branch_name}"

    co = run_subprocess(git_exe, ["checkout", "-b", branch_name], cwd=path, timeout=15)
    if co.returncode != 0:
        return False, co.stderr.strip() or co.stdout.strip()
    return True, f"Created and checked out branch {branch_name}"
