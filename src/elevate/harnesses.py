"""Cross-platform discovery and execution adapters for local AI coding harnesses."""

from __future__ import annotations

import json
import shlex
from dataclasses import dataclass
from pathlib import Path
from typing import Sequence

from .platform_utils import CommandResult, is_windows, normalize_rel_path, resolve_executable, run_subprocess


@dataclass(frozen=True)
class HarnessSpec:
    name: str
    binary: str
    priority: int
    description: str


BUILTIN_HARNESSES: tuple[HarnessSpec, ...] = (
    HarnessSpec("agy", "agy", 1, "Antigravity CLI (`agy -p`)"),
    HarnessSpec("opencode", "opencode", 2, "OpenCode CLI (`opencode run`)"),
    HarnessSpec("goose", "goose", 3, "Goose CLI (`goose run -i`)"),
    HarnessSpec("claude", "claude", 4, "Claude Code CLI (`claude -p`)"),
    HarnessSpec("codex", "codex", 5, "OpenAI Codex CLI (`codex exec`)"),
    HarnessSpec("gemini", "gemini", 6, "Gemini CLI (`gemini -p`)"),
    HarnessSpec("copilot", "copilot", 7, "GitHub Copilot CLI (`copilot -p`)"),
)


@dataclass
class HarnessInfo:
    name: str
    available: bool
    executable: str | None
    priority: int
    description: str
    version: str = ""


@dataclass
class HarnessExecutionResult:
    harness_name: str
    success: bool
    returncode: int
    summary: str
    stdout: str
    stderr: str
    command: list[str]
    prompt_file: str
    log_file: str = ""
    timed_out: bool = False


def discover_harnesses(probe_versions: bool = False) -> list[HarnessInfo]:
    """Detect coding harnesses installed on the current Linux or Windows system."""
    results: list[HarnessInfo] = []
    for spec in BUILTIN_HARNESSES:
        exe = resolve_executable(spec.binary)
        ver = ""
        if exe and probe_versions:
            res = run_subprocess(exe, ["--version"], timeout=5)
            if res.returncode == 0 and res.stdout.strip():
                ver = res.stdout.strip().splitlines()[0][:80]
        results.append(
            HarnessInfo(
                name=spec.name,
                available=bool(exe),
                executable=exe,
                priority=spec.priority,
                description=spec.description,
                version=ver,
            )
        )
    return results


def select_harness(
    preferred: str | None = None,
    custom_cmd: str | None = None,
) -> tuple[str, str | None]:
    """Select an available harness name and executable path.

    Returns `(name, executable_or_template)`.
    Raises `RuntimeError` if none is available or the requested harness is missing.
    """
    if custom_cmd:
        return "custom", custom_cmd

    if preferred and preferred != "auto":
        pref = preferred.lower().strip()
        if pref == "custom":
            raise RuntimeError("`--harness custom` requires `--harness-cmd` template.")
        for h in discover_harnesses():
            if h.name == pref:
                if not h.available or not h.executable:
                    raise RuntimeError(f"Requested coding harness '{preferred}' was not found on PATH.")
                return h.name, h.executable
        # Allow arbitrary binary name passed directly
        exe = resolve_executable(preferred)
        if exe:
            return preferred, exe
        raise RuntimeError(f"Unknown or unavailable coding harness: '{preferred}'.")

    available = [h for h in discover_harnesses() if h.available and h.executable]
    if not available:
        supported = ", ".join(s.name for s in BUILTIN_HARNESSES)
        raise RuntimeError(
            f"No supported coding harness found on PATH ({supported}). "
            "Install one or pass `--harness-cmd`."
        )
    available.sort(key=lambda h: h.priority)
    return available[0].name, available[0].executable


def _extract_summary_from_output(stdout: str, stderr: str) -> str:
    text = stdout.strip()
    if not text:
        return stderr.strip()[:1000]

    # Handle JSON or NDJSON outputs from harnesses like agy/claude/goose/opencode
    for candidate in (text, text.splitlines()[-1].strip()):
        try:
            data = json.loads(candidate)
            if isinstance(data, dict):
                for key in ("result", "response", "message", "summary", "text", "content"):
                    val = data.get(key)
                    if isinstance(val, str) and val.strip():
                        return val.strip()[:2000]
        except json.JSONDecodeError:
            continue
    return text[-2000:]


def build_harness_invocation(
    harness_name: str,
    executable_or_template: str,
    workspace: Path,
    prompt_file: Path,
    model: str | None = None,
    effort: str | None = None,
    extra_args: Sequence[str] = (),
) -> tuple[str, list[str], str | None]:
    """Build `(executable, args, stdin_text)` for the target coding harness.

    Uses file-based instruction references to avoid Windows command-line length limits
    while keeping `shell=False` safe across Linux and Windows.
    """
    rel_prompt = normalize_rel_path(prompt_file, workspace)
    directive = (
        f"Read and execute all migration instructions in `{rel_prompt}`. "
        f"Work inside `{workspace}` and apply all required file edits directly."
    )

    name = harness_name.lower()
    if name == "custom":
        rendered = (
            executable_or_template.replace("{prompt_file}", str(prompt_file))
            .replace("{prompt_rel}", rel_prompt)
            .replace("{workspace}", str(workspace))
            .replace("{prompt}", directive)
        )
        parts = shlex.split(rendered, posix=not is_windows())
        if not parts:
            raise ValueError("Custom harness command resolved to empty argv.")
        exe = resolve_executable(parts[0]) or parts[0]
        return exe, [*parts[1:], *extra_args], None

    if name == "agy":
        args = [
            "-p",
            directive,
            "--output-format",
            "json",
            "--mode",
            "accept-edits",
            "--dangerously-skip-permissions",
            "--add-dir",
            str(workspace),
        ]
        if model:
            args.extend(["--model", model])
        if effort:
            args.extend(["--effort", effort])
        args.extend(extra_args)
        return executable_or_template, args, None

    if name == "opencode":
        args = [
            "run",
            "--format",
            "json",
            "--auto",
            "--file",
            str(prompt_file),
            "Follow all instructions in the attached file and apply all required code edits in the workspace.",
        ]
        if model:
            args.extend(["--model", model])
        args.extend(extra_args)
        return executable_or_template, args, None

    if name == "goose":
        args = [
            "run",
            "-i",
            str(prompt_file),
            "--no-session",
            "--quiet",
            "--output-format",
            "json",
        ]
        if model:
            args.extend(["--model", model])
        args.extend(extra_args)
        return executable_or_template, args, None

    if name == "claude":
        args = [
            "-p",
            directive,
            "--output-format",
            "json",
            "--dangerously-skip-permissions",
        ]
        if model:
            args.extend(["--model", model])
        args.extend(extra_args)
        return executable_or_template, args, None

    if name == "codex":
        args = ["exec", "--full-auto", "--json", directive]
        if model:
            args.extend(["--model", model])
        args.extend(extra_args)
        return executable_or_template, args, None

    if name == "gemini":
        args = ["-p", directive, "--yolo", "--output-format", "json"]
        if model:
            args.extend(["--model", model])
        args.extend(extra_args)
        return executable_or_template, args, None

    if name == "copilot":
        args = ["-p", directive, "--allow-all-tools"]
        if model:
            args.extend(["--model", model])
        args.extend(extra_args)
        return executable_or_template, args, None

    # Generic fallback binary taking `-p` or stdin
    args = ["-p", directive, *extra_args]
    return executable_or_template, args, None


def invoke_harness(
    harness_name: str,
    executable_or_template: str,
    workspace: Path,
    prompt_file: Path,
    log_file: Path | None = None,
    model: str | None = None,
    effort: str | None = None,
    timeout: int = 1200,
    extra_args: Sequence[str] = (),
    dry_run: bool = False,
) -> HarnessExecutionResult:
    """Execute a coding harness step and persist execution logs."""
    exe, args, stdin_text = build_harness_invocation(
        harness_name=harness_name,
        executable_or_template=executable_or_template,
        workspace=workspace,
        prompt_file=prompt_file,
        model=model,
        effort=effort,
        extra_args=extra_args,
    )

    if dry_run:
        return HarnessExecutionResult(
            harness_name=harness_name,
            success=True,
            returncode=0,
            summary=f"[dry-run] Would execute: {exe} {' '.join(args)}",
            stdout="",
            stderr="",
            command=[exe, *args],
            prompt_file=str(prompt_file),
            log_file=str(log_file) if log_file else "",
        )

    res: CommandResult = run_subprocess(
        exe,
        args,
        cwd=workspace,
        timeout=timeout,
        stdin_text=stdin_text,
    )

    if log_file:
        log_file.parent.mkdir(parents=True, exist_ok=True)
        log_content = (
            f"COMMAND: {res.command}\n"
            f"RETURNCODE: {res.returncode}\n"
            f"TIMED_OUT: {res.timed_out}\n"
            f"--- STDOUT ---\n{res.stdout}\n"
            f"--- STDERR ---\n{res.stderr}\n"
        )
        log_file.write_text(log_content, encoding="utf-8")

    summary = _extract_summary_from_output(res.stdout, res.stderr)
    return HarnessExecutionResult(
        harness_name=harness_name,
        success=(res.returncode == 0 and not res.timed_out),
        returncode=res.returncode,
        summary=summary,
        stdout=res.stdout,
        stderr=res.stderr,
        command=res.command,
        prompt_file=str(prompt_file),
        log_file=str(log_file) if log_file else "",
        timed_out=res.timed_out,
    )
