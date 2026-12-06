from __future__ import annotations

import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from elevate.harnesses import build_harness_invocation, discover_harnesses, select_harness  # noqa: E402
from elevate.platform_utils import build_command  # noqa: E402


class HarnessAdapterTests(unittest.TestCase):
    def test_discover_harnesses_includes_known_specs(self) -> None:
        harnesses = discover_harnesses(probe_versions=False)
        names = [h.name for h in harnesses]
        self.assertEqual(names, ["agy", "opencode", "goose", "claude", "codex", "gemini", "copilot"])

    def test_build_invocation_for_all_builtin_harnesses(self) -> None:
        ws = Path("/tmp/demo-app")
        prompt = ws / ".elevate" / "runs" / "1" / "prompts" / "step-01.md"

        exe, args, _ = build_harness_invocation("agy", "/usr/bin/agy", ws, prompt, model="gemini-pro", effort="high")
        self.assertEqual(exe, "/usr/bin/agy")
        self.assertIn("--dangerously-skip-permissions", args)
        self.assertIn("--model", args)
        self.assertIn("--effort", args)

        exe, args, _ = build_harness_invocation("opencode", "/usr/bin/opencode", ws, prompt)
        self.assertEqual(args[0], "run")
        self.assertIn("--file", args)

        exe, args, _ = build_harness_invocation("goose", "/usr/bin/goose", ws, prompt)
        self.assertEqual(args[0], "run")
        self.assertIn("-i", args)

        exe, args, _ = build_harness_invocation("claude", "/usr/bin/claude", ws, prompt)
        self.assertIn("--dangerously-skip-permissions", args)

        exe, args, _ = build_harness_invocation("codex", "/usr/bin/codex", ws, prompt)
        self.assertEqual(args[0], "exec")
        self.assertIn("--full-auto", args)

        exe, args, _ = build_harness_invocation("gemini", "/usr/bin/gemini", ws, prompt)
        self.assertIn("--yolo", args)

        exe, args, _ = build_harness_invocation("copilot", "/usr/bin/copilot", ws, prompt)
        self.assertIn("--allow-all-tools", args)

    def test_custom_harness_template(self) -> None:
        name, tpl = select_harness(custom_cmd="my-runner --prompt {prompt_file} --dir {workspace}")
        self.assertEqual(name, "custom")
        ws = Path("/tmp/demo-app")
        prompt = ws / ".elevate" / "step.md"
        exe, args, _ = build_harness_invocation(name, tpl or "", ws, prompt)
        self.assertEqual(exe, "my-runner")
        self.assertEqual(args, ["--prompt", str(prompt), "--dir", str(ws)])

    def test_windows_cmd_and_ps1_command_wrapping(self) -> None:
        with mock.patch("elevate.platform_utils.is_windows", return_value=True), \
             mock.patch("elevate.platform_utils.shutil.which", side_effect=lambda x: f"C:\\Windows\\System32\\{x}"):
            cmd_argv = build_command("C:\\Users\\dev\\AppData\\Roaming\\npm\\agy.cmd", ["-p", "hello"])
            self.assertEqual(cmd_argv[:3], ["C:\\Windows\\System32\\cmd.exe", "/d", "/c"])
            self.assertEqual(cmd_argv[3:], ["C:\\Users\\dev\\AppData\\Roaming\\npm\\agy.cmd", "-p", "hello"])

            ps_argv = build_command("C:\\tools\\agent.ps1", ["--flag"])
            self.assertEqual(ps_argv[1:5], ["-NoProfile", "-ExecutionPolicy", "Bypass", "-File"])
            self.assertEqual(ps_argv[5:], ["C:\\tools\\agent.ps1", "--flag"])


if __name__ == "__main__":
    unittest.main()
