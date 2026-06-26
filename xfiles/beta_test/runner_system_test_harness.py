#!/usr/bin/env python3
"""
runner_system_test_harness.py

Purpose
-------
Automated test harness for `run.py` and the surrounding forensic workflow.

This harness is designed to help you iteratively diagnose and improve:
- interactive UX flow
- mount-state handling
- config editing behavior
- workflow launch behavior
- subprocess error reporting
- logging and final summaries

What it does
------------
1. Creates an isolated temporary test workspace.
2. Builds mock external commands (`ewfmount`, `fusermount3`, `fusermount`, `umount`,
   `mmls`, `fsstat`, `tsk_recover`) so tests can run safely without touching the real system.
3. Generates scenario-specific fixtures for:
   - E01 evidence files
   - mount directories
   - config.json
   - forensic_platform.py behavior
4. Drives `run.py` non-interactively by feeding scripted answers to prompts.
5. Captures stdout, stderr, exit code, duration, and generated files.
6. Produces:
   - machine-readable JSON report
   - human-readable Markdown summary
   - per-scenario output logs
7. Flags likely defects and patterns that matter most when fixing `run.py`.

Design notes
------------
- This harness intentionally tests the interactive runner as a black box.
- It does NOT require root for the test run itself because it fakes the environment.
- It monkeypatches root checks via an environment variable and uses mock commands in PATH.
- It can also run against your real `forensic_platform.py`, but by default it uses scenario
  stubs so the runner behavior can be isolated safely and repeatably.

Recommended use
---------------
1. Put this file in the same directory as `run.py`.
2. Run:

       python3 runner_system_test_harness.py

3. Review the generated artifacts:
   - test_results/runner_test_report.json
   - test_results/runner_test_summary.md
   - test_results/scenarios/<scenario_name>/stdout.txt
   - test_results/scenarios/<scenario_name>/stderr.txt

4. Fix `run.py`.
5. Re-run the harness.
6. Compare the new report to the previous one.

Optional targets
----------------
You can point this harness at a different runner filename:

    python3 runner_system_test_harness.py --runner psypherlabs_forensic_runner.py

You can also tell it to use the real forensic_platform.py file instead of stubs:

    python3 runner_system_test_harness.py --use-real-forensic-platform

Important limitation
--------------------
This harness is optimized to help fix `run.py`. It can exercise parts of the broader system,
but it does not replace real integration testing against actual E01 mounts and real Sleuth Kit
behavior. It is a safe, repeatable diagnosis tool.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional


# ---------------------------------------------------------------------------
# Data models
# ---------------------------------------------------------------------------
@dataclass
class Scenario:
    """A single black-box test case for the interactive runner."""

    name: str
    description: str
    answers: List[str]
    env_flags: Dict[str, str] = field(default_factory=dict)
    use_existing_mount: bool = False
    existing_mount_active: bool = False
    existing_mount_metadata_source: Optional[str] = None
    use_real_forensic_platform: bool = False
    expected_exit_codes: List[int] = field(default_factory=lambda: [0])
    should_reach_workflow_launch: bool = False
    should_complete_workflow: bool = False
    expected_markers: List[str] = field(default_factory=list)
    expected_absent_markers: List[str] = field(default_factory=list)


@dataclass
class ScenarioResult:
    """Captured result for one scenario."""

    name: str
    description: str
    exit_code: int
    duration_seconds: float
    stdout_path: str
    stderr_path: str
    runner_log_path: Optional[str]
    matched_markers: List[str]
    missing_markers: List[str]
    unexpected_markers: List[str]
    flags: List[str]
    notes: List[str]
    passed: bool


# ---------------------------------------------------------------------------
# Utility helpers
# ---------------------------------------------------------------------------
class HarnessUtils:
    """Filesystem, text, and report helpers."""

    @staticmethod
    def ensure_dir(path: Path) -> Path:
        path.mkdir(parents=True, exist_ok=True)
        return path

    @staticmethod
    def write_text(path: Path, content: str, executable: bool = False) -> None:
        path.write_text(content, encoding="utf-8")
        if executable:
            mode = path.stat().st_mode
            path.chmod(mode | 0o111)

    @staticmethod
    def write_json(path: Path, obj: Any) -> None:
        path.write_text(json.dumps(obj, indent=2, ensure_ascii=True) + "\n", encoding="utf-8")

    @staticmethod
    def read_text(path: Path) -> str:
        return path.read_text(encoding="utf-8", errors="replace") if path.exists() else ""

    @staticmethod
    def sanitize_name(name: str) -> str:
        return re.sub(r"[^A-Za-z0-9._-]+", "_", name)


# ---------------------------------------------------------------------------
# Mock command builder
# ---------------------------------------------------------------------------
class MockCommandBuilder:
    """Creates fake external tools used by the runner and workflow."""

    def __init__(self, bin_dir: Path):
        self.bin_dir = bin_dir

    def build_all(self) -> None:
        HarnessUtils.ensure_dir(self.bin_dir)
        self._build_ewfmount()
        self._build_unmount("fusermount3")
        self._build_unmount("fusermount")
        self._build_unmount("umount")
        self._build_mmls()
        self._build_fsstat()
        self._build_tsk_recover()

    def _build_ewfmount(self) -> None:
        script = r'''#!/usr/bin/env python3
import json
import os
import sys
from pathlib import Path

if len(sys.argv) != 3:
    print("usage: ewfmount <e01> <mount_dir>", file=sys.stderr)
    sys.exit(2)

_, e01_path, mount_dir = sys.argv
mount_path = Path(mount_dir)
mount_path.mkdir(parents=True, exist_ok=True)

if os.environ.get("HARNESS_EWFMOUNT_FAIL") == "1":
    print("mock ewfmount forced failure", file=sys.stderr)
    sys.exit(1)

payload_size = int(os.environ.get("HARNESS_MOUNTED_SIZE", "10485760"))
mounted = mount_path / "ewf1"
with mounted.open("wb") as handle:
    handle.write(b"X" * payload_size)

meta = {
    "selected_e01": str(Path(e01_path).resolve()),
    "recorded_at": "harness",
}
with (mount_path / ".psypherlabs_mount_meta.json").open("w", encoding="utf-8") as handle:
    json.dump(meta, handle)

sys.exit(0)
'''
        HarnessUtils.write_text(self.bin_dir / "ewfmount", script, executable=True)

    def _build_unmount(self, name: str) -> None:
        script = rf'''#!/usr/bin/env python3
import os
import sys
from pathlib import Path

args = sys.argv[1:]
mount_dir = args[-1] if args else None
if not mount_dir:
    print("missing mount dir", file=sys.stderr)
    sys.exit(2)

if os.environ.get("HARNESS_UNMOUNT_FAIL") == "1":
    print("mock unmount forced failure", file=sys.stderr)
    sys.exit(1)

if os.environ.get("HARNESS_UNMOUNT_STALE_ACTIVE") == "1":
    # Pretend success but leave markers behind.
    sys.exit(0)

mount_path = Path(mount_dir)
for filename in ["ewf1", ".psypherlabs_mount_meta.json"]:
    path = mount_path / filename
    if path.exists():
        try:
            path.unlink()
        except Exception:
            pass
sys.exit(0)
'''
        HarnessUtils.write_text(self.bin_dir / name, script, executable=True)

    def _build_mmls(self) -> None:
        script = r'''#!/usr/bin/env python3
import os
import sys
if os.environ.get("HARNESS_MMLS_FAIL") == "1":
    print("mock mmls failure", file=sys.stderr)
    sys.exit(1)
print("DOS Partition Table")
print("Offset Sector: 0")
print("Units are in 512-byte sectors")
print("      Slot      Start        End          Length       Description")
print("000:  Meta      0000000000   0000000000   0000000001   Primary Table (#0)")
print("001:  000       0000002048   0000010000   0000007953   NTFS / exFAT (0x07)")
sys.exit(0)
'''
        HarnessUtils.write_text(self.bin_dir / "mmls", script, executable=True)

    def _build_fsstat(self) -> None:
        script = r'''#!/usr/bin/env python3
import os
import sys
if os.environ.get("HARNESS_FSSTAT_FAIL") == "1":
    print("mock fsstat failure", file=sys.stderr)
    sys.exit(1)
print("FILE SYSTEM INFORMATION")
sys.exit(0)
'''
        HarnessUtils.write_text(self.bin_dir / "fsstat", script, executable=True)

    def _build_tsk_recover(self) -> None:
        script = r'''#!/usr/bin/env python3
import os
import sys
from pathlib import Path

if os.environ.get("HARNESS_TSK_RECOVER_FAIL") == "1":
    print("mock tsk_recover failure", file=sys.stderr)
    sys.exit(1)

# last arg is destination
if len(sys.argv) < 2:
    sys.exit(2)

dest = Path(sys.argv[-1])
dest.mkdir(parents=True, exist_ok=True)
(dest / "recovered_image.jpg").write_bytes(b"JPEGDATA")
sys.exit(0)
'''
        HarnessUtils.write_text(self.bin_dir / "tsk_recover", script, executable=True)


# ---------------------------------------------------------------------------
# Fixture builder
# ---------------------------------------------------------------------------
class FixtureBuilder:
    """Creates per-scenario test workspace content."""

    DEFAULT_CONFIG = {
        "case_name": "lab3_investigation",
        "output_root": "forensic_output",
        "image_path": "/mnt/ewf/ewf1",
        "targets": [
            "Surveil-westparkinglot08.jpg",
            "Surveil-westparkinglot08.jpg:Zone.Identifier",
            "f0003377.mft",
            "f0006902.mft",
        ],
        "fallback_sector_offsets": [0, 2048],
        "sector_size": 512,
        "chunk_size": 8388608,
        "carve_max_size": 26214400,
        "ntfs_record_size": 1024,
        "carve_signatures": [
            {
                "extension": "jpg",
                "starts": ["ffd8ffe0", "ffd8ffe1", "ffd8ffe8"],
                "end": "ffd9",
            }
        ],
    }

    def __init__(self, scenario_dir: Path, scenario: Scenario, use_real_forensic_platform: bool):
        self.scenario_dir = scenario_dir
        self.scenario = scenario
        self.use_real_forensic_platform = use_real_forensic_platform or scenario.use_real_forensic_platform

    def build(self) -> Dict[str, Path]:
        HarnessUtils.ensure_dir(self.scenario_dir)
        mount_dir = self.scenario_dir / "mnt" / "ewf"
        HarnessUtils.ensure_dir(mount_dir)

        e01_path = self.scenario_dir / "Project_08-1_Partition_Recovery.E01"
        e01_path.write_bytes(b"FAKEE01DATA" * 1024)

        config_path = self.scenario_dir / "config.json"
        HarnessUtils.write_json(config_path, self.DEFAULT_CONFIG)

        workflow_path = self.scenario_dir / "forensic_platform.py"
        if self.use_real_forensic_platform:
            source = Path.cwd() / "forensic_platform.py"
            if not source.exists():
                raise FileNotFoundError("--use-real-forensic-platform was set, but forensic_platform.py was not found in the current directory.")
            shutil.copy2(source, workflow_path)
        else:
            HarnessUtils.write_text(workflow_path, self._workflow_stub(), executable=False)

        if self.scenario.use_existing_mount:
            mounted = mount_dir / "ewf1"
            mounted.write_bytes(b"PREEXISTINGMOUNT" * 1024)
            if self.scenario.existing_mount_metadata_source:
                HarnessUtils.write_json(
                    mount_dir / ".psypherlabs_mount_meta.json",
                    {
                        "selected_e01": self.scenario.existing_mount_metadata_source,
                        "recorded_at": "fixture",
                    },
                )

        return {
            "scenario_dir": self.scenario_dir,
            "mount_dir": mount_dir,
            "e01_path": e01_path,
            "config_path": config_path,
            "workflow_path": workflow_path,
        }

    @staticmethod
    def _workflow_stub() -> str:
        return textwrap.dedent(
            '''
            #!/usr/bin/env python3
            import json
            import os
            import sys
            import time

            def main():
                print("=== Starting Unified Forensic Investigation: stub_case ===", flush=True)
                print("[+] Phase 1: Raw Target Scan", flush=True)
                if os.environ.get("HARNESS_WORKFLOW_HANG") == "1":
                    while True:
                        time.sleep(1)
                if os.environ.get("HARNESS_WORKFLOW_FAIL") == "1":
                    print("[!] Simulated workflow failure", file=sys.stderr, flush=True)
                    sys.exit(3)
                print("[+] Phase 2: Filesystem Discovery & Total Recovery", flush=True)
                print("[+] Phase 3: Artifact Carving", flush=True)
                print("[+] Investigation Complete. Output saved to: forensic_output/stub", flush=True)
                sys.exit(0)

            if __name__ == "__main__":
                main()
            '''
        ).strip() + "\n"


# ---------------------------------------------------------------------------
# Scenario runner
# ---------------------------------------------------------------------------
class ScenarioRunner:
    """Executes one scenario against run.py and captures evidence."""

    def __init__(self, runner_path: Path, results_root: Path, use_real_forensic_platform: bool):
        self.runner_path = runner_path
        self.results_root = results_root
        self.use_real_forensic_platform = use_real_forensic_platform

    def run_scenario(self, scenario: Scenario) -> ScenarioResult:
        scenario_name = HarnessUtils.sanitize_name(scenario.name)
        scenario_dir = HarnessUtils.ensure_dir(self.results_root / "scenarios" / scenario_name)
        fixture = FixtureBuilder(scenario_dir, scenario, self.use_real_forensic_platform).build()

        bin_dir = HarnessUtils.ensure_dir(scenario_dir / "mock_bin")
        MockCommandBuilder(bin_dir).build_all()

        stdout_path = scenario_dir / "stdout.txt"
        stderr_path = scenario_dir / "stderr.txt"
        runner_log_path = scenario_dir / "runner_session.log"

        env = os.environ.copy()
        env.update(
            {
                "PATH": str(bin_dir) + os.pathsep + env.get("PATH", ""),
                "HARNESS_TEST_MODE": "1",
                # Suggests to the runner that it is in a controlled environment.
                # Your run.py can optionally choose to honor this.
            }
        )
        env.update(scenario.env_flags)

        # Some runners may hard-check for root via os.geteuid(). If your runner does not yet
        # support HARNESS_TEST_MODE, tests may still fail here. That is intentional signal.
        answers = self._materialize_answers(scenario, fixture)

        start = time.perf_counter()
        with stdout_path.open("w", encoding="utf-8") as stdout_handle, stderr_path.open("w", encoding="utf-8") as stderr_handle:
            proc = subprocess.Popen(
                [sys.executable, str(self.runner_path)],
                cwd=str(scenario_dir),
                stdin=subprocess.PIPE,
                stdout=stdout_handle,
                stderr=stderr_handle,
                text=True,
                env=env,
            )
            try:
                proc.communicate(answers, timeout=30)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
                stderr_handle.write("\n[HARNESS] Scenario timed out after 30 seconds.\n")
        duration = time.perf_counter() - start

        stdout_text = HarnessUtils.read_text(stdout_path)
        stderr_text = HarnessUtils.read_text(stderr_path)
        combined = stdout_text + "\n" + stderr_text

        flags, notes = self._analyze_output(scenario, combined)
        matched_markers = [marker for marker in scenario.expected_markers if marker in combined]
        missing_markers = [marker for marker in scenario.expected_markers if marker not in combined]
        unexpected_markers = [marker for marker in scenario.expected_absent_markers if marker in combined]

        passed = (
            proc.returncode in scenario.expected_exit_codes
            and not missing_markers
            and not unexpected_markers
        )

        actual_runner_log = scenario_dir / "runner_session.log"
        return ScenarioResult(
            name=scenario.name,
            description=scenario.description,
            exit_code=proc.returncode,
            duration_seconds=round(duration, 3),
            stdout_path=str(stdout_path),
            stderr_path=str(stderr_path),
            runner_log_path=str(actual_runner_log) if actual_runner_log.exists() else None,
            matched_markers=matched_markers,
            missing_markers=missing_markers,
            unexpected_markers=unexpected_markers,
            flags=flags,
            notes=notes,
            passed=passed,
        )

    def _materialize_answers(self, scenario: Scenario, fixture: Dict[str, Path]) -> str:
        substitutions = {
            "{E01}": str(fixture["e01_path"]),
            "{MOUNT_DIR}": str(fixture["mount_dir"]),
            "{CONFIG}": str(fixture["config_path"]),
            "{WORKFLOW}": str(fixture["workflow_path"]),
            "{FILE_INSTEAD_OF_DIR}": str(fixture["e01_path"]),
        }
        lines = []
        for answer in scenario.answers:
            value = answer
            for key, replacement in substitutions.items():
                value = value.replace(key, replacement)
            lines.append(value)
        return "\n".join(lines) + "\n"

    @staticmethod
    def _analyze_output(scenario: Scenario, combined: str) -> (List[str], List[str]):
        flags: List[str] = []
        notes: List[str] = []

        if "\\n" in combined and "PsypherLabs Forensic Workflow Runner" in combined:
            flags.append("banner_rendering_issue")
            notes.append("Banner appears to contain literal escaped newline text.")

        if combined.count("Active mount:") > 1:
            flags.append("duplicate_mount_reporting")
            notes.append("Runner displayed repeated active mount lines; deduplication may be needed.")

        if "Unable to verify cleanup of the existing mount before remounting" in combined:
            flags.append("unmount_verification_failure")
            notes.append("Runner refused remount because unmount verification did not pass.")

        if "Not a directory" in combined:
            flags.append("mount_dir_validation_bug")
            notes.append("A file path appears to have been accepted where a directory path should have been validated earlier.")

        launched = "Launching Forensic Workflow" in combined
        started_workflow = "=== Starting Unified Forensic Investigation" in combined
        if launched and not started_workflow and scenario.should_reach_workflow_launch:
            flags.append("workflow_launch_not_user_visible")
            notes.append("Runner reached workflow launch stage, but workflow startup output was not visible.")

        if "Config remains unchanged from the file on disk" in combined:
            notes.append("Config unchanged message is present, which is good UX signal.")

        if "No config changes are currently pending" in combined:
            notes.append("Pending-change feedback is present.")

        return flags, notes


# ---------------------------------------------------------------------------
# Report builder
# ---------------------------------------------------------------------------
class ReportBuilder:
    """Aggregates scenario results into JSON and Markdown outputs."""

    def __init__(self, output_dir: Path):
        self.output_dir = output_dir

    def write(self, results: List[ScenarioResult]) -> Dict[str, Path]:
        HarnessUtils.ensure_dir(self.output_dir)
        json_path = self.output_dir / "runner_test_report.json"
        md_path = self.output_dir / "runner_test_summary.md"

        totals = {
            "scenario_count": len(results),
            "passed": sum(1 for item in results if item.passed),
            "failed": sum(1 for item in results if not item.passed),
        }
        issue_counts: Dict[str, int] = {}
        for item in results:
            for flag in item.flags:
                issue_counts[flag] = issue_counts.get(flag, 0) + 1

        payload = {
            "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "totals": totals,
            "issue_counts": issue_counts,
            "results": [asdict(item) for item in results],
        }
        HarnessUtils.write_json(json_path, payload)
        md_path.write_text(self._to_markdown(results, totals, issue_counts), encoding="utf-8")
        return {"json": json_path, "markdown": md_path}

    @staticmethod
    def _to_markdown(results: List[ScenarioResult], totals: Dict[str, int], issue_counts: Dict[str, int]) -> str:
        lines = [
            "# Runner System Test Summary",
            "",
            f"- Scenarios run: {totals['scenario_count']}",
            f"- Passed: {totals['passed']}",
            f"- Failed: {totals['failed']}",
            "",
            "## Issue Counts",
            "",
        ]
        if issue_counts:
            for key, count in sorted(issue_counts.items(), key=lambda item: (-item[1], item[0])):
                lines.append(f"- `{key}`: {count}")
        else:
            lines.append("- No recurring issues flagged by the harness.")

        lines.extend(["", "## Scenario Results", ""])
        for item in results:
            status = "PASS" if item.passed else "FAIL"
            lines.append(f"### {item.name} — {status}")
            lines.append("")
            lines.append(item.description)
            lines.append("")
            lines.append(f"- Exit code: {item.exit_code}")
            lines.append(f"- Duration: {item.duration_seconds}s")
            lines.append(f"- Stdout: `{item.stdout_path}`")
            lines.append(f"- Stderr: `{item.stderr_path}`")
            if item.runner_log_path:
                lines.append(f"- Runner log: `{item.runner_log_path}`")
            if item.flags:
                lines.append("- Flags:")
                for flag in item.flags:
                    lines.append(f"  - `{flag}`")
            if item.notes:
                lines.append("- Notes:")
                for note in item.notes:
                    lines.append(f"  - {note}")
            if item.missing_markers:
                lines.append("- Missing expected markers:")
                for marker in item.missing_markers:
                    lines.append(f"  - `{marker}`")
            if item.unexpected_markers:
                lines.append("- Unexpected markers found:")
                for marker in item.unexpected_markers:
                    lines.append(f"  - `{marker}`")
            lines.append("")
        return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# Scenario catalog
# ---------------------------------------------------------------------------
def build_scenarios() -> List[Scenario]:
    """Scenario matrix focused on run.py behavior and runner hardening."""
    return [
        Scenario(
            name="quick_clean_mount_success",
            description="Happy path: clean mount, quick mode, unchanged config, workflow completes visibly.",
            answers=[
                "1",   # quick mode
                "1",   # mount selected E01 now
                "{E01}",
                "{MOUNT_DIR}",
                "y",   # proceed mounting
                "{CONFIG}",
                "1",   # use config as-is
                "{WORKFLOW}",
                "y",   # launch workflow now
                "1",   # unmount now
            ],
            expected_exit_codes=[0],
            should_reach_workflow_launch=True,
            should_complete_workflow=True,
            expected_markers=[
                "PsypherLabs Forensic Workflow Runner",
                "Launching Forensic Workflow",
                "=== Starting Unified Forensic Investigation",
                "[+] Investigation Complete. Output saved to:",
            ],
        ),
        Scenario(
            name="existing_mount_reuse",
            description="Existing mount detected; operator reuses it and still reaches workflow execution.",
            answers=[
                "1",
                "1",
                "{E01}",
                "{MOUNT_DIR}",
                "1",   # reuse existing mount
                "{CONFIG}",
                "1",
                "{WORKFLOW}",
                "y",
                "2",   # leave mount in place
            ],
            use_existing_mount=True,
            existing_mount_active=True,
            existing_mount_metadata_source="/same/source/Project_08-1_Partition_Recovery.E01",
            expected_exit_codes=[0],
            should_reach_workflow_launch=True,
            expected_markers=[
                "Choose how to proceed:",
                "Reuse the existing mounted evidence",
                "Launching Forensic Workflow",
            ],
        ),
        Scenario(
            name="existing_mount_remount_verification_problem",
            description="Existing mount requires remount, but unmount verification remains stale; useful for diagnosing cleanup logic.",
            answers=[
                "1",
                "1",
                "{E01}",
                "{MOUNT_DIR}",
                "2",   # unmount and remount
            ],
            use_existing_mount=True,
            existing_mount_active=True,
            env_flags={"HARNESS_UNMOUNT_STALE_ACTIVE": "1"},
            expected_exit_codes=[1],
            expected_markers=[
                "Unable to verify cleanup of the existing mount before remounting",
            ],
        ),
        Scenario(
            name="skip_mount_with_invalid_directory_input",
            description="Skip-mount mode receives a file path where a directory is expected. This should be validated cleanly.",
            answers=[
                "3",   # dry-run preview
                "2",   # skip mount
                "{FILE_INSTEAD_OF_DIR}",
            ],
            expected_exit_codes=[1],
            expected_markers=[
                "Enter the mount directory",
            ],
        ),
        Scenario(
            name="advanced_dashboard_no_changes",
            description="Advanced config dashboard navigation without changes should explicitly report unchanged state.",
            answers=[
                "2",   # advanced mode
                "1",   # mount selected E01 now
                "{E01}",
                "{MOUNT_DIR}",
                "y",
                "{CONFIG}",
                "6",   # show raw json
                "",    # press enter to continue
                "7",   # show pending changes
                "",    # press enter
                "1",   # finish config review and continue
                "{WORKFLOW}",
                "y",
                "1",
            ],
            expected_exit_codes=[0],
            should_reach_workflow_launch=True,
            expected_markers=[
                "Configuration Dashboard Menu",
                "No config changes are currently pending",
                "Config remains unchanged from the file on disk",
            ],
        ),
        Scenario(
            name="quick_mode_edit_targets_no_op",
            description="User enters target removal flow but provides no valid number; runner should report no changes made and continue.",
            answers=[
                "1",
                "1",
                "{E01}",
                "{MOUNT_DIR}",
                "y",
                "{CONFIG}",
                "4",   # open advanced dashboard from quick mode
                "3",   # edit scan targets
                "3",   # remove a target by number
                "",    # invalid / blank target number
                "1",   # return to dashboard
                "1",   # finish config review and continue
                "{WORKFLOW}",
                "y",
                "1",
            ],
            expected_exit_codes=[0],
            expected_markers=[
                "Invalid target number. No changes made.",
                "Config remains unchanged from the file on disk",
            ],
        ),
        Scenario(
            name="workflow_failure_propagates",
            description="Workflow exits non-zero; runner should surface the failure clearly.",
            answers=[
                "1",
                "1",
                "{E01}",
                "{MOUNT_DIR}",
                "y",
                "{CONFIG}",
                "1",
                "{WORKFLOW}",
                "y",
            ],
            env_flags={"HARNESS_WORKFLOW_FAIL": "1"},
            expected_exit_codes=[1],
            should_reach_workflow_launch=True,
            expected_markers=[
                "Launching Forensic Workflow",
            ],
        ),
        Scenario(
            name="dry_run_preview",
            description="Dry-run should show planned actions without actually mounting or launching the workflow.",
            answers=[
                "3",   # dry-run
                "1",   # mount selected E01 now
                "{E01}",
                "{MOUNT_DIR}",
                "y",
                "{CONFIG}",
                "1",
                "{WORKFLOW}",
                # no final yes needed because dry-run should not actually launch
                "1",
            ],
            expected_exit_codes=[0],
            expected_markers=[
                "Dry-run mode",
            ],
            expected_absent_markers=[
                "[+] Investigation Complete. Output saved to:",
            ],
        ),
        Scenario(
            name="mount_only_mode",
            description="Mount-only path should stop after mounting and explain that the workflow was not launched.",
            answers=[
                "1",
                "3",   # mount only then stop
                "{E01}",
                "{MOUNT_DIR}",
                "y",
                "1",
            ],
            expected_exit_codes=[0],
            expected_markers=[
                "Mount-Only Result",
                "The runner will stop here as requested",
            ],
            expected_absent_markers=[
                "Launching Forensic Workflow",
            ],
        ),
    ]


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
def main() -> None:
    parser = argparse.ArgumentParser(description="Automated black-box test harness for run.py and the runner-driven forensic workflow.")
    parser.add_argument("--runner", default="run.py", help="Path to the interactive runner script to test. Defaults to run.py")
    parser.add_argument(
        "--output-dir",
        default="test_results",
        help="Directory where test artifacts and reports will be written. Defaults to test_results",
    )
    parser.add_argument(
        "--use-real-forensic-platform",
        action="store_true",
        help="Use the real forensic_platform.py from the current directory instead of per-scenario workflow stubs.",
    )
    args = parser.parse_args()

    runner_path = Path(args.runner).expanduser().resolve()
    if not runner_path.exists():
        print(f"Runner not found: {runner_path}", file=sys.stderr)
        sys.exit(1)

    output_dir = Path(args.output_dir).expanduser().resolve()
    if output_dir.exists():
        shutil.rmtree(output_dir)
    HarnessUtils.ensure_dir(output_dir)

    scenarios = build_scenarios()
    runner = ScenarioRunner(
        runner_path=runner_path,
        results_root=output_dir,
        use_real_forensic_platform=args.use_real_forensic_platform,
    )

    print(f"[+] Testing runner: {runner_path}")
    print(f"[+] Output directory: {output_dir}")
    print(f"[+] Scenario count: {len(scenarios)}")

    results: List[ScenarioResult] = []
    for index, scenario in enumerate(scenarios, start=1):
        print(f"\n[{index}/{len(scenarios)}] Running scenario: {scenario.name}")
        result = runner.run_scenario(scenario)
        results.append(result)
        status = "PASS" if result.passed else "FAIL"
        print(f"    -> {status} (exit={result.exit_code}, duration={result.duration_seconds}s)")
        if result.flags:
            print(f"    -> flags: {', '.join(result.flags)}")

    report_paths = ReportBuilder(output_dir).write(results)

    print("\n[+] Test run complete")
    print(f"[+] JSON report    : {report_paths['json']}")
    print(f"[+] Markdown report: {report_paths['markdown']}")

    failed = [item for item in results if not item.passed]
    if failed:
        print(f"[!] {len(failed)} scenario(s) failed. Review the reports and per-scenario logs.")
        sys.exit(2)
    print("[+] All scenarios passed.")


if __name__ == "__main__":
    main()

