#!/usr/bin/env python3
# ============================================================================ #
#                      PsypherLabs Forensic Workflow Runner                     #
#         Guided E01 Mounting, Config Review, and Workflow Execution           #
#                            by PsypherLabs                                     #
# ============================================================================ #
"""
PsypherLabs Forensic Workflow Runner
===================================

Purpose
-------
This script is an operator-friendly launcher for a forensic workflow built around:
- mounting an Expert Witness Format image (.E01) with ewfmount
- reviewing and optionally updating config.json
- launching forensic_platform.py safely and consistently

Primary goals
-------------
- Make the workflow easy to understand for non-expert users
- Keep advanced capabilities available for power users
- Prevent ambiguous evidence handling
- Make recommended actions explicit
- Record decisions for reproducibility

Core features
-------------
1. Quick Guided Run mode for common use
2. Advanced Run mode for full control
3. Explicit handling of existing mounts
4. Stronger mount validation and cleanup logic
5. Readable configuration dashboard plus raw JSON view
6. Config diff summary before save
7. Session logging for traceability
8. Final pre-launch checklist
9. Optional skip-mount and mount-only actions
10. Optional dry-run preview

Usage
-----
    sudo python3 psypherlabs_forensic_runner.py

Important
---------
- Mounting with ewfmount usually requires sudo/root.
- This script does not modify config.json unless you explicitly save changes.
- A .bak backup is created before overwriting config.json.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

# Optional rich banner support. The runner still works without rich.
try:
    from rich.console import Console
    from rich.text import Text

    HAS_RICH = True
except ImportError:
    HAS_RICH = False


# --------------------------------------------------------------------------- #
# Banner
# --------------------------------------------------------------------------- #
def show_banner() -> None:
    """Display a PsypherLabs banner. Uses rich when available, plain text otherwise."""
    if HAS_RICH:
        console = Console()
        banner = Text()
        banner.append("\n")
        banner.append("              ██████╗ ███████╗██╗   ██╗██████╗ ██╗  ██╗███████╗██████╗ \\n", style="bright_cyan")
        banner.append("              ██╔══██╗██╔════╝╚██╗ ██╔╝██╔══██╗██║  ██║██╔════╝██╔══██╗\\n", style="bright_cyan")
        banner.append("              ██████╔╝███████╗ ╚████╔╝ ██████╔╝███████║█████╗  ██████╔╝\\n", style="bright_green")
        banner.append("              ██╔═══╝ ╚════██║  ╚██╔╝  ██╔═══╝ ██╔══██║██╔══╝  ██╔══██╗\\n", style="bright_green")
        banner.append("              ██║     ███████║   ██║   ██║     ██║  ██║███████╗██║  ██║\\n", style="bright_magenta")
        banner.append("              ╚═╝     ╚══════╝   ╚═╝   ╚═╝     ╚═╝  ╚═╝╚══════╝╚═╝  ╚═╝\\n", style="bright_magenta")
        banner.append("\n")
        banner.append("                    PsypherLabs Forensic Workflow Runner\n", style="bold white")
        banner.append("         Guided E01 Mounting, Config Review, and Workflow Execution\n", style="bold bright_yellow")
        console.print(banner)
        return

    print("\n" + "=" * 78)
    print("PsypherLabs Forensic Workflow Runner")
    print("Guided E01 Mounting, Config Review, and Workflow Execution")
    print("=" * 78)


# --------------------------------------------------------------------------- #
# Data models
# --------------------------------------------------------------------------- #
@dataclass
class SessionState:
    """Tracks user choices and workflow state for summaries and logging."""

    mode: str = "quick"
    dry_run: bool = False
    mount_mode: str = "mount_new"
    mount_action_description: str = "New mount requested"
    selected_e01: Optional[str] = None
    mount_dir: Optional[str] = None
    mounted_evidence: Optional[str] = None
    config_path: Optional[str] = None
    workflow_script: Optional[str] = None
    config_changed_in_memory: bool = False
    config_saved: bool = False
    config_backup_path: Optional[str] = None
    mount_reused: bool = False
    unmount_before_remount: bool = False
    cleanup_attempted: bool = False
    cleanup_successful: bool = False
    prior_mount_detected: bool = False
    prior_mount_source_hint: Optional[str] = None
    decisions: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)


# --------------------------------------------------------------------------- #
# UI helpers
# --------------------------------------------------------------------------- #
class UI:
    """Console interaction helpers with explicit, operator-friendly wording."""

    WIDTH = 78

    @staticmethod
    def rule(char: str = "=") -> str:
        return char * UI.WIDTH

    @staticmethod
    def header(title: str) -> None:
        print(f"\n{UI.rule()}\n{title}\n{UI.rule()}")

    @staticmethod
    def section(title: str) -> None:
        print(f"\n{title}\n{UI.rule('-')}")

    @staticmethod
    def info(message: str) -> None:
        print(f"[INFO] {message}")

    @staticmethod
    def warn(message: str) -> None:
        print(f"[WARN] {message}")

    @staticmethod
    def error(message: str) -> None:
        print(f"[ERROR] {message}")

    @staticmethod
    def ok(message: str) -> None:
        print(f"[OK] {message}")

    @staticmethod
    def explain(lines: List[str]) -> None:
        for line in lines:
            print(f"  {line}")

    @staticmethod
    def ask_text(prompt: str, default: Optional[str] = None, required: bool = False) -> str:
        while True:
            suffix = f" [{default}]" if default is not None else ""
            value = input(f"{prompt}{suffix}: ").strip()
            if value == "?":
                UI.warn("Help is not available for this prompt specifically. Please read the section text above.")
                continue
            if value:
                return value
            if default is not None:
                return default
            if not required:
                return ""
            UI.warn("A value is required for this step.")

    @staticmethod
    def ask_yes_no(prompt: str, default: bool = True) -> bool:
        hint = "Y/n" if default else "y/N"
        while True:
            value = input(f"{prompt} [{hint}]: ").strip().lower()
            if not value:
                return default
            if value in {"y", "yes"}:
                return True
            if value in {"n", "no"}:
                return False
            UI.warn("Please enter yes or no.")

    @staticmethod
    def ask_int(
        prompt: str,
        default: Optional[int] = None,
        minimum: Optional[int] = None,
        maximum: Optional[int] = None,
        help_lines: Optional[List[str]] = None,
    ) -> int:
        while True:
            suffix = f" [{default}]" if default is not None else ""
            raw = input(f"{prompt}{suffix}: ").strip()
            if raw == "?":
                if help_lines:
                    UI.explain(help_lines)
                else:
                    UI.warn("No additional help is defined for this field.")
                continue
            if not raw and default is not None:
                value = default
            else:
                try:
                    value = int(raw)
                except ValueError:
                    UI.warn("Please enter a valid integer.")
                    continue

            if minimum is not None and value < minimum:
                UI.warn(f"Value must be at least {minimum}.")
                continue
            if maximum is not None and value > maximum:
                UI.warn(f"Value must be at most {maximum}.")
                continue
            return value

    @staticmethod
    def ask_menu(title: str, options: List[str], default_index: int = 0) -> int:
        print(title)
        for index, option in enumerate(options, start=1):
            marker = " [default]" if index - 1 == default_index else ""
            print(f"  {index}. {option}{marker}")
        while True:
            raw = input(f"Select an option [default {default_index + 1}]: ").strip()
            if not raw:
                return default_index
            try:
                value = int(raw)
            except ValueError:
                UI.warn("Please enter a valid option number.")
                continue
            if 1 <= value <= len(options):
                return value - 1
            UI.warn("Selection out of range.")

    @staticmethod
    def pause() -> None:
        input("Press Enter to continue...")


# --------------------------------------------------------------------------- #
# Logging
# --------------------------------------------------------------------------- #
class SessionLogger:
    """Writes structured runner session data to a JSON log file."""

    def __init__(self, path: Path):
        self.path = path
        self.records: List[Dict[str, Any]] = []

    def log(self, level: str, message: str, **extra: Any) -> None:
        self.records.append(
            {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "level": level,
                "message": message,
                "extra": extra,
            }
        )

    def flush(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("w", encoding="utf-8") as handle:
            json.dump(self.records, handle, indent=2, ensure_ascii=True)
            handle.write("\n")


# --------------------------------------------------------------------------- #
# Environment checks
# --------------------------------------------------------------------------- #
class EnvChecks:
    """Environment and dependency validation."""

    REQUIRED_COMMANDS = ["ewfmount"]
    OPTIONAL_COMMANDS = ["mmls", "tsk_recover", "fsstat"]

    @staticmethod
    def require_posix_root() -> None:
        if os.name != "posix":
            UI.error("This runner is intended for Linux or another POSIX-like environment.")
            sys.exit(1)
        if os.geteuid() != 0:
            UI.error("This runner must be run with sudo/root because ewfmount usually requires elevated privileges.")
            UI.explain([
                "Example:",
                "sudo python3 psypherlabs_forensic_runner.py",
            ])
            sys.exit(1)

    @staticmethod
    def check_commands(logger: SessionLogger) -> None:
        missing_required = [cmd for cmd in EnvChecks.REQUIRED_COMMANDS if shutil.which(cmd) is None]
        if missing_required:
            logger.log("error", "Missing required commands", missing=missing_required)
            UI.error(f"Missing required command(s): {', '.join(missing_required)}")
            UI.explain([
                "Install EWF tools first.",
                "Example on Debian/Kali/Ubuntu:",
                "sudo apt update && sudo apt install ewf-tools",
            ])
            sys.exit(1)

        missing_optional = [cmd for cmd in EnvChecks.OPTIONAL_COMMANDS if shutil.which(cmd) is None]
        if missing_optional:
            logger.log("warning", "Missing optional forensic commands", missing=missing_optional)
            UI.warn(
                "Some forensic tool commands are not currently available: " + ", ".join(missing_optional)
            )
            UI.explain([
                "The runner itself can continue.",
                "However, forensic_platform.py may fail later if it requires these tools.",
                "Example install command:",
                "sudo apt update && sudo apt install sleuthkit",
            ])


# --------------------------------------------------------------------------- #
# Subprocess helpers
# --------------------------------------------------------------------------- #
class CommandRunner:
    """Consistent subprocess execution with detailed failure reporting."""

    @staticmethod
    def run(cmd: List[str], logger: SessionLogger, dry_run: bool = False) -> Tuple[int, str, str]:
        logger.log("command", "Executing command", command=cmd, dry_run=dry_run)
        if dry_run:
            return 0, "", ""

        proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=False)
        logger.log(
            "command_result",
            "Command finished",
            command=cmd,
            returncode=proc.returncode,
            stdout=proc.stdout,
            stderr=proc.stderr,
        )
        return proc.returncode, proc.stdout, proc.stderr


# --------------------------------------------------------------------------- #
# Mount management
# --------------------------------------------------------------------------- #
class MountManager:
    """Handles mount detection, mount actions, validation, and cleanup."""

    @staticmethod
    def ensure_dir(path: Path) -> None:
        path.mkdir(parents=True, exist_ok=True)

    @staticmethod
    def list_contents(path: Path) -> List[Path]:
        try:
            return sorted(path.iterdir(), key=lambda p: p.name)
        except FileNotFoundError:
            return []

    @staticmethod
    def show_contents(path: Path) -> None:
        UI.section(f"Contents of {path}")
        entries = MountManager.list_contents(path)
        if not entries:
            print("  <empty>")
            return
        for entry in entries:
            kind = "dir" if entry.is_dir() else "file"
            print(f"  - {entry.name} ({kind})")

    @staticmethod
    def detect_existing_ewf_file(mount_dir: Path) -> Optional[Path]:
        preferred = mount_dir / "ewf1"
        if preferred.exists():
            return preferred
        candidates = [entry for entry in MountManager.list_contents(mount_dir) if entry.is_file() and entry.name.startswith("ewf")]
        if len(candidates) == 1:
            return candidates[0]
        return None

    @staticmethod
    def is_mount_active_for_path(path: Path) -> bool:
        """Best-effort detection of an active mount for a path using /proc/mounts."""
        try:
            resolved = str(path.resolve())
            with open("/proc/mounts", "r", encoding="utf-8") as handle:
                mounts = handle.read().splitlines()
            return any(resolved == line.split()[1] for line in mounts if len(line.split()) >= 2)
        except Exception:
            return False

    @staticmethod
    def get_mounts_for_dir(path: Path) -> List[Dict[str, str]]:
        results: List[Dict[str, str]] = []
        try:
            resolved = str(path.resolve())
            with open("/proc/mounts", "r", encoding="utf-8") as handle:
                for line in handle:
                    parts = line.split()
                    if len(parts) < 3:
                        continue
                    device, mountpoint, fstype = parts[:3]
                    if mountpoint == resolved:
                        results.append({"device": device, "mountpoint": mountpoint, "fstype": fstype})
        except Exception:
            pass
        return results

    @staticmethod
    def write_mount_metadata(mount_dir: Path, e01_path: Path) -> Path:
        metadata_path = mount_dir / ".psypherlabs_mount_meta.json"
        metadata = {
            "selected_e01": str(e01_path.resolve()),
            "recorded_at": datetime.now(timezone.utc).isoformat(),
        }
        with metadata_path.open("w", encoding="utf-8") as handle:
            json.dump(metadata, handle, indent=2)
            handle.write("\n")
        return metadata_path

    @staticmethod
    def read_mount_metadata(mount_dir: Path) -> Optional[Dict[str, Any]]:
        metadata_path = mount_dir / ".psypherlabs_mount_meta.json"
        if not metadata_path.exists():
            return None
        try:
            with metadata_path.open("r", encoding="utf-8") as handle:
                return json.load(handle)
        except Exception:
            return None

    @staticmethod
    def validate_mounted_evidence(mount_dir: Path, before_size: Optional[int], logger: SessionLogger) -> Path:
        mounted = MountManager.detect_existing_ewf_file(mount_dir)
        if mounted is None:
            logger.log("error", "Mounted evidence file could not be detected", mount_dir=str(mount_dir))
            raise RuntimeError("Mounted evidence file could not be detected in the mount directory.")

        try:
            size = mounted.stat().st_size
        except OSError as exc:
            logger.log("error", "Unable to stat mounted evidence", path=str(mounted), error=str(exc))
            raise RuntimeError(f"Mounted evidence exists but could not be read: {mounted}") from exc

        if size <= 0:
            logger.log("error", "Mounted evidence has invalid size", path=str(mounted), size=size)
            raise RuntimeError(f"Mounted evidence appears invalid or empty: {mounted}")

        if before_size is not None and size == before_size:
            logger.log(
                "warning",
                "Mounted file size did not change after mount attempt",
                path=str(mounted),
                size=size,
            )

        logger.log("info", "Mounted evidence validated", path=str(mounted), size=size)
        return mounted

    @staticmethod
    def mount_e01(e01_path: Path, mount_dir: Path, logger: SessionLogger, dry_run: bool = False) -> None:
        cmd = ["ewfmount", str(e01_path), str(mount_dir)]
        UI.section("Mount Command")
        print("The runner is about to execute:")
        print(f"  {' '.join(cmd)}")
        rc, out, err = CommandRunner.run(cmd, logger=logger, dry_run=dry_run)
        if rc != 0:
            UI.error("ewfmount failed.")
            print(f"Exit code: {rc}")
            if out.strip():
                UI.section("ewfmount stdout")
                print(out.strip())
            if err.strip():
                UI.section("ewfmount stderr")
                print(err.strip())
            raise RuntimeError("Failed to mount the E01 evidence file.")
        if dry_run:
            UI.ok("Dry-run mode: mount command was not actually executed.")
        else:
            UI.ok("E01 image mount command completed successfully.")

    @staticmethod
    def unmount(mount_dir: Path, logger: SessionLogger, dry_run: bool = False) -> bool:
        commands: List[List[str]] = []
        for name in ["fusermount3", "fusermount", "umount"]:
            path = shutil.which(name)
            if path:
                if name.startswith("fuser"):
                    commands.append([path, "-u", str(mount_dir)])
                else:
                    commands.append([path, str(mount_dir)])

        if not commands:
            logger.log("warning", "No unmount utility found")
            UI.warn("No unmount utility was found (fusermount3, fusermount, or umount).")
            return False

        for cmd in commands:
            UI.info(f"Trying unmount command: {' '.join(cmd)}")
            rc, out, err = CommandRunner.run(cmd, logger=logger, dry_run=dry_run)
            if rc == 0:
                active = MountManager.is_mount_active_for_path(mount_dir)
                if dry_run or not active:
                    UI.ok(f"Unmount succeeded using: {' '.join(cmd)}")
                    return True
                UI.warn("Unmount command reported success, but the mount still appears active.")
            else:
                UI.warn(f"Unmount command failed: {' '.join(cmd)}")
                if out.strip():
                    print(out.strip())
                if err.strip():
                    print(err.strip())
        return False


# --------------------------------------------------------------------------- #
# Config editing and validation
# --------------------------------------------------------------------------- #
class ConfigEditor:
    """Loads, validates, edits, previews, and saves config.json."""

    REQUIRED_KEYS = {
        "case_name": str,
        "output_root": str,
        "image_path": str,
        "targets": list,
        "fallback_sector_offsets": list,
        "sector_size": int,
        "chunk_size": int,
        "carve_max_size": int,
        "ntfs_record_size": int,
        "carve_signatures": list,
    }

    def __init__(self, path: Path, logger: SessionLogger):
        self.path = path
        self.logger = logger
        self.original: Dict[str, Any] = {}
        self.data: Dict[str, Any] = {}

    def load(self) -> None:
        if not self.path.exists():
            raise FileNotFoundError(f"Config file not found: {self.path}")
        with self.path.open("r", encoding="utf-8") as handle:
            self.data = json.load(handle)
        self.validate_basic()
        self.validate_deep()
        self.original = json.loads(json.dumps(self.data))
        self.logger.log("info", "Config loaded", path=str(self.path))

    def validate_basic(self) -> None:
        missing = [key for key in self.REQUIRED_KEYS if key not in self.data]
        if missing:
            raise ValueError(f"Config file is missing required keys: {', '.join(missing)}")
        for key, expected_type in self.REQUIRED_KEYS.items():
            if not isinstance(self.data[key], expected_type):
                raise TypeError(
                    f"Config key '{key}' must be {expected_type.__name__}, "
                    f"but is {type(self.data[key]).__name__}."
                )

    def validate_deep(self) -> None:
        if not self.data["case_name"].strip():
            raise ValueError("Config case_name cannot be empty.")
        if not self.data["output_root"].strip():
            raise ValueError("Config output_root cannot be empty.")
        if not self.data["image_path"].strip():
            raise ValueError("Config image_path cannot be empty.")

        if not all(isinstance(item, str) and item.strip() for item in self.data["targets"]):
            raise ValueError("Config targets must be a list of non-empty strings.")

        offsets = self.data["fallback_sector_offsets"]
        if not all(isinstance(item, int) and item >= 0 for item in offsets):
            raise ValueError("fallback_sector_offsets must contain integers >= 0.")

        numeric_rules = {
            "sector_size": (1, None),
            "chunk_size": (1024, None),
            "carve_max_size": (1024, None),
            "ntfs_record_size": (128, None),
        }
        for key, (minimum, maximum) in numeric_rules.items():
            value = self.data[key]
            if not isinstance(value, int):
                raise ValueError(f"{key} must be an integer.")
            if minimum is not None and value < minimum:
                raise ValueError(f"{key} must be at least {minimum}.")
            if maximum is not None and value > maximum:
                raise ValueError(f"{key} must be at most {maximum}.")

        if self.data["sector_size"] not in {512, 4096}:
            self.logger.log("warning", "Uncommon sector_size configured", value=self.data["sector_size"])
        if self.data["ntfs_record_size"] not in {1024, 4096}:
            self.logger.log("warning", "Uncommon ntfs_record_size configured", value=self.data["ntfs_record_size"])

        signatures = self.data["carve_signatures"]
        if not signatures:
            raise ValueError("carve_signatures must contain at least one signature definition.")
        for index, sig in enumerate(signatures, start=1):
            if not isinstance(sig, dict):
                raise ValueError(f"carve_signatures entry #{index} must be an object.")
            for required in ["extension", "starts", "end"]:
                if required not in sig:
                    raise ValueError(f"carve_signatures entry #{index} is missing '{required}'.")
            if not isinstance(sig["extension"], str) or not sig["extension"].strip():
                raise ValueError(f"carve_signatures entry #{index} has an invalid extension.")
            if not isinstance(sig["starts"], list) or not sig["starts"]:
                raise ValueError(f"carve_signatures entry #{index} must contain one or more start signatures.")
            for start_sig in sig["starts"]:
                self._validate_hex(start_sig, f"carve_signatures entry #{index} start signature")
            self._validate_hex(sig["end"], f"carve_signatures entry #{index} end signature")

    @staticmethod
    def _validate_hex(value: str, label: str) -> None:
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"{label} must be a non-empty hex string.")
        clean = value.strip().lower()
        if len(clean) % 2 != 0:
            raise ValueError(f"{label} must have an even number of hex characters.")
        if re.fullmatch(r"[0-9a-f]+", clean) is None:
            raise ValueError(f"{label} contains invalid hex characters.")

    def has_changes(self) -> bool:
        return self.data != self.original

    def diff_lines(self) -> List[str]:
        lines: List[str] = []
        for key in sorted(set(self.original) | set(self.data)):
            if self.original.get(key) != self.data.get(key):
                lines.append(f"- {key}: {self.original.get(key)} -> {self.data.get(key)}")
        return lines

    def show_dashboard(self) -> None:
        UI.header("Configuration Dashboard")
        print(f"case_name              : {self.data['case_name']}")
        print(f"output_root            : {self.data['output_root']}")
        print(f"image_path             : {self.data['image_path']}")
        print(f"targets                : {len(self.data['targets'])} entries")
        print(f"fallback offsets       : {self.data['fallback_sector_offsets']}")
        print(f"sector_size            : {self.data['sector_size']} bytes")
        print(f"chunk_size             : {self.data['chunk_size']} bytes")
        print(f"carve_max_size         : {self.data['carve_max_size']} bytes")
        print(f"ntfs_record_size       : {self.data['ntfs_record_size']} bytes")
        print(f"carve_signatures       : {len(self.data['carve_signatures'])} rule(s)")
        if self.has_changes():
            UI.warn("Config has in-memory changes that have not yet been saved to disk.")
        else:
            UI.ok("Config is unchanged from the file currently on disk.")

    def show_grouped_help(self) -> None:
        UI.section("Config Grouping Guide")
        UI.explain([
            "Basic settings: case_name, output_root, image_path",
            "Investigation-specific: targets, carve_signatures, fallback_sector_offsets",
            "Performance tuning: chunk_size, carve_max_size",
            "Usually leave unchanged unless you know why: sector_size, ntfs_record_size",
        ])

    def show_raw_json(self) -> None:
        UI.section("Raw JSON Config")
        print(json.dumps(self.data, indent=2, ensure_ascii=True))

    def maybe_update_image_path(self, mounted_path: str) -> None:
        UI.section("Evidence Path Review")
        UI.explain([
            f"Mounted evidence detected at: {mounted_path}",
            f"Config currently points to : {self.data['image_path']}",
            "Recommended action: use the mounted evidence path unless you intentionally want a different source.",
        ])
        if self.data["image_path"] == mounted_path:
            UI.ok("Config image_path already matches the mounted evidence path.")
            return
        options = [
            "Keep the current config image_path unchanged",
            "Update config image_path to the mounted evidence path [recommended]",
        ]
        choice = UI.ask_menu("Choose how to handle image_path:", options, default_index=1)
        if choice == 1:
            self.data["image_path"] = mounted_path
            UI.ok("image_path updated in memory.")
        else:
            UI.warn("image_path was left unchanged.")

    def edit_basic_settings(self) -> None:
        UI.section("Edit Basic Settings")
        UI.explain([
            "These are the most common fields to change.",
            "case_name changes the case output folder name.",
            "output_root changes where results are written.",
            "Recommended: edit only if the defaults are not suitable for this run.",
        ])
        case_name = self._ask_text_with_help(
            prompt="Enter case_name",
            default=self.data["case_name"],
            help_lines=[
                "Purpose: names the investigation case and output folder.",
                "Recommended: use a short, descriptive, unique name.",
                "Risk if changed incorrectly: low.",
            ],
        )
        output_root = self._ask_text_with_help(
            prompt="Enter output_root",
            default=self.data["output_root"],
            help_lines=[
                "Purpose: parent directory where case results will be written.",
                "Recommended: choose a location with enough free space.",
                "Risk if changed incorrectly: moderate, because output may fail later.",
            ],
        )
        self.data["case_name"] = case_name
        self.data["output_root"] = output_root

    def edit_targets(self) -> None:
        UI.section("Edit Scan Targets")
        UI.explain([
            "Scan targets are strings searched in raw data using ASCII and UTF-16LE.",
            "Good targets include exact filenames, ADS names, MFT references, or other known strings.",
            "Recommended: keep targets specific to reduce noise in results.",
        ])
        while True:
            print("Current targets:")
            for idx, item in enumerate(self.data["targets"], start=1):
                print(f"  {idx}. {item}")
            choice = UI.ask_menu(
                "Target Editing Menu",
                [
                    "Return to config dashboard",
                    "Append one or more targets",
                    "Remove a target by number",
                    "Replace all targets",
                    "Deduplicate targets [recommended if duplicates may exist]",
                ],
                default_index=0,
            )
            if choice == 0:
                return
            if choice == 1:
                added = []
                print("Enter one target per line. Leave blank to finish.")
                while True:
                    value = input("target> ").strip()
                    if not value:
                        break
                    added.append(value)
                if not added:
                    UI.warn("No new targets entered. Existing targets were kept unchanged.")
                else:
                    self.data["targets"].extend(added)
                    UI.ok(f"Added {len(added)} target(s).")
            elif choice == 2:
                raw = input("Enter target number to remove: ").strip()
                try:
                    idx = int(raw)
                    removed = self.data["targets"].pop(idx - 1)
                    UI.ok(f"Removed target: {removed}")
                except Exception:
                    UI.warn("Invalid target number. No changes made.")
            elif choice == 3:
                print("Enter replacement targets one per line. Leave blank to finish.")
                new_targets: List[str] = []
                while True:
                    value = input("target> ").strip()
                    if not value:
                        break
                    new_targets.append(value)
                if not new_targets:
                    UI.warn("No replacement targets entered. Existing targets were kept unchanged.")
                else:
                    self.data["targets"] = new_targets
                    UI.ok("Target list replaced.")
            elif choice == 4:
                deduped = []
                seen = set()
                for item in self.data["targets"]:
                    if item not in seen:
                        deduped.append(item)
                        seen.add(item)
                removed_count = len(self.data["targets"]) - len(deduped)
                self.data["targets"] = deduped
                if removed_count == 0:
                    UI.info("No duplicate targets were found.")
                else:
                    UI.ok(f"Removed {removed_count} duplicate target(s).")

    def edit_advanced_scan_settings(self) -> None:
        UI.section("Edit Advanced Scan Settings")
        UI.explain([
            "These settings affect low-level scanning and carving behavior.",
            "Recommended: leave them unchanged unless you understand why a different value is needed.",
        ])
        self.data["fallback_sector_offsets"] = self._edit_offsets(self.data["fallback_sector_offsets"])
        self.data["sector_size"] = UI.ask_int(
            "sector_size (recommended: 512 for many images, 4096 for some advanced-format media)",
            default=self.data["sector_size"],
            minimum=1,
            help_lines=[
                "Purpose: used in sector calculations.",
                "Recommended: change only if you know the image uses a different logical sector size.",
                "Risk if changed incorrectly: high.",
                "Common values: 512 or 4096.",
            ],
        )
        self.data["chunk_size"] = UI.ask_int(
            "chunk_size (recommended: 8MB to 32MB depending on RAM)",
            default=self.data["chunk_size"],
            minimum=1024,
            help_lines=[
                "Purpose: size of each read during scanning and carving.",
                "Recommended: keep current value unless performance tuning is needed.",
                "Risk if changed incorrectly: low to moderate.",
                "Common values: 4194304, 8388608, 16777216.",
            ],
        )
        self.data["carve_max_size"] = UI.ask_int(
            "carve_max_size (recommended: increase only if expected files are large)",
            default=self.data["carve_max_size"],
            minimum=1024,
            help_lines=[
                "Purpose: limits the maximum carved file size.",
                "Recommended: increase if you expect larger files to be carved.",
                "Risk if changed incorrectly: low to moderate.",
            ],
        )
        self.data["ntfs_record_size"] = UI.ask_int(
            "ntfs_record_size (recommended: 1024 for many NTFS volumes)",
            default=self.data["ntfs_record_size"],
            minimum=128,
            help_lines=[
                "Purpose: controls NTFS record alignment for nearby metadata review.",
                "Recommended: leave unchanged unless you know the record size differs.",
                "Risk if changed incorrectly: high.",
                "Common value: 1024.",
            ],
        )

    def _edit_offsets(self, current: List[int]) -> List[int]:
        UI.section("Fallback Sector Offsets")
        UI.explain([
            "These offsets are tested only if normal partition discovery does not find a usable filesystem.",
            "Common values are 0 for a volume image and 2048 for a standard aligned partition.",
            "Recommended: leave unchanged unless you have evidence a different offset is needed.",
        ])
        print(f"Current offsets: {current}")
        choice = UI.ask_menu(
            "Choose how to handle fallback offsets:",
            [
                "Keep existing offsets unchanged [recommended]",
                "Replace the full offset list",
            ],
            default_index=0,
        )
        if choice == 0:
            return current
        print("Enter one integer offset per line. Leave blank to finish.")
        new_offsets: List[int] = []
        while True:
            raw = input("offset> ").strip()
            if not raw:
                break
            try:
                value = int(raw)
                if value < 0:
                    UI.warn("Offsets must be >= 0. Entry skipped.")
                    continue
                new_offsets.append(value)
            except ValueError:
                UI.warn(f"Invalid integer skipped: {raw}")
        if not new_offsets:
            UI.warn("No new offsets entered. Existing offsets were kept unchanged.")
            return current
        return new_offsets

    def edit_carve_signatures(self) -> None:
        UI.section("Edit Carving Rules (File Signature Rules)")
        UI.explain([
            "These rules tell the carver how to find file boundaries in raw data.",
            "Recommended: leave unchanged unless you are intentionally adding or changing file types.",
            "Incorrect hex signatures can produce false positives or invalid carved files.",
        ])
        while True:
            print("Current carve signatures:")
            for idx, sig in enumerate(self.data["carve_signatures"], start=1):
                print(f"  {idx}. extension={sig['extension']}, starts={sig['starts']}, end={sig['end']}")
            choice = UI.ask_menu(
                "Carve Signature Menu",
                [
                    "Return to config dashboard",
                    "Replace all carve signatures",
                    "Remove a carve signature by number",
                    "Show full raw JSON for carve signatures",
                ],
                default_index=0,
            )
            if choice == 0:
                return
            if choice == 1:
                replacements = self._collect_signatures()
                if not replacements:
                    UI.warn("No new carve signatures entered. Existing signatures were kept unchanged.")
                else:
                    self.data["carve_signatures"] = replacements
                    UI.ok("Carve signatures replaced.")
            elif choice == 2:
                raw = input("Enter carve signature number to remove: ").strip()
                try:
                    idx = int(raw)
                    removed = self.data["carve_signatures"].pop(idx - 1)
                    UI.ok(f"Removed carve signature for extension: {removed['extension']}")
                    if not self.data["carve_signatures"]:
                        UI.warn("No carve signatures remain. At least one is normally recommended.")
                except Exception:
                    UI.warn("Invalid carve signature number. No changes made.")
            elif choice == 3:
                print(json.dumps(self.data["carve_signatures"], indent=2, ensure_ascii=True))

    def _collect_signatures(self) -> List[Dict[str, Any]]:
        print("Enter signature definitions. Leave extension blank to finish.")
        new_signatures: List[Dict[str, Any]] = []
        while True:
            extension = input("extension> ").strip().lower()
            if not extension:
                break

            print("Enter one or more hex start signatures. Leave blank when done.")
            starts: List[str] = []
            while True:
                start_sig = input("start> ").strip().lower()
                if not start_sig:
                    break
                try:
                    self._validate_hex(start_sig, "start signature")
                except ValueError as exc:
                    UI.warn(str(exc))
                    continue
                starts.append(start_sig)

            if not starts:
                UI.warn("At least one valid start signature is required. Entry skipped.")
                continue

            end_sig = input("end> ").strip().lower()
            try:
                self._validate_hex(end_sig, "end signature")
            except ValueError as exc:
                UI.warn(str(exc))
                continue

            preview = {"extension": extension, "starts": starts, "end": end_sig}
            UI.info(f"Preview: {preview}")
            if UI.ask_yes_no("Accept this carve signature?", default=True):
                new_signatures.append(preview)
        return new_signatures

    def _ask_text_with_help(self, prompt: str, default: str, help_lines: List[str]) -> str:
        while True:
            value = input(f"{prompt} [{default}] (type ? for help): ").strip()
            if value == "?":
                UI.explain(help_lines)
                continue
            if not value:
                return default
            return value

    def restore_original(self) -> None:
        self.data = json.loads(json.dumps(self.original))
        UI.ok("Config restored to the original state loaded from disk.")

    def save_with_backup(self) -> Tuple[Path, Path]:
        backup_path = self.path.with_suffix(self.path.suffix + ".bak")
        shutil.copy2(self.path, backup_path)
        with self.path.open("w", encoding="utf-8") as handle:
            json.dump(self.data, handle, indent=2, ensure_ascii=True)
            handle.write("\n")
        self.original = json.loads(json.dumps(self.data))
        return self.path, backup_path


# --------------------------------------------------------------------------- #
# Runner
# --------------------------------------------------------------------------- #
class Runner:
    """Main orchestration for the PsypherLabs forensic runner."""

    def __init__(self) -> None:
        self.session = SessionState()
        self.logger = SessionLogger(Path.cwd() / "runner_session.log")

    def run(self) -> None:
        show_banner()
        UI.header("PsypherLabs Forensic Workflow Runner")
        UI.explain([
            "This tool helps you mount a forensic E01 image, review your config, and run forensic_platform.py safely.",
            "Recommended for most users: use Quick Guided Run, keep advanced scan settings unchanged, and edit only case_name, output_root, or targets if needed.",
        ])

        EnvChecks.require_posix_root()
        EnvChecks.check_commands(self.logger)

        mode_index = UI.ask_menu(
            "Choose a workflow mode:",
            [
                "Quick Guided Run [recommended]",
                "Advanced Review and Editing",
                "Dry Run Preview (show what would happen without executing commands)",
                "Exit",
            ],
            default_index=0,
        )
        if mode_index == 3:
            UI.info("Exiting without changes.")
            return
        if mode_index == 2:
            self.session.mode = "dry_run"
            self.session.dry_run = True
        elif mode_index == 1:
            self.session.mode = "advanced"
        else:
            self.session.mode = "quick"

        self.logger.log("info", "Runner mode selected", mode=self.session.mode, dry_run=self.session.dry_run)

        mount_action = self._choose_mount_workflow_mode()
        if mount_action == "exit":
            return
        if mount_action != "skip_mount":
            e01_path = self._prompt_e01_path()
            self.session.selected_e01 = str(e01_path)
            mount_dir = self._prompt_mount_dir()
            self.session.mount_dir = str(mount_dir)
            mounted = self._handle_mount_flow(e01_path, mount_dir)
            self.session.mounted_evidence = str(mounted)
        else:
            mount_dir = self._prompt_mount_dir()
            self.session.mount_dir = str(mount_dir)
            mounted = MountManager.detect_existing_ewf_file(mount_dir)
            if mounted is None:
                raise RuntimeError("Skip-mount was selected, but no mounted evidence file could be detected.")
            self.session.mount_mode = "reuse_existing"
            self.session.mount_reused = True
            self.session.mounted_evidence = str(mounted)
            UI.ok(f"Using existing mounted evidence: {mounted}")

        if self._handle_mount_only_option():
            self._write_session_log()
            return

        config_path = self._prompt_config_path()
        self.session.config_path = str(config_path)
        editor = ConfigEditor(config_path, self.logger)
        editor.load()

        if self.session.mounted_evidence:
            editor.maybe_update_image_path(self.session.mounted_evidence)

        editor.show_grouped_help()
        editor.show_dashboard()

        if self.session.mode == "quick":
            self._quick_config_flow(editor)
        else:
            self._advanced_config_dashboard(editor)

        self.session.config_changed_in_memory = editor.has_changes()
        self._save_or_discard_config(editor)

        workflow_script = self._prompt_workflow_script_path()
        self._validate_workflow_script(workflow_script)
        self.session.workflow_script = str(workflow_script)

        self._validate_output_location(editor.data["output_root"])
        self._prelaunch_checklist(editor)

        if not self.session.dry_run:
            if not UI.ask_yes_no("Launch the forensic workflow now?", default=True):
                UI.warn("Workflow launch cancelled by user.")
                self.session.decisions.append("Workflow launch cancelled by user")
                self._cleanup_prompt()
                self._write_session_log()
                return
        else:
            UI.ok("Dry-run mode: workflow will not actually be launched.")

        self._run_workflow(workflow_script, config_path)
        self._cleanup_prompt()
        self._write_session_log()

    def _choose_mount_workflow_mode(self) -> str:
        UI.section("Mount Workflow Selection")
        UI.explain([
            "Choose how you want to handle the evidence mount step.",
            "Recommended for most users: mount the selected E01 now.",
        ])
        choice = UI.ask_menu(
            "Mount options:",
            [
                "Mount the selected E01 now [recommended]",
                "Skip mounting and use an already mounted evidence file",
                "Mount only, then stop so I can inspect manually",
                "Exit",
            ],
            default_index=0,
        )
        if choice == 0:
            self.session.mount_mode = "mount_new"
            self.session.mount_action_description = "Selected E01 will be mounted now"
            return "mount_new"
        if choice == 1:
            self.session.mount_mode = "skip_mount"
            self.session.mount_action_description = "Existing mounted evidence will be reused"
            return "skip_mount"
        if choice == 2:
            self.session.mount_mode = "mount_only"
            self.session.mount_action_description = "Selected E01 will be mounted, then the runner will stop"
            return "mount_new"
        return "exit"

    def _handle_mount_only_option(self) -> bool:
        if self.session.mount_mode == "mount_only":
            UI.section("Mount-Only Result")
            UI.ok("The evidence mount step completed. The runner will stop here as requested.")
            UI.explain([
                f"Mounted evidence path: {self.session.mounted_evidence}",
                "You can inspect the mount manually and run the workflow later.",
            ])
            self.session.decisions.append("Runner stopped after mount-only mode")
            self._cleanup_prompt()
            return True
        return False

    def _prompt_e01_path(self) -> Path:
        UI.section("Step 1: Evidence File Selection")
        UI.explain([
            "Provide the path to the .E01 evidence file you want to use.",
            "Example: Project_08-1_Partition_Recovery.E01",
            "Type a full or relative path.",
        ])
        while True:
            raw = UI.ask_text("Enter the E01 evidence file path", required=True)
            path = Path(raw).expanduser().resolve()
            if not path.exists():
                UI.error(f"File does not exist: {path}")
                continue
            if not path.is_file():
                UI.error(f"Path is not a file: {path}")
                continue
            self._validate_e01_file(path)
            UI.ok(f"Evidence file selected: {path}")
            return path

    def _validate_e01_file(self, path: Path) -> None:
        suffix = path.suffix.lower()
        if suffix != ".e01":
            UI.warn("The selected file does not end in .E01. Continuing because some evidence files may be named differently.")
            self.session.warnings.append("Selected evidence file does not end in .E01")
        try:
            size = path.stat().st_size
            if size < 1024 * 1024:
                UI.warn("The selected evidence file is unusually small. Confirm that this is the correct source.")
                self.session.warnings.append("Evidence file size is suspiciously small")
        except OSError:
            UI.warn("Unable to read the evidence file size.")

        if re.search(r"\.E0[2-9]$", path.name, flags=re.IGNORECASE):
            UI.warn("You selected a split evidence segment that is not .E01. Confirm this is intentional.")
        sibling_segments = sorted(path.parent.glob(path.stem[:-1] + "*.E0*")) if path.suffix.lower().startswith(".e0") and len(path.stem) > 0 else []
        if sibling_segments:
            self.logger.log("info", "Evidence split series detected", files=[str(p) for p in sibling_segments])

    def _prompt_mount_dir(self) -> Path:
        UI.section("Step 2: Mount Directory Selection")
        UI.explain([
            "The mounted evidence file will appear in this directory, usually as a file named ewf1.",
            "Recommended for most users: keep the default /mnt/ewf.",
        ])
        raw = UI.ask_text("Enter the mount directory", default="/mnt/ewf", required=True)
        path = Path(raw).expanduser().resolve()
        UI.ok(f"Mount directory selected: {path}")
        return path

    def _handle_mount_flow(self, e01_path: Path, mount_dir: Path) -> Path:
        MountManager.ensure_dir(mount_dir)
        UI.section("Step 3: Mount State Review")
        UI.ok(f"Mount directory exists: {mount_dir}")
        before_file = MountManager.detect_existing_ewf_file(mount_dir)
        before_size = None
        if before_file is not None:
            try:
                before_size = before_file.stat().st_size
            except OSError:
                before_size = None

        existing_mounts = MountManager.get_mounts_for_dir(mount_dir)
        metadata = MountManager.read_mount_metadata(mount_dir)

        if before_file is not None or MountManager.list_contents(mount_dir):
            self.session.prior_mount_detected = True
            MountManager.show_contents(mount_dir)
            if existing_mounts:
                UI.warn("An active mount appears to already exist at this mount directory.")
                for item in existing_mounts:
                    print(f"  Active mount: device={item['device']} fstype={item['fstype']} mountpoint={item['mountpoint']}")
            elif before_file is not None:
                UI.warn("A file named ewf1 already exists here, which often indicates a prior EWF mount or leftover mount content.")
            else:
                UI.warn("The mount directory contains files, but no obvious ewf1 mount file was detected.")

            if metadata and metadata.get("selected_e01"):
                self.session.prior_mount_source_hint = str(metadata["selected_e01"])
                UI.info(f"Recorded prior mount source hint: {metadata['selected_e01']}")
                if str(e01_path.resolve()) != str(metadata["selected_e01"]):
                    UI.warn("The previously recorded mounted source differs from the E01 you selected now.")
                    self.session.warnings.append("Existing mount appears to come from a different source than the selected E01")

            UI.explain([
                "This usually means one of these:",
                "- a previous E01 is still mounted here",
                "- a prior session did not clean up correctly",
                "- unrelated files exist in the mount directory",
                "Recommended action: unmount any old mount and remount the E01 you selected, unless you are certain the existing mount is the one you want.",
            ])

            choice = UI.ask_menu(
                "Choose how to proceed:",
                [
                    "Reuse the existing mounted evidence",
                    "Unmount the existing mount and remount the E01 you selected [recommended]",
                    "Abort so I can inspect manually",
                ],
                default_index=1,
            )
            if choice == 0:
                mounted = MountManager.detect_existing_ewf_file(mount_dir)
                if mounted is None:
                    raise RuntimeError("Reuse was selected, but no mounted evidence file could be detected.")
                self.session.mount_mode = "reuse_existing"
                self.session.mount_action_description = "Existing mounted evidence reused"
                self.session.mount_reused = True
                self.session.decisions.append("Existing mount reused")
                return mounted
            if choice == 2:
                raise RuntimeError("Aborted so the operator can inspect the mount directory manually.")

            self.session.unmount_before_remount = True
            self.session.mount_action_description = "Existing mount unmounted, then selected E01 remounted"
            self.session.decisions.append("Requested unmount before remount")
            if not MountManager.unmount(mount_dir, logger=self.logger, dry_run=self.session.dry_run):
                raise RuntimeError("Unable to verify cleanup of the existing mount before remounting.")
            if not self.session.dry_run and MountManager.is_mount_active_for_path(mount_dir):
                raise RuntimeError("Mount directory still appears active after unmount attempt.")

        UI.section("Step 4: Evidence Mounting")
        UI.explain([
            "The selected E01 will now be mounted with ewfmount.",
            "Recommended: continue unless you want to inspect the mount directory manually first.",
        ])
        if not UI.ask_yes_no("Proceed with mounting the selected E01 now?", default=True):
            raise RuntimeError("Mounting cancelled by user.")

        MountManager.mount_e01(e01_path, mount_dir, logger=self.logger, dry_run=self.session.dry_run)
        mounted = MountManager.validate_mounted_evidence(mount_dir, before_size=before_size, logger=self.logger)
        if not self.session.dry_run:
            MountManager.write_mount_metadata(mount_dir, e01_path)
        UI.ok(f"Mounted evidence detected: {mounted}")
        try:
            UI.info(f"Mounted evidence size: {mounted.stat().st_size} bytes")
        except OSError:
            UI.warn("Unable to read mounted evidence size.")
        return mounted

    def _prompt_config_path(self) -> Path:
        UI.section("Step 5: Config File Selection")
        UI.explain([
            "Select the config.json file that forensic_platform.py should use.",
            "If you save changes, this runner will create a .bak backup before overwriting the file.",
        ])
        while True:
            raw = UI.ask_text("Enter the path to config.json", default="config.json", required=True)
            path = Path(raw).expanduser().resolve()
            if not path.exists():
                UI.error(f"Config file does not exist: {path}")
                continue
            if not path.is_file():
                UI.error(f"Config path is not a file: {path}")
                continue
            UI.ok(f"Config file selected: {path}")
            return path

    def _quick_config_flow(self, editor: ConfigEditor) -> None:
        UI.section("Quick Guided Config Review")
        UI.explain([
            "Quick mode is intended for most users.",
            "Recommended: edit only basic settings or scan targets if needed, and leave advanced fields unchanged.",
        ])
        choice = UI.ask_menu(
            "Choose a config action:",
            [
                "Use config as-is and continue [recommended if current values are correct]",
                "Edit basic settings only",
                "Edit basic settings and scan targets",
                "Open the advanced config dashboard",
                "Show raw JSON config",
            ],
            default_index=0,
        )
        if choice == 1:
            editor.edit_basic_settings()
        elif choice == 2:
            editor.edit_basic_settings()
            editor.edit_targets()
        elif choice == 3:
            self._advanced_config_dashboard(editor)
        elif choice == 4:
            editor.show_raw_json()
            UI.pause()

    def _advanced_config_dashboard(self, editor: ConfigEditor) -> None:
        while True:
            editor.show_dashboard()
            choice = UI.ask_menu(
                "Configuration Dashboard Menu",
                [
                    "Finish config review and continue",
                    "Edit basic settings",
                    "Edit scan targets",
                    "Edit advanced scan settings",
                    "Edit carve signatures",
                    "Show raw JSON config",
                    "Show pending config changes",
                    "Restore original config from disk",
                ],
                default_index=0,
            )
            if choice == 0:
                return
            if choice == 1:
                editor.edit_basic_settings()
            elif choice == 2:
                editor.edit_targets()
            elif choice == 3:
                editor.edit_advanced_scan_settings()
            elif choice == 4:
                editor.edit_carve_signatures()
            elif choice == 5:
                editor.show_raw_json()
                UI.pause()
            elif choice == 6:
                UI.section("Pending Config Changes")
                lines = editor.diff_lines()
                if not lines:
                    UI.info("No config changes are currently pending.")
                else:
                    for line in lines:
                        print(line)
                UI.pause()
            elif choice == 7:
                editor.restore_original()
                UI.pause()

    def _save_or_discard_config(self, editor: ConfigEditor) -> None:
        UI.header("Config Save Review")
        if not editor.has_changes():
            UI.ok("Config remains unchanged from the file on disk.")
            self.session.decisions.append("Config unchanged")
            return

        UI.warn("Config has in-memory changes that have not yet been saved.")
        UI.section("Pending Config Changes")
        for line in editor.diff_lines():
            print(line)
        UI.explain([
            "Recommended action: save the updated config if these changes are correct.",
            "Saving will overwrite config.json after creating a .bak backup.",
            "Discarding will keep the original file unchanged.",
        ])
        choice = UI.ask_menu(
            "Choose how to handle config changes:",
            [
                "Save changes and continue [recommended if the changes are correct]",
                "Discard in-memory changes and continue with the original config",
                "Return to config dashboard to review changes again",
            ],
            default_index=0,
        )
        if choice == 2:
            if self.session.mode == "advanced":
                self._advanced_config_dashboard(editor)
            else:
                self._quick_config_flow(editor)
            self._save_or_discard_config(editor)
            return
        if choice == 1:
            editor.restore_original()
            self.session.config_changed_in_memory = False
            self.session.decisions.append("Config changes discarded")
            UI.warn("In-memory config changes were discarded.")
            return

        saved_path, backup_path = editor.save_with_backup()
        self.session.config_saved = True
        self.session.config_backup_path = str(backup_path)
        self.session.decisions.append("Config changes saved")
        UI.ok(f"Config saved: {saved_path}")
        UI.ok(f"Backup created: {backup_path}")

    def _prompt_workflow_script_path(self) -> Path:
        UI.section("Step 6: Workflow Script Selection")
        UI.explain([
            "Select the forensic workflow script to launch.",
            "In most cases this is forensic_platform.py in the current working directory.",
        ])
        while True:
            raw = UI.ask_text("Enter the path to forensic_platform.py", default="forensic_platform.py", required=True)
            path = Path(raw).expanduser().resolve()
            if not path.exists():
                UI.error(f"Workflow script does not exist: {path}")
                continue
            if not path.is_file():
                UI.error(f"Workflow script path is not a file: {path}")
                continue
            UI.ok(f"Workflow script selected: {path}")
            return path

    def _validate_workflow_script(self, path: Path) -> None:
        if not os.access(path, os.R_OK):
            raise RuntimeError(f"Workflow script is not readable: {path}")
        if path.stat().st_size == 0:
            raise RuntimeError(f"Workflow script is empty: {path}")
        if path.suffix.lower() != ".py":
            UI.warn("The selected workflow file does not end in .py. Continuing because the file may still be a valid Python script.")
        try:
            with path.open("r", encoding="utf-8", errors="replace") as handle:
                preview = handle.read(2048)
            if "argparse" not in preview and "python" not in preview.lower() and "def main" not in preview:
                UI.warn("The selected file does not strongly resemble a typical Python CLI script. Confirm this is the correct workflow file.")
        except Exception:
            UI.warn("Unable to inspect the workflow script contents for a sanity check.")

    def _validate_output_location(self, output_root: str) -> None:
        UI.section("Output Location Validation")
        path = Path(output_root).expanduser().resolve()
        parent = path.parent if path.parent != Path("") else Path.cwd()
        if not parent.exists():
            UI.warn(f"Output parent directory does not currently exist: {parent}")
        elif not os.access(parent, os.W_OK):
            UI.warn(f"Output parent directory may not be writable: {parent}")
        try:
            usage = shutil.disk_usage(parent if parent.exists() else Path.cwd())
            free_gb = usage.free / (1024 ** 3)
            UI.info(f"Approximate free disk space near output location: {free_gb:.2f} GB")
            if free_gb < 5:
                UI.warn("Free disk space is low. Recovered files and carved artifacts may require substantial storage.")
        except Exception:
            UI.warn("Unable to determine free disk space for the output location.")

    def _prelaunch_checklist(self, editor: ConfigEditor) -> None:
        UI.header("Final Pre-Launch Checklist")
        UI.explain([
            "Review the details below before launching the forensic workflow.",
            "Recommended: verify the evidence path, mount handling choice, and whether the config is saved as intended.",
        ])
        print(f"Selected E01            : {self.session.selected_e01 or '<not specified>'}")
        print(f"Mount directory         : {self.session.mount_dir or '<not specified>'}")
        print(f"Mounted evidence        : {self.session.mounted_evidence or '<not specified>'}")
        print(f"Mount handling          : {self.session.mount_action_description}")
        print(f"Config file             : {self.session.config_path or '<not specified>'}")
        print(f"Workflow script         : {self.session.workflow_script or '<not specified>'}")
        print(f"Config changed in memory: {'yes' if self.session.config_changed_in_memory else 'no'}")
        print(f"Config saved            : {'yes' if self.session.config_saved else 'no'}")
        print(f"Backup created          : {self.session.config_backup_path or 'no backup created this session'}")
        print(f"Runner mode             : {self.session.mode}")
        print(f"Dry run                 : {'yes' if self.session.dry_run else 'no'}")
        print(f"Output root             : {editor.data['output_root']}")
        if self.session.warnings:
            UI.section("Session Warnings")
            for warning in self.session.warnings:
                print(f"- {warning}")

    def _run_workflow(self, workflow_script: Path, config_path: Path) -> None:
        UI.header("Launching Forensic Workflow")
        cmd = [sys.executable, str(workflow_script), "-c", str(config_path)]
        print("Command to be executed:")
        print(f"  {' '.join(cmd)}")
        if self.session.dry_run:
            UI.ok("Dry-run mode: workflow command was not executed.")
            self.session.decisions.append("Dry-run completed without launching workflow")
            return
        rc, out, err = CommandRunner.run(cmd, logger=self.logger, dry_run=False)
        if out.strip():
            print(out, end="" if out.endswith("\n") else "\n")
        if rc != 0:
            if err.strip():
                print(err, end="" if err.endswith("\n") else "\n")
            raise RuntimeError(f"forensic_platform.py exited with code {rc}")
        if err.strip():
            print(err, end="" if err.endswith("\n") else "\n")
        UI.ok("Forensic workflow completed successfully.")
        self.session.decisions.append("Workflow completed successfully")

    def _cleanup_prompt(self) -> None:
        if not self.session.mount_dir:
            return
        UI.section("Post-Run Mount Cleanup")
        UI.explain([
            "The mounted evidence may remain active after the runner finishes.",
            "Recommended: unmount it now unless you intentionally want to keep it mounted for manual inspection.",
        ])
        choice = UI.ask_menu(
            "Choose a cleanup action:",
            [
                "Unmount the evidence now [recommended]",
                "Leave the mount in place for manual inspection",
            ],
            default_index=0,
        )
        if choice == 1:
            self.session.cleanup_attempted = False
            self.session.cleanup_successful = False
            self.session.decisions.append("Mount left in place")
            UI.warn(f"Mount left in place at: {self.session.mount_dir}")
            return

        self.session.cleanup_attempted = True
        success = MountManager.unmount(Path(self.session.mount_dir), logger=self.logger, dry_run=self.session.dry_run)
        self.session.cleanup_successful = success
        if success:
            self.session.decisions.append("Mount cleanup succeeded")
        else:
            self.session.decisions.append("Mount cleanup failed or could not be verified")
            UI.warn("Cleanup did not fully succeed or could not be verified. Inspect the mount manually if needed.")

    def _write_session_log(self) -> None:
        self.logger.log(
            "summary",
            "Runner session summary",
            mode=self.session.mode,
            dry_run=self.session.dry_run,
            selected_e01=self.session.selected_e01,
            mount_dir=self.session.mount_dir,
            mounted_evidence=self.session.mounted_evidence,
            mount_mode=self.session.mount_mode,
            mount_action_description=self.session.mount_action_description,
            mount_reused=self.session.mount_reused,
            unmount_before_remount=self.session.unmount_before_remount,
            prior_mount_detected=self.session.prior_mount_detected,
            prior_mount_source_hint=self.session.prior_mount_source_hint,
            config_path=self.session.config_path,
            workflow_script=self.session.workflow_script,
            config_changed_in_memory=self.session.config_changed_in_memory,
            config_saved=self.session.config_saved,
            config_backup_path=self.session.config_backup_path,
            cleanup_attempted=self.session.cleanup_attempted,
            cleanup_successful=self.session.cleanup_successful,
            decisions=self.session.decisions,
            warnings=self.session.warnings,
        )
        self.logger.flush()
        UI.info(f"Session log written to: {self.logger.path}")


def main() -> None:
    try:
        Runner().run()
    except KeyboardInterrupt:
        print("\n[WARN] Operation cancelled by user.")
        sys.exit(130)
    except Exception as exc:
        print(f"\n[ERROR] Fatal error: {exc}")
        sys.exit(1)


if __name__ == "__main__":
    main()

