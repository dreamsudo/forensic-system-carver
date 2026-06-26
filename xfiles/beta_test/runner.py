#!/usr/bin/env python3
"""
interactive_forensic_runner_detailed.py

Purpose
-------
This script is an interactive launcher for a forensic workflow built around:
- mounting an Expert Witness Format image (.E01) with ewfmount
- reviewing and optionally updating config.json
- launching forensic_platform.py with the selected configuration

Design goals
------------
- explain every major choice clearly to the user
- preserve all capabilities of the earlier runner
- make risky actions explicit before they happen
- help the user make informed decisions during configuration review
- fail early with useful, specific error messages

Typical usage
-------------
    sudo python3 interactive_forensic_runner_detailed.py

Why sudo/root is required
-------------------------
Mounting EWF evidence with ewfmount normally requires elevated privileges.
This runner checks for that up front and exits early with guidance if needed.

What this runner does
---------------------
1. Verifies required tooling is present.
2. Prompts for the E01 evidence file path.
3. Prompts for a mount directory and creates it if needed.
4. Warns if the mount directory is not empty.
5. Runs ewfmount.
6. Detects the mounted evidence path (usually /mnt/ewf/ewf1).
7. Loads config.json and validates required keys.
8. Displays current config values in a readable format.
9. Lets the user review and optionally update settings.
10. Optionally saves changes to config.json after creating a backup.
11. Prompts for forensic_platform.py and runs it.
12. Optionally unmounts the evidence afterward.

Important safety note
---------------------
This script updates config.json only if the user explicitly agrees.
If the user declines to save, all in-memory edits are discarded.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


class UI:
    """User-facing console helpers with explicit wording and guardrails."""

    @staticmethod
    def rule(char: str = "=", width: int = 78) -> str:
        return char * width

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
    def success(message: str) -> None:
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
    ) -> int:
        while True:
            suffix = f" [{default}]" if default is not None else ""
            raw = input(f"{prompt}{suffix}: ").strip()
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
    def ask_menu(prompt: str, options: List[str], default_index: int = 0) -> int:
        print(prompt)
        for index, option in enumerate(options, start=1):
            default_marker = " (default)" if index - 1 == default_index else ""
            print(f"  {index}. {option}{default_marker}")
        while True:
            raw = input(f"Select an option [default {default_index + 1}]: ").strip()
            if not raw:
                return default_index
            try:
                value = int(raw)
            except ValueError:
                UI.warn("Please enter the number of the option you want.")
                continue
            if 1 <= value <= len(options):
                return value - 1
            UI.warn("Selection out of range.")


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
            UI.error("This runner must be run with sudo/root because ewfmount typically requires it.")
            UI.explain([
                "Example:",
                "sudo python3 interactive_forensic_runner_detailed.py",
            ])
            sys.exit(1)

    @staticmethod
    def check_commands() -> None:
        missing_required = [cmd for cmd in EnvChecks.REQUIRED_COMMANDS if shutil.which(cmd) is None]
        if missing_required:
            UI.error(f"Missing required command(s): {', '.join(missing_required)}")
            UI.explain([
                "Install EWF tools first.",
                "Example on Debian/Kali/Ubuntu:",
                "sudo apt update && sudo apt install ewf-tools",
            ])
            sys.exit(1)

        missing_optional = [cmd for cmd in EnvChecks.OPTIONAL_COMMANDS if shutil.which(cmd) is None]
        if missing_optional:
            UI.warn(
                "Some forensic tool commands are not currently available: "
                + ", ".join(missing_optional)
            )
            UI.explain([
                "The runner itself can still continue.",
                "However, forensic_platform.py may fail later if it requires those tools.",
                "Example install command:",
                "sudo apt update && sudo apt install sleuthkit",
            ])


class MountManager:
    """Handles E01 mounting and unmounting."""

    @staticmethod
    def ensure_dir(path: Path) -> None:
        path.mkdir(parents=True, exist_ok=True)

    @staticmethod
    def is_mount_dir_nonempty(path: Path) -> bool:
        try:
            next(path.iterdir())
            return True
        except StopIteration:
            return False

    @staticmethod
    def show_dir_contents(path: Path) -> None:
        UI.section(f"Contents of {path}")
        entries = sorted(path.iterdir(), key=lambda p: p.name)
        if not entries:
            print("  <empty>")
            return
        for entry in entries:
            kind = "dir" if entry.is_dir() else "file"
            print(f"  - {entry.name} ({kind})")

    @staticmethod
    def mount_e01(e01_path: Path, mount_dir: Path) -> None:
        cmd = ["ewfmount", str(e01_path), str(mount_dir)]
        UI.section("Mount Command")
        print("The runner is about to execute:")
        print(f"  {' '.join(cmd)}")
        proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=False)
        if proc.returncode != 0:
            UI.error("ewfmount failed.")
            if proc.stdout.strip():
                UI.section("ewfmount stdout")
                print(proc.stdout.strip())
            if proc.stderr.strip():
                UI.section("ewfmount stderr")
                print(proc.stderr.strip())
            sys.exit(proc.returncode)
        UI.success("E01 image mounted successfully.")

    @staticmethod
    def detect_mounted_evidence(mount_dir: Path) -> Optional[Path]:
        preferred = mount_dir / "ewf1"
        if preferred.exists():
            return preferred

        candidates = sorted(item for item in mount_dir.iterdir() if item.is_file())
        if len(candidates) == 1:
            return candidates[0]
        return None

    @staticmethod
    def unmount(mount_dir: Path) -> bool:
        fusermount = shutil.which("fusermount") or shutil.which("fusermount3")
        umount = shutil.which("umount")

        commands: List[List[str]] = []
        if fusermount:
            commands.append([fusermount, "-u", str(mount_dir)])
        if umount:
            commands.append([umount, str(mount_dir)])

        if not commands:
            UI.warn("No unmount command was found (fusermount/fusermount3/umount).")
            return False

        for cmd in commands:
            proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=False)
            if proc.returncode == 0:
                UI.success(f"Unmounted evidence using: {' '.join(cmd)}")
                return True

        UI.warn(f"Unable to unmount {mount_dir} automatically.")
        UI.explain([
            "You may need to unmount it manually.",
            f"Suggested command: umount {mount_dir}",
        ])
        return False


class ConfigEditor:
    """Loads, validates, explains, edits, and saves config.json."""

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

    def __init__(self, path: Path):
        self.path = path
        self.data: Dict[str, Any] = {}

    def load(self) -> None:
        if not self.path.exists():
            raise FileNotFoundError(f"Config file not found: {self.path}")
        with self.path.open("r", encoding="utf-8") as handle:
            self.data = json.load(handle)
        self.validate()

    def validate(self) -> None:
        missing = [key for key in self.REQUIRED_KEYS if key not in self.data]
        if missing:
            raise ValueError(f"Config file is missing required keys: {', '.join(missing)}")
        for key, expected_type in self.REQUIRED_KEYS.items():
            if not isinstance(self.data[key], expected_type):
                raise TypeError(
                    f"Config key '{key}' must be {expected_type.__name__}, "
                    f"but is {type(self.data[key]).__name__}."
                )

    def display_readable(self) -> None:
        UI.header("Current Configuration Review")
        print(f"case_name              : {self.data['case_name']}")
        print(f"output_root            : {self.data['output_root']}")
        print(f"image_path             : {self.data['image_path']}")
        print(f"targets                : {len(self.data['targets'])} item(s)")
        for item in self.data["targets"]:
            print(f"  - {item}")
        print(f"fallback_sector_offsets: {self.data['fallback_sector_offsets']}")
        print(f"sector_size            : {self.data['sector_size']} bytes")
        print(f"chunk_size             : {self.data['chunk_size']} bytes")
        print(f"carve_max_size         : {self.data['carve_max_size']} bytes")
        print(f"ntfs_record_size       : {self.data['ntfs_record_size']} bytes")
        print("carve_signatures       :")
        for signature in self.data["carve_signatures"]:
            print(f"  - extension: {signature.get('extension', '')}")
            print(f"    starts   : {signature.get('starts', [])}")
            print(f"    end      : {signature.get('end', '')}")

    def maybe_update_image_path(self, mounted_path: str) -> bool:
        UI.section("Evidence Path Review")
        UI.explain([
            f"Mounted evidence detected at: {mounted_path}",
            f"Config currently points to : {self.data['image_path']}",
            "The forensic workflow reads from config.image_path.",
            "If this value is wrong, the workflow may fail or analyze the wrong source.",
        ])
        if self.data["image_path"] == mounted_path:
            UI.success("Config image_path already matches the mounted evidence path.")
            return False

        if UI.ask_yes_no("Update config.image_path to the detected mounted evidence path?", default=True):
            self.data["image_path"] = mounted_path
            UI.success("image_path updated in memory.")
            return True
        UI.warn("image_path was left unchanged.")
        return False

    def interactive_review(self) -> bool:
        changed = False

        UI.header("Interactive Configuration Review")
        UI.explain([
            "You can keep the current settings, or modify them before running the workflow.",
            "Only save changes if you are confident they reflect the correct evidence and scan strategy.",
            "For each section, choose whether to review it in detail.",
        ])

        if UI.ask_yes_no("Review case identity and output location settings?", default=False):
            changed = self._edit_case_settings() or changed

        if UI.ask_yes_no("Review target strings used for raw scanning?", default=False):
            changed = self._edit_targets() or changed

        if UI.ask_yes_no("Review partition fallback offsets?", default=False):
            changed = self._edit_offsets() or changed

        if UI.ask_yes_no("Review low-level scan and carving sizes?", default=False):
            changed = self._edit_sizes() or changed

        if UI.ask_yes_no("Review carve signatures (file carving rules)?", default=False):
            changed = self._edit_signatures() or changed

        return changed

    def _edit_case_settings(self) -> bool:
        changed = False
        UI.section("Case Identity and Output Settings")
        UI.explain([
            "case_name affects the output folder name.",
            "output_root is the parent directory where case results will be written.",
            "Choose a location with enough free disk space.",
        ])
        new_case_name = UI.ask_text("Enter case_name", default=self.data["case_name"], required=True)
        new_output_root = UI.ask_text("Enter output_root", default=self.data["output_root"], required=True)
        if new_case_name != self.data["case_name"]:
            self.data["case_name"] = new_case_name
            changed = True
        if new_output_root != self.data["output_root"]:
            self.data["output_root"] = new_output_root
            changed = True
        return changed

    def _edit_targets(self) -> bool:
        changed = False
        UI.section("Target String Settings")
        UI.explain([
            "Targets are searched in raw bytes using ASCII and UTF-16LE encodings.",
            "Good targets include exact filenames, ADS names, MFT references, or other known strings.",
            "Too many vague targets may increase noise in results.",
        ])
        options = [
            "Keep current target list unchanged",
            "Replace the full target list",
            "Append new targets to the existing list",
        ]
        choice = UI.ask_menu("How would you like to handle the target list?", options, default_index=0)
        if choice == 0:
            return False

        if choice == 1:
            new_targets: List[str] = []
            print("Enter one target per line. Submit an empty line when finished.")
            while True:
                value = input("target> ").strip()
                if not value:
                    break
                new_targets.append(value)
            if new_targets and new_targets != self.data["targets"]:
                self.data["targets"] = new_targets
                changed = True
            return changed

        updated = list(self.data["targets"])
        print("Enter additional targets one per line. Submit an empty line when finished.")
        while True:
            value = input("target> ").strip()
            if not value:
                break
            updated.append(value)
        if updated != self.data["targets"]:
            self.data["targets"] = updated
            changed = True
        return changed

    def _edit_offsets(self) -> bool:
        changed = False
        UI.section("Fallback Partition Offsets")
        UI.explain([
            "These offsets are tested only if normal partition discovery does not find a usable filesystem.",
            "Common values are 0 for a volume image and 2048 for a standard aligned partition.",
            "Do not add random values unless you have evidence they are relevant.",
        ])
        print(f"Current offsets: {self.data['fallback_sector_offsets']}")
        if not UI.ask_yes_no("Replace the offset list?", default=False):
            return False
        print("Enter one integer sector offset per line. Submit an empty line when finished.")
        new_offsets: List[int] = []
        while True:
            raw = input("offset> ").strip()
            if not raw:
                break
            try:
                new_offsets.append(int(raw))
            except ValueError:
                UI.warn(f"Skipped invalid integer: {raw}")
        if new_offsets and new_offsets != self.data["fallback_sector_offsets"]:
            self.data["fallback_sector_offsets"] = new_offsets
            changed = True
        return changed

    def _edit_sizes(self) -> bool:
        changed = False
        UI.section("Scan and Carving Size Settings")
        UI.explain([
            "sector_size is usually 512 or 4096 bytes.",
            "chunk_size controls how much data is read per scan iteration.",
            "carve_max_size limits the maximum carved file size.",
            "ntfs_record_size is usually 1024 bytes for many NTFS volumes.",
        ])
        UI.explain([
            "Larger chunk_size may improve throughput but uses more memory.",
            "If carve_max_size is too small, large files may be missed or truncated.",
            "Changing sector_size incorrectly can distort offset interpretation.",
        ])

        sector_size = UI.ask_int("sector_size (bytes)", default=self.data["sector_size"], minimum=1)
        chunk_size = UI.ask_int("chunk_size (bytes)", default=self.data["chunk_size"], minimum=1024)
        carve_max_size = UI.ask_int(
            "carve_max_size (bytes)",
            default=self.data["carve_max_size"],
            minimum=1024,
        )
        ntfs_record_size = UI.ask_int(
            "ntfs_record_size (bytes)",
            default=self.data["ntfs_record_size"],
            minimum=128,
        )

        if sector_size != self.data["sector_size"]:
            self.data["sector_size"] = sector_size
            changed = True
        if chunk_size != self.data["chunk_size"]:
            self.data["chunk_size"] = chunk_size
            changed = True
        if carve_max_size != self.data["carve_max_size"]:
            self.data["carve_max_size"] = carve_max_size
            changed = True
        if ntfs_record_size != self.data["ntfs_record_size"]:
            self.data["ntfs_record_size"] = ntfs_record_size
            changed = True
        return changed

    def _edit_signatures(self) -> bool:
        changed = False
        UI.section("Carve Signature Settings")
        UI.explain([
            "Carve signatures tell the raw carver how to detect file boundaries.",
            "Each entry needs an output extension, one or more hex start signatures, and a hex end signature.",
            "Incorrect signatures can create false positives or broken carved files.",
        ])
        print("Current carve signatures:")
        print(json.dumps(self.data["carve_signatures"], indent=2))
        if not UI.ask_yes_no("Replace the full carve signature list?", default=False):
            return False

        new_signatures: List[Dict[str, Any]] = []
        print("Enter signature definitions. Leave extension blank to finish.")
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
                starts.append(start_sig)

            if not starts:
                UI.warn("At least one start signature is required. Skipping this entry.")
                continue

            end_sig = input("end> ").strip().lower()
            if not end_sig:
                UI.warn("An end signature is required. Skipping this entry.")
                continue

            new_signatures.append({
                "extension": extension,
                "starts": starts,
                "end": end_sig,
            })

        if new_signatures and new_signatures != self.data["carve_signatures"]:
            self.data["carve_signatures"] = new_signatures
            changed = True
        return changed

    def save_with_backup(self) -> Tuple[Path, Path]:
        backup_path = self.path.with_suffix(self.path.suffix + ".bak")
        shutil.copy2(self.path, backup_path)
        with self.path.open("w", encoding="utf-8") as handle:
            json.dump(self.data, handle, indent=2, ensure_ascii=True)
            handle.write("\n")
        return self.path, backup_path


class Runner:
    """Coordinates the full interactive process."""

    def run(self) -> None:
        UI.header("Interactive Forensic Workflow Runner")
        UI.explain([
            "This runner will mount an E01 file, review your configuration, and then launch forensic_platform.py.",
            "You will have chances to confirm decisions before changes are written or the workflow is launched.",
        ])

        EnvChecks.require_posix_root()
        EnvChecks.check_commands()

        e01_path = self._prompt_e01_path()
        mount_dir = self._prompt_mount_dir()

        self._prepare_mount_dir(mount_dir)
        self._mount_and_detect(e01_path, mount_dir)
        mounted_evidence = MountManager.detect_mounted_evidence(mount_dir)
        if mounted_evidence is None:
            UI.error("The mount completed, but the runner could not identify the mounted evidence file.")
            UI.explain([
                f"Inspect the mount directory manually: {mount_dir}",
                "A common expected file name is 'ewf1'.",
            ])
            sys.exit(1)

        UI.success(f"Mounted evidence detected: {mounted_evidence}")
        try:
            size = mounted_evidence.stat().st_size
            UI.info(f"Mounted evidence size: {size} bytes")
        except OSError:
            UI.warn("Unable to read mounted evidence size.")

        MountManager.show_dir_contents(mount_dir)

        config_path = self._prompt_config_path()
        config = ConfigEditor(config_path)
        config.load()
        config.display_readable()

        changed = False
        changed = config.maybe_update_image_path(str(mounted_evidence)) or changed
        changed = config.interactive_review() or changed

        UI.header("Configuration Summary Before Launch")
        config.display_readable()

        if changed:
            UI.section("Save Decision")
            UI.explain([
                "You changed one or more configuration values in memory.",
                "Saving will overwrite config.json after creating a .bak backup.",
                "Declining will discard your changes and keep the original file unchanged.",
            ])
            if UI.ask_yes_no("Save the updated config.json now?", default=True):
                saved_path, backup_path = config.save_with_backup()
                UI.success(f"Config saved: {saved_path}")
                UI.success(f"Backup created: {backup_path}")
            else:
                config.load()
                UI.warn("In-memory changes were discarded. The original config file remains in use.")

        workflow_script = self._prompt_workflow_script_path()
        self._validate_workflow_script(workflow_script)

        UI.header("Execution Confirmation")
        UI.explain([
            "The runner is ready to launch forensic_platform.py using the current config.json.",
            "This may take significant time depending on evidence size, filesystem complexity, and carving volume.",
            "Recovered files and carved artifacts may consume substantial disk space.",
        ])
        print(f"Workflow script : {workflow_script}")
        print(f"Config file     : {config_path}")
        print(f"Mounted evidence: {mounted_evidence}")

        if not UI.ask_yes_no("Launch the forensic workflow now?", default=True):
            UI.warn("Workflow launch cancelled by user.")
            self._post_run_unmount_prompt(mount_dir)
            return

        self._run_workflow(workflow_script, config_path)
        self._post_run_unmount_prompt(mount_dir)

    def _prompt_e01_path(self) -> Path:
        UI.section("Step 1: Evidence File Selection")
        UI.explain([
            "Provide the path to the .E01 evidence file you want to mount.",
            "You can enter a relative path if you are already in the correct directory.",
            "Example: Project_08-1_Partition_Recovery.E01",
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
            if path.suffix.lower() != ".e01":
                UI.warn("The selected file does not end in .E01. Continuing anyway because some evidence may be named differently.")
            UI.success(f"Evidence file selected: {path}")
            return path

    def _prompt_mount_dir(self) -> Path:
        UI.section("Step 2: Mount Directory Selection")
        UI.explain([
            "The E01 will be mounted into this directory using ewfmount.",
            "A common choice is /mnt/ewf.",
            "After mounting, a file such as /mnt/ewf/ewf1 is usually created.",
        ])
        raw = UI.ask_text("Enter the mount directory", default="/mnt/ewf", required=True)
        path = Path(raw).expanduser().resolve()
        UI.success(f"Mount directory selected: {path}")
        return path

    def _prepare_mount_dir(self, mount_dir: Path) -> None:
        UI.section("Step 3: Mount Directory Preparation")
        MountManager.ensure_dir(mount_dir)
        UI.success(f"Mount directory exists: {mount_dir}")

        if MountManager.is_mount_dir_nonempty(mount_dir):
            UI.warn("The mount directory is not empty.")
            UI.explain([
                "This can mean a previous mount is still present, or unrelated files are in the directory.",
                "Mounting into a non-empty directory can be confusing and may cause the wrong file to be selected.",
            ])
            MountManager.show_dir_contents(mount_dir)
            if not UI.ask_yes_no("Continue using this non-empty mount directory?", default=False):
                UI.error("Aborting so you can inspect or clear the mount directory first.")
                sys.exit(1)

    def _mount_and_detect(self, e01_path: Path, mount_dir: Path) -> None:
        UI.section("Step 4: Evidence Mounting")
        UI.explain([
            "The runner will now mount the E01 using ewfmount.",
            "This does not yet start forensic_platform.py.",
            "It only exposes the raw evidence stream for later analysis.",
        ])
        if not UI.ask_yes_no("Proceed with mounting the E01 now?", default=True):
            UI.error("Mounting cancelled by user.")
            sys.exit(1)
        MountManager.mount_e01(e01_path, mount_dir)

    def _prompt_config_path(self) -> Path:
        UI.section("Step 5: Config File Selection")
        UI.explain([
            "Provide the JSON config file that forensic_platform.py should use.",
            "The runner can update this file if you choose to save changes.",
            "A .bak backup will be created before any overwrite.",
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
            UI.success(f"Config file selected: {path}")
            return path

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
            UI.success(f"Workflow script selected: {path}")
            return path

    @staticmethod
    def _validate_workflow_script(path: Path) -> None:
        if path.suffix.lower() != ".py":
            UI.warn("Selected workflow file does not end in .py. Continuing anyway.")

    @staticmethod
    def _run_workflow(script_path: Path, config_path: Path) -> None:
        UI.header("Launching Forensic Workflow")
        cmd = [sys.executable, str(script_path), "-c", str(config_path)]
        print("Command to be executed:")
        print(f"  {' '.join(cmd)}")
        print()
        proc = subprocess.run(cmd, check=False)
        if proc.returncode != 0:
            UI.error(f"forensic_platform.py exited with code {proc.returncode}")
            sys.exit(proc.returncode)
        UI.success("Forensic workflow completed successfully.")

    @staticmethod
    def _post_run_unmount_prompt(mount_dir: Path) -> None:
        UI.section("Post-Run Mount Cleanup")
        UI.explain([
            "The mounted evidence directory may remain active after the workflow finishes.",
            "Unmounting it now reduces confusion and frees the mount point for future use.",
        ])
        if UI.ask_yes_no("Attempt to unmount the evidence now?", default=True):
            MountManager.unmount(mount_dir)
        else:
            UI.warn(f"Mount left in place at: {mount_dir}")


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

