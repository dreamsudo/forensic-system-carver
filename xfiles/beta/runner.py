#!/usr/bin/env python3
"""
interactive_forensic_runner.py

Interactive launcher for the forensic workflow.

What it does:
1. Prompts for the E01 evidence file path.
2. Prompts for the mount directory.
3. Creates the mount directory if needed.
4. Mounts the E01 using ewfmount.
5. Detects the mounted raw evidence path (usually /mnt/ewf/ewf1).
6. Loads and displays the JSON config file.
7. Lets the user confirm or edit important config values.
8. Optionally updates image_path to the mounted ewf1 path.
9. Saves a backup of the original config if changes are made.
10. Runs forensic_platform.py with the selected config.

Usage:
    sudo python3 interactive_forensic_runner.py

Notes:
- Must typically be run as root because ewfmount requires elevated privileges.
- Assumes forensic_platform.py and config.json are local files unless alternate paths are supplied.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


class Console:
    """Simple console helpers for consistent interactive prompts."""

    @staticmethod
    def print_header(title: str) -> None:
        line = "=" * 72
        print(f"\n{line}\n{title}\n{line}")

    @staticmethod
    def prompt_text(prompt: str, default: Optional[str] = None, required: bool = False) -> str:
        while True:
            suffix = f" [{default}]" if default else ""
            value = input(f"{prompt}{suffix}: ").strip()
            if value:
                return value
            if default is not None:
                return default
            if not required:
                return ""
            print("A value is required.")

    @staticmethod
    def prompt_int(prompt: str, default: Optional[int] = None, minimum: Optional[int] = None) -> int:
        while True:
            raw = input(f"{prompt}{f' [{default}]' if default is not None else ''}: ").strip()
            if not raw and default is not None:
                value = default
            else:
                try:
                    value = int(raw)
                except ValueError:
                    print("Enter a valid integer.")
                    continue

            if minimum is not None and value < minimum:
                print(f"Value must be at least {minimum}.")
                continue
            return value

    @staticmethod
    def prompt_yes_no(prompt: str, default: bool = True) -> bool:
        hint = "Y/n" if default else "y/N"
        while True:
            raw = input(f"{prompt} [{hint}]: ").strip().lower()
            if not raw:
                return default
            if raw in {"y", "yes"}:
                return True
            if raw in {"n", "no"}:
                return False
            print("Enter yes or no.")

    @staticmethod
    def prompt_list(prompt: str, current: List[str]) -> List[str]:
        print(f"{prompt}")
        print("Current values:")
        if current:
            for index, item in enumerate(current, start=1):
                print(f"  {index}. {item}")
        else:
            print("  <empty>")

        print("\nChoose input mode:")
        print("  1. Keep current list")
        print("  2. Replace list entirely")
        print("  3. Append additional items")
        while True:
            choice = input("Select 1, 2, or 3 [1]: ").strip() or "1"
            if choice in {"1", "2", "3"}:
                break
            print("Invalid selection.")

        if choice == "1":
            return current

        if choice == "2":
            print("Enter one item per line. Submit an empty line to finish.")
            new_items: List[str] = []
            while True:
                item = input("> ").strip()
                if not item:
                    break
                new_items.append(item)
            return new_items

        print("Enter items to append. Submit an empty line to finish.")
        appended = list(current)
        while True:
            item = input("> ").strip()
            if not item:
                break
            appended.append(item)
        return appended


class ConfigManager:
    """Loads, validates, displays, edits, and saves JSON config data."""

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

    def __init__(self, config_path: Path):
        self.config_path = config_path
        self.data: Dict[str, Any] = {}

    def load(self) -> None:
        if not self.config_path.exists():
            raise FileNotFoundError(f"Config file not found: {self.config_path}")

        with self.config_path.open("r", encoding="utf-8") as handle:
            self.data = json.load(handle)

        self._validate_minimum_structure()

    def _validate_minimum_structure(self) -> None:
        missing = [key for key in self.REQUIRED_KEYS if key not in self.data]
        if missing:
            raise ValueError(f"Config file is missing required keys: {', '.join(missing)}")

        for key, expected_type in self.REQUIRED_KEYS.items():
            if not isinstance(self.data[key], expected_type):
                raise TypeError(
                    f"Config key '{key}' must be of type {expected_type.__name__}, "
                    f"got {type(self.data[key]).__name__}"
                )

    def display(self) -> None:
        Console.print_header("Current Configuration")
        print(json.dumps(self.data, indent=2))

    def interactive_edit(self, mounted_image_path: Optional[str]) -> bool:
        """
        Returns True if any changes were made.
        """
        changed = False

        Console.print_header("Configuration Review")

        if mounted_image_path:
            print(f"Detected mounted evidence path: {mounted_image_path}")
            if self.data.get("image_path") != mounted_image_path:
                if Console.prompt_yes_no(
                    f"Update config.image_path from '{self.data.get('image_path')}' to '{mounted_image_path}'?",
                    default=True,
                ):
                    self.data["image_path"] = mounted_image_path
                    changed = True

        if Console.prompt_yes_no("Edit general case settings?", default=False):
            new_case_name = Console.prompt_text("case_name", default=self.data["case_name"], required=True)
            new_output_root = Console.prompt_text("output_root", default=self.data["output_root"], required=True)

            if new_case_name != self.data["case_name"]:
                self.data["case_name"] = new_case_name
                changed = True

            if new_output_root != self.data["output_root"]:
                self.data["output_root"] = new_output_root
                changed = True

        if Console.prompt_yes_no("Edit evidence and scan settings?", default=False):
            new_sector_size = Console.prompt_int("sector_size", default=self.data["sector_size"], minimum=1)
            new_chunk_size = Console.prompt_int("chunk_size", default=self.data["chunk_size"], minimum=1024)
            new_carve_max_size = Console.prompt_int(
                "carve_max_size",
                default=self.data["carve_max_size"],
                minimum=1024,
            )
            new_ntfs_record_size = Console.prompt_int(
                "ntfs_record_size",
                default=self.data["ntfs_record_size"],
                minimum=128,
            )

            if new_sector_size != self.data["sector_size"]:
                self.data["sector_size"] = new_sector_size
                changed = True
            if new_chunk_size != self.data["chunk_size"]:
                self.data["chunk_size"] = new_chunk_size
                changed = True
            if new_carve_max_size != self.data["carve_max_size"]:
                self.data["carve_max_size"] = new_carve_max_size
                changed = True
            if new_ntfs_record_size != self.data["ntfs_record_size"]:
                self.data["ntfs_record_size"] = new_ntfs_record_size
                changed = True

        if Console.prompt_yes_no("Edit target strings?", default=False):
            new_targets = Console.prompt_list("Manage target strings used in raw scanning.", self.data["targets"])
            if new_targets != self.data["targets"]:
                self.data["targets"] = new_targets
                changed = True

        if Console.prompt_yes_no("Edit fallback sector offsets?", default=False):
            current_offsets = self.data["fallback_sector_offsets"]
            print(f"Current offsets: {current_offsets}")
            print("Enter integer offsets one per line. Submit an empty line to finish.")
            print("Leave the first entry blank to keep the current list.")
            new_offsets: List[int] = []
            first = input("> ").strip()
            if first:
                try:
                    new_offsets.append(int(first))
                except ValueError:
                    print("Invalid integer. Keeping current offsets.")
                    new_offsets = current_offsets
                else:
                    while True:
                        raw = input("> ").strip()
                        if not raw:
                            break
                        try:
                            new_offsets.append(int(raw))
                        except ValueError:
                            print(f"Skipping invalid integer: {raw}")
            else:
                new_offsets = current_offsets

            if new_offsets != current_offsets:
                self.data["fallback_sector_offsets"] = new_offsets
                changed = True

        if Console.prompt_yes_no("Edit carve signatures?", default=False):
            changed = self._edit_carve_signatures() or changed

        return changed

    def _edit_carve_signatures(self) -> bool:
        current = self.data["carve_signatures"]
        print("Current carve signatures:")
        print(json.dumps(current, indent=2))

        if not Console.prompt_yes_no("Replace the full carve_signatures list?", default=False):
            return False

        signatures: List[Dict[str, Any]] = []
        print(
            "\nEnter carve signatures one at a time.\n"
            "Each signature requires:\n"
            "- extension\n"
            "- one or more hex start signatures\n"
            "- one hex end signature\n"
            "Submit an empty extension to finish."
        )

        while True:
            extension = input("extension: ").strip()
            if not extension:
                break

            starts: List[str] = []
            print("Enter hex start signatures, one per line. Empty line to finish.")
            while True:
                start_sig = input("start: ").strip().lower()
                if not start_sig:
                    break
                starts.append(start_sig)

            if not starts:
                print("At least one start signature is required. Skipping this entry.")
                continue

            end_sig = input("end: ").strip().lower()
            if not end_sig:
                print("An end signature is required. Skipping this entry.")
                continue

            signatures.append(
                {
                    "extension": extension,
                    "starts": starts,
                    "end": end_sig,
                }
            )

        if not signatures:
            print("No replacement signatures entered. Keeping existing configuration.")
            return False

        self.data["carve_signatures"] = signatures
        return True

    def save_with_backup(self) -> Tuple[Path, Path]:
        backup_path = self.config_path.with_suffix(self.config_path.suffix + ".bak")
        shutil.copy2(self.config_path, backup_path)

        with self.config_path.open("w", encoding="utf-8") as handle:
            json.dump(self.data, handle, indent=2, ensure_ascii=True)
            handle.write("\n")

        return self.config_path, backup_path


class MountManager:
    """Handles E01 mounting through ewfmount."""

    @staticmethod
    def require_root() -> None:
        if os.name != "posix":
            print("This runner is intended for Linux/Unix environments.")
            sys.exit(1)

        if os.geteuid() != 0:
            print("This runner must be run with sudo/root because ewfmount typically requires it.")
            print("Example:")
            print("  sudo python3 interactive_forensic_runner.py")
            sys.exit(1)

    @staticmethod
    def validate_ewfmount_available() -> None:
        if shutil.which("ewfmount") is None:
            print("Required command not found: ewfmount")
            print("Install libewf tools before running this script.")
            sys.exit(1)

    @staticmethod
    def ensure_mount_dir(mount_dir: Path) -> None:
        mount_dir.mkdir(parents=True, exist_ok=True)

    @staticmethod
    def mount_e01(e01_path: Path, mount_dir: Path) -> None:
        cmd = ["ewfmount", str(e01_path), str(mount_dir)]
        print(f"Running: {' '.join(cmd)}")
        proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=False)

        if proc.returncode != 0:
            print("ewfmount failed.")
            if proc.stdout.strip():
                print("STDOUT:")
                print(proc.stdout.strip())
            if proc.stderr.strip():
                print("STDERR:")
                print(proc.stderr.strip())
            sys.exit(proc.returncode)

    @staticmethod
    def detect_mounted_image_path(mount_dir: Path) -> Optional[Path]:
        expected = mount_dir / "ewf1"
        if expected.exists():
            return expected

        candidates = sorted(item for item in mount_dir.iterdir() if item.is_file() or item.is_block_device())
        if len(candidates) == 1:
            return candidates[0]

        return None


class Runner:
    """Coordinates mounting, config review, and workflow execution."""

    def __init__(self) -> None:
        self.script_dir = Path.cwd()

    def run(self) -> None:
        Console.print_header("Interactive Forensic Workflow Runner")

        MountManager.require_root()
        MountManager.validate_ewfmount_available()

        e01_path = self._prompt_evidence_path()
        mount_dir = self._prompt_mount_dir()

        MountManager.ensure_mount_dir(mount_dir)
        MountManager.mount_e01(e01_path, mount_dir)

        mounted_image_path = MountManager.detect_mounted_image_path(mount_dir)
        if mounted_image_path is None:
            print(f"Mount completed, but no mounted evidence file was detected in: {mount_dir}")
            print("Check the directory manually. Expected something like 'ewf1'.")
            sys.exit(1)

        print(f"Mounted evidence path detected: {mounted_image_path}")

        config_path = self._prompt_config_path()
        manager = ConfigManager(config_path)
        manager.load()
        manager.display()

        changed = manager.interactive_edit(str(mounted_image_path))
        if changed:
            if Console.prompt_yes_no("Save updated config.json with a backup of the old file?", default=True):
                saved_path, backup_path = manager.save_with_backup()
                print(f"Config saved:  {saved_path}")
                print(f"Backup saved:  {backup_path}")
            else:
                print("Config changes were discarded.")
                manager.load()

        manager.display()

        platform_script = self._prompt_platform_script_path()
        self._validate_platform_script(platform_script)

        if not Console.prompt_yes_no("Run forensic_platform.py now?", default=True):
            print("Cancelled before execution.")
            return

        self._run_platform(platform_script, config_path)

    def _prompt_evidence_path(self) -> Path:
        while True:
            raw = Console.prompt_text("Enter the path to the E01 evidence file", required=True)
            path = Path(raw).expanduser().resolve()
            if not path.exists():
                print(f"File does not exist: {path}")
                continue
            if not path.is_file():
                print(f"Not a file: {path}")
                continue
            return path

    def _prompt_mount_dir(self) -> Path:
        default = "/mnt/ewf"
        raw = Console.prompt_text("Enter the mount directory", default=default, required=True)
        return Path(raw).expanduser().resolve()

    def _prompt_config_path(self) -> Path:
        while True:
            raw = Console.prompt_text("Enter the path to config.json", default="config.json", required=True)
            path = Path(raw).expanduser().resolve()
            if not path.exists():
                print(f"Config file does not exist: {path}")
                continue
            if not path.is_file():
                print(f"Config path is not a file: {path}")
                continue
            return path

    def _prompt_platform_script_path(self) -> Path:
        while True:
            raw = Console.prompt_text(
                "Enter the path to forensic_platform.py",
                default="forensic_platform.py",
                required=True,
            )
            path = Path(raw).expanduser().resolve()
            if not path.exists():
                print(f"Script does not exist: {path}")
                continue
            if not path.is_file():
                print(f"Script path is not a file: {path}")
                continue
            return path

    @staticmethod
    def _validate_platform_script(script_path: Path) -> None:
        if script_path.suffix.lower() != ".py":
            print(f"Warning: selected workflow file does not end in .py: {script_path}")

    @staticmethod
    def _run_platform(platform_script: Path, config_path: Path) -> None:
        cmd = [sys.executable, str(platform_script), "-c", str(config_path)]
        Console.print_header("Launching Forensic Platform")
        print("Command:")
        print("  " + " ".join(cmd))
        print()

        proc = subprocess.run(cmd, check=False)
        if proc.returncode != 0:
            print(f"\nWorkflow exited with code: {proc.returncode}")
            sys.exit(proc.returncode)

        print("\nWorkflow completed successfully.")


def main() -> None:
    try:
        Runner().run()
    except KeyboardInterrupt:
        print("\nOperation cancelled by user.")
        sys.exit(130)
    except Exception as exc:
        print(f"\nFatal error: {exc}")
        sys.exit(1)


if __name__ == "__main__":
    main()
