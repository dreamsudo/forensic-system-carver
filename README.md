# Forensic Platform — User Manual

A command-line digital-forensics pipeline for extracting and correlating artifacts from a
disk image: it hashes the evidence, sweeps it for target strings, recovers files with The
Sleuth Kit, carves files by signature, parses NTFS metadata, and ranks carved images
against recovered ones — all into a single auditable case directory.

> **A note on names in this manual.** Every concrete name in the examples — case names,
> target strings, the example image filename, output folders, mount points — is a sample.
> You choose your own case names, targets, paths, and outputs. The program attaches no
> special meaning to any example string. The only fixed names are the structural ones the
> code itself defines (output subdirectory names, report filenames, the timestamp format,
> and the external tool names); these are called out in
> [§10](#10-fixed-names-and-values).

---

## Table of contents

1. [Architecture overview](#1-architecture-overview)
2. [Installation & requirements](#2-installation--requirements)
3. [Quick start](#3-quick-start)
4. [Configuration reference](#4-configuration-reference)
5. [Running, resuming & the guided launcher](#5-running-resuming--the-guided-launcher)
6. [Component reference](#6-component-reference)
7. [Output reference](#7-output-reference)
8. [Reviewing results](#8-reviewing-results)
9. [Troubleshooting](#9-troubleshooting)
10. [Fixed names and values](#10-fixed-names-and-values)
11. [Security & handling guidance](#11-security--handling-guidance)
12. [Limitations & extension points](#12-limitations--extension-points)

---

## 1. Architecture overview

The platform runs as a six-phase pipeline driven by a single configuration file. Each phase
writes its findings into a timestamped case directory, with a JSON state file for
resumability and an append-only JSONL audit log for defensibility.

```
 evidence image (raw byte stream)
        │
        ▼
 [0] Environment validation   → confirm Sleuth Kit tools are on PATH
 [1] Hashing                  → MD5 + SHA-256 of the image
 [2] Raw scan                 → find target strings (ASCII + UTF-16LE) → ctx/
 [3] Filesystem scrape        → mmls → tsk_recover -e → ext/
 [4] Carving                  → signature carve + validate → carve/
 [5] NTFS MFT review          → parse FILE records near hits → meta/
 [6] Profile · rank · report  → ahash/EXIF match carved vs recovered → rpt/
```

You supply an image path and the strings you expect to find. The pipeline hashes the image,
sweeps it for those strings (saving the surrounding bytes), enumerates partitions and
bulk-recovers files with The Sleuth Kit, independently carves files by magic-number
signatures, parses NTFS metadata records near the string hits, then perceptually profiles
the carved images and scores them against the recovered images to surface likely matches.

**Two ways to run it.** The packaged `forensic-platform` command is the primary,
resumable, fully-audited entry point. A self-contained single-file edition
(`forensic_platform.py`) performs the same pipeline in one pass and additionally builds an
evidence graph and a compressed case archive; the guided launcher (`run.py`) wraps it to
handle E01 mounting and config review for interactive use.

---

## 2. Installation & requirements

**Python:** 3.12 or newer (packaged platform).

**Python packages:** `Pillow`, `pyyaml`, `pydantic`. Installed automatically from
`pyproject.toml`. Development extras: `pytest`, `ruff`, `mypy`, `black`.

**External tools (The Sleuth Kit):** `mmls`, `fls`, `tsk_recover`, `fsstat` must be on your
`PATH`. The guided launcher additionally needs `ewfmount` (EWF tools) and an unmount helper
(`fusermount3`, `fusermount`, or `umount`).

```bash
# install Sleuth Kit + EWF tools (Debian/Kali/Ubuntu)
sudo apt update && sudo apt install sleuthkit ewf-tools

# install the platform
cd forensic-platform
make install        # pip install -e .[dev]

# verify
make test
forensic-platform --help     # init · run · resume
```

This is a Linux/POSIX workflow: E01 mounting, the launcher's root check, and `/proc/mounts`
inspection all assume a POSIX environment.

---

## 3. Quick start

```bash
# 1. create a starter config (choose any filename)
forensic-platform init -o configs/my_case.yaml

# 2. edit it: set image_path, your targets, and carve signatures

# 3. run
forensic-platform run -c configs/my_case.yaml

# 4. review
cat forensic_output/my_case_*/rpt/report.md
```

If your evidence is an `.E01`, mount it to a raw stream first and point `image_path` at the
stream:

```bash
sudo mkdir -p /mnt/ewf
sudo ewfmount evidence.E01 /mnt/ewf      # exposes /mnt/ewf/ewf1
# set image_path: "/mnt/ewf/ewf1"
```

---

## 4. Configuration reference

The config may be YAML or JSON. **Every value below is yours to set.**

| Key | Type | Default | Purpose |
|---|---|---|---|
| `case_name` | string | `forensic_case` | Names the investigation; becomes the output-folder prefix. |
| `output_root` | string | `forensic_output` | Parent directory for all case results. |
| `image_path` | string | `""` | Path to the disk image / raw evidence stream. Must exist before the hashing phase. |
| `targets` | list[string] | `[]` | Strings searched in raw data as both ASCII and UTF-16LE. Empty disables the raw scan. |
| `fallback_sector_offsets` | list[int] | `[0, 2048]` | Sector offsets tried with `fsstat` when `mmls` finds no partitions. |
| `sector_size` | int | `512` | Sector-to-byte conversion for the NTFS start. |
| `chunk_size` | int | `8388608` (8 MiB) | Streaming read size for scanning and carving. |
| `carve_max_size` | int | `26214400` (25 MiB) | Maximum size of a carved candidate. |
| `ntfs_record_size` | int | `1024` | Expected MFT record size and the probe stride. |
| `carve_signatures` | list | one or more | Signature definitions for carving (below). |

**Carve signature** — each entry:

```yaml
carve_signatures:
  - extension: "jpg"
    starts: ["ffd8ffe0", "ffd8ffe1", "ffd8ffe8"]   # one or more header magics (hex)
    end: "ffd9"                                      # footer magic (hex)
  - extension: "pdf"
    starts: ["25504446"]
    end: "0a25454f46"
  - extension: "zip"
    starts: ["504b0304"]
    end: "504b0506"
```

The carver writes a candidate from each header to the next matching footer (within
`carve_max_size`), then validates it. Built-in validation: images are verified with Pillow,
`zip` checked for the `PK` header, `pdf` checked for `%PDF`; any other extension is accepted
as-is. To carve a new type, add a signature entry and, if you want validation, a matching
check in the validator.

---

## 5. Running, resuming & the guided launcher

### Run a new case
```bash
forensic-platform run -c configs/my_case.yaml
```
Console output progresses through `Initializing Case → Hashing → Phase 1 Raw Scanning →
Phase 2 Filesystem Scraping → Phase 3 Carving & Validation → Phase 4 NTFS Record Review →
Phase 5 Profiling & Ranking → Phase 6 Reporting`, ending with the case directory path.

### Resume an interrupted case
```bash
forensic-platform resume -s forensic_output/<case_dir>/state.json
```
The platform reads `completed_phases` from the state file and skips finished work, then
continues to completion. Resume picks up the **same** case from its recorded state; start a
fresh `run` if you want to apply changed config values.

### Guided launcher (interactive E01 workflow)
For operators who want a guided mount-and-review flow, `run.py` provides Quick, Advanced,
and Dry-run modes:

```bash
sudo python3 run.py
```
It mounts the selected `.E01` with `ewfmount`, detects the mounted stream, loads and
validates `config.json`, lets you review or edit settings (with a diff preview and a `.bak`
backup before any save), runs a pre-launch checklist, launches the workflow, and offers to
unmount afterward. It writes a session log (`runner_session.log`) for traceability. Root is
required because `ewfmount` requires it.

---

## 6. Component reference

### Core
- **`cli.py`** — entry point. Parses `init` / `run` / `resume` and orchestrates the six
  phases, each guarded so resume can skip completed work.
- **`core/config.py`** — typed, validated configuration (pydantic). Loads YAML or JSON;
  `save()` writes YAML.
- **`core/state.py`** — `JobState`: creates the timestamped case directory and its
  subdirectories, persists `state.json` checkpoints, and exposes `is_completed` /
  `save_checkpoint`.
- **`audit/logger.py`** — `AuditLogger`: append-only JSONL trail at `rpt/audit.jsonl` with a
  monotonic sequence number that continues across resumes.

### Evidence & filesystem
- **`evidence/manager.py`** — validates required tools, hashes the image (MD5 + SHA-256 in 8
  MiB blocks), and runs external tools via argument lists (never a shell).
- **`filesystems/scraper.py`** — discovers partitions with `mmls` (falling back to `fsstat`
  on configured offsets) and bulk-recovers files with `tsk_recover -e` into `ext/`.
- **`filesystems/ntfs.py`** — native parser for 1024-byte NTFS `FILE` records (sequence,
  link count, flags, resident filename and data), plus a reviewer that probes records around
  each raw hit and saves samples to `meta/`.

### Extraction & matching
- **`scanners/raw.py`** — overlap-safe streaming search for each target in ASCII and
  UTF-16LE; saves a ±128-byte context window per hit to `ctx/`.
- **`carving/engine.py`** — signature carver with chunk-boundary overlap; writes candidates
  to `carve/`, keeps validated files, deletes false positives.
- **`carving/validators.py`** — format validation for carved files (Pillow for images; magic
  checks for zip/pdf).
- **`profilers/media.py`** — per-image profile: size, dimensions, an 8×8 average hash, and
  EXIF make/model.
- **`matching/ranker.py`** — scores each carved image against recovered images (size,
  dimensions, perceptual-hash similarity) and returns the best matches, highest first.

### Reporting & extension
- **`reporting/generator.py`** — writes `manifest.json`, one CSV per findings category, and a
  summary `report.md`.
- **`plugins/base.py`** — `AnalyzerPlugin` abstract base for adding custom analyzers.

### Self-contained edition & tools
- **`forensic_platform.py`** — single-file edition of the full pipeline (JSON config, one
  pass). Also builds an evidence graph (`graph/evidence_graph.json`) and archives the case
  to `<case>.tar.gz` with recorded hashes. Recovered files land in `recovered_fs/`.
- **`run.py` / `runner.py`** — interactive launchers (see [§5](#5-running-resuming--the-guided-launcher)).
- **`image_metadata_collector.py`** — standalone utility to recursively scan a directory for
  images and export filesystem metadata, hashes, format details, EXIF, and GPS (with a
  Google Maps link) to timestamped CSV/JSON.
- **`check_case.sh` / `inspect_recovered.sh` / `triage_recovered.sh`** — post-run review
  scripts (summarize the latest case, list recovered files, and produce a full triage
  bundle).

---

## 7. Output reference

Each run creates `<output_root>/<case_name>_<UTCstamp>/` (timestamp `YYYYMMDDThhmmssZ`):

| Path | Format | Contents |
|---|---|---|
| `state.json` | JSON | Case name, image path, completed phases, findings, partitions, hashes. Drives resume. |
| `rpt/audit.jsonl` | JSONL | One event per line; the action timeline. |
| `rpt/manifest.json` | JSON | Full findings snapshot. |
| `rpt/raw_hits.csv`, `carved.csv`, `ntfs_records.csv`, `rankings.csv` | CSV | Per-category findings (written when non-empty). |
| `rpt/report.md` | Markdown | Case summary with raw-hit, carved, and NTFS-record counts. |
| `ctx/` | binary | Context windows around raw target hits. |
| `ext/` | files | Files recovered by `tsk_recover`. |
| `carve/` | files | Validated carved artifacts, named by byte offset. |
| `meta/` | binary | NTFS MFT record samples. |
| `cfg/` | — | Reserved config area. |

**Audit-log schema.** Each line is `{seq, timestamp_utc, actor, event_type, payload}` —
a monotonic sequence number, an ISO-8601 UTC timestamp, the component that emitted the
event (e.g. `EvidenceManager`, `Carver`, `NTFSReviewer`), the event type (e.g.
`HASH_COMPLETE`, `RAW_HIT`, `CARVED_VALID`, `NTFS_RECORD_FOUND`, `CHECKPOINT`), and an
event-specific payload.

The single-file edition uses the same idea with `recovered_fs/` in place of `ext/`, adds a
`graph/evidence_graph.json` and an `archive_hashes.json`, and produces a sibling
`<case>.tar.gz` archive.

---

## 8. Reviewing results

A practical review order:

1. `rpt/report.md` — the at-a-glance summary.
2. `rpt/rankings.csv` — which carved file best matches which recovered file, by score
   (highest first). A top-scoring carved↔recovered pair is your strongest correlation.
3. `rpt/raw_hits.csv` and `ctx/` — where target strings appeared and their surrounding bytes.
4. `carve/` and `ext/` — the validated carved artifacts and the recovered filesystem files.
5. `meta/` — NTFS records recovered near the hits.
6. `rpt/audit.jsonl` and `rpt/manifest.json` — the full action trail and findings snapshot.

The helper scripts speed this up:

```bash
./check_case.sh forensic_output       # health summary of the latest case
./inspect_recovered.sh <case_dir>     # list recovered files and types
./triage_recovered.sh <case_dir>      # full triage bundle under rpt/triage/
```

---

## 9. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `Missing required forensic tools: [...]` | Sleuth Kit tools not on PATH | Install Sleuth Kit; verify with `which mmls fsstat tsk_recover`. |
| `Evidence not found: <path>` | `image_path` wrong or unmounted | Correct the path; confirm the E01 is mounted. |
| `Config not found: <path>` | Bad `-c` path | Point at an existing config file. |
| `forensic-platform: command not found` | Package not installed in this environment | Re-run `make install`; activate the right virtualenv. |
| Launcher exits demanding root | `ewfmount` needs elevated privileges | Run the launcher with `sudo`. |
| No raw hits | Targets absent, wrong encoding, or compressed/encrypted content | Try more/shorter target variants. |
| No partitions discovered | Damaged/absent partition table | Expand `fallback_sector_offsets`; verify offsets with `mmls`/`fsstat`. |
| Few/no carved files | Narrow signatures, missing footers, fragmentation, small `carve_max_size` | Add signatures; raise `carve_max_size`; test on a known sample. |
| Carved file dropped | Header matched but content failed validation | Expected behavior; refine signatures or add a validator. |
| Tests fail on import | Not installed in editable mode / wrong Python | `make install`; confirm Python ≥ 3.12. |

---

## 10. Fixed names and values

Almost everything is configurable; the following are defined by the code and not by you:

- **Output subdirectories:** `cfg`, `rpt`, `meta`, `ext`, `carve`, `ctx` (the single-file
  edition uses `recovered_fs` and adds `graph`).
- **Report filenames:** `state.json`, `rpt/audit.jsonl`, `rpt/manifest.json`,
  `rpt/report.md`, and the per-category `*.csv` files.
- **Case-directory timestamp format:** `YYYYMMDDThhmmssZ` (UTC).
- **Carved/context naming:** `carved_<offset>.<ext>` and `hit_<offset>.bin`.
- **External tool names:** `mmls`, `fls`, `fsstat`, `tsk_recover`, `ewfmount` — real program
  names, not placeholders.
- **Signature magic bytes** are interpreted literally as hex; the validator recognizes the
  `PK` (zip) and `%PDF` (pdf) magics.

Case names, targets, image filenames, output roots, mount points, and signature choices are
all yours to set.

---

## 11. Security & handling guidance

- The evidence image is opened **read-only**, and all external tools are invoked as argument
  lists — never through a shell — so there is no shell-injection surface.
- Work on a verified copy of the evidence, and hash and preserve the original outside the
  tool as well.
- Treat carved and recovered content as untrusted: it originates from the evidence and may be
  hostile. Inspect it in an isolated analysis VM rather than on your host.
- Avoid running as root unless raw device access truly requires it; keep evidence mounted
  read-only.
- Preserve the case directory — `audit.jsonl`, `manifest.json`, and the reports — as part of
  your record.

---

## 12. Limitations & extension points

**Limitations.** The platform is a focused pipeline, not a full forensic suite. It does not
perform timeline reconstruction, registry or browser-artifact parsing, fragmented-file
reassembly, or full NTFS attribute parsing; validation is intentionally lightweight; ranking
is image-centric (perceptual hash, dimensions, size) and compares against recovered `.jpg`/
`.jpeg` files; the NTFS reviewer focuses on records near raw-string hits, so it benefits from
well-chosen targets.

**Extension points.**
- **New carve types:** add a `{extension, starts, end}` entry, plus an optional validator
  branch.
- **Custom analyzers:** implement `AnalyzerPlugin.analyze()` and place it under
  `plugins/`.
- **New phases:** add a guarded block with its own checkpoint in the pipeline, and register
  any new output subdirectory in `JobState`.

---

*Run the tests (`make test`) after any change, and keep your case directories archived with
your case notes.*
