# User Manual: Unified Digital Forensics Investigation Platform (V2 - Full Automation)

## 1. Overview
The **Unified Digital Forensics Investigation Platform (V2)** is a fully automated, single-pass forensic extraction and correlation tool. 

Unlike previous versions that required manual intervention, this version automatically discovers hidden partitions, scrapes **all** allocated and deleted files from the filesystem, carves raw data for lost artifacts, and mathematically compares the carved files against the recovered files to find exact matches. 

You only need to provide a configuration file and press run.

---

## 2. Prerequisites & Setup

Before running the platform, ensure your environment is prepared.

### A. Required System Tools
The platform relies on **The Sleuth Kit (TSK)** to interact with the disk image.
```bash
sudo apt-get update
sudo apt-get install sleuthkit
```

### B. Required Python Libraries
The platform requires **Pillow** to perform visual hashing and dimension analysis on images.
```bash
pip3 install pillow
```

### C. Mount Your Evidence
If your evidence is an `.E01` file, you **must** mount it as a raw stream first. The script cannot read compressed E01 files directly.
```bash
mkdir -p /mnt/ewf
ewfmount Project_08-1_Partition_Recovery.E01 /mnt/ewf/
```

---

## 3. Configuration (`config.json`)

The platform is driven entirely by a JSON configuration file. Save the following text as `config.json` in the same directory as the Python script.

```json
{
  "case_name": "lab3_investigation",
  "output_root": "forensic_output",
  "image_path": "/mnt/ewf/ewf1",
  "resume_manifest": "",
  "targets": [
    "Surveil-westparkinglot08.jpg",
    "Surveil-westparkinglot08.jpg:Zone.Identifier",
    "f0003377.mft",
    "f0006902.mft"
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
      "end": "ffd9"
    }
  ]
}
```

### Key Configuration Fields:
*   **`image_path`**: Must point to the raw byte stream (e.g., `/mnt/ewf/ewf1`), not the `.E01` file.
*   **`targets`**: The specific filenames or strings the raw scanner will hunt for in the disk's unallocated space.
*   **`fallback_sector_offsets`**: If the disk is missing a partition table (MBR/GPT), the tool will automatically test these sectors (0 and 2048) to find the hidden filesystem.
*   **`carve_signatures`**: The hex headers and footers used to carve files out of the raw disk.

---

## 4. Running the Investigation

To start the automated investigation, run:
```bash
python3 forensic_platform.py -c config.json
```

### The 6-Phase Automated Workflow
Once started, the tool will execute the following phases without any user input:

1.  **Phase 1: Raw Target Scan**: Streams the entire disk in 8MB chunks, searching for your `targets` in both ASCII and UTF-16LE. It saves the exact byte offsets and extracts the surrounding data.
2.  **Phase 2: Filesystem Discovery & Total Recovery**: Attempts to find the partition table. If it fails, it uses your fallback offsets (e.g., 2048). It then runs `tsk_recover -e` to dump **every single file** (allocated, deleted, and orphaned) into a `recovered_fs` folder.
3.  **Phase 3: Artifact Carving**: Scans the raw disk bytes for JPEG signatures and extracts them into a `carve` folder.
4.  **Phase 4: NTFS Candidate Review**: Looks at the byte offsets where your targets were found in Phase 1, and extracts the raw NTFS MFT records from those locations.
5.  **Phase 5: Profiling & Ranking**: Uses Pillow to analyze the dimensions, file size, and perceptual hash (aHash) of every carved JPEG. It then compares them against every JPEG recovered in Phase 2 to find matches.
6.  **Phase 6: Reporting & Graph Generation**: Compiles all findings into CSV reports, generates an evidence graph, and zips the entire case into a `.tar.gz` archive.

---

## 5. Understanding the Output

When the script finishes, it will create a timestamped folder inside `forensic_output/` (e.g., `forensic_output/lab3_investigation_20260325T120000Z/`).

Inside this folder, you will find:
*   📁 **`cfg/`**: A backup of your `config.json`.
*   📁 **`ctx/`**: Raw binary snippets showing the data surrounding your target string hits.
*   📁 **`recovered_fs/`**: The complete output of `tsk_recover`. This contains all surviving files from the filesystem.
*   📁 **`carve/`**: The files carved directly from the raw disk (named by their byte offset, e.g., `carved_22431232.jpg`).
*   📁 **`meta/`**: Extracted NTFS MFT records.
*   📁 **`graph/`**: JSON representation of how the evidence connects.
*   📁 **`rpt/`**: **The most important folder.** Contains your CSV reports.

---

## 6. Finding the "Smoking Gun"

Because the suspect deleted the surveillance photo, its original filename (`Surveil-westparkinglot08.jpg`) is gone from the filesystem. However, the suspect likely left a renamed copy of the photo on the disk, or the data still exists in unallocated space.

To find the exact match, open the rankings report:
```bash
cat forensic_output/lab3_investigation_*/rpt/rankings.csv
```

### How to read `rankings.csv`:
This file mathematically proves which carved file matches which recovered file. 
*   **`carved_file`**: The file pulled from the raw disk (e.g., `carved_22431232.jpg`).
*   **`matched_recovered_file`**: The file recovered from the filesystem (e.g., `IMG_0002.JPG`).
*   **`score`**: The confidence score. A score of **105** means it is a 100% perfect match (identical dimensions, identical file size, and identical visual pixels).

If you see a high score linking a carved file to a recovered file like `IMG_0002.JPG`, you have successfully proven that `IMG_0002.JPG` is the exact same image as the deleted surveillance photo!
