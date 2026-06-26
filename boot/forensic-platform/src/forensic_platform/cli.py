import argparse
import sys
from pathlib import Path
from forensic_platform.core.config import ForensicConfig
from forensic_platform.core.state import JobState
from forensic_platform.evidence.manager import EvidenceManager
from forensic_platform.scanners.raw import RawScanner
from forensic_platform.filesystems.scraper import FileSystemScraper
from forensic_platform.filesystems.ntfs import NTFSReviewer
from forensic_platform.carving.engine import CarvingEngine
from forensic_platform.profilers.media import MediaProfiler
from forensic_platform.matching.ranker import ArtifactRanker
from forensic_platform.reporting.generator import ReportGenerator

def run_pipeline(state: JobState) -> None:
    print(f"[*] Initializing Case: {state.config.case_name}")
    ev_mgr = EvidenceManager(state)
    ev_mgr.validate_environment()
    
    if not state.is_completed("hash"):
        print("[*] Hashing Evidence...")
        state.data["hashes"] = ev_mgr.hash_evidence()
        state.save_checkpoint("hash")

    if not state.is_completed("raw_scan"):
        print("[*] Phase 1: Raw Scanning...")
        scanner = RawScanner(state)
        state.data["findings"]["raw_hits"] = scanner.scan()
        state.save_checkpoint("raw_scan")

    if not state.is_completed("fs_scrape"):
        print("[*] Phase 2: Filesystem Scraping...")
        scraper = FileSystemScraper(state)
        offsets = scraper.discover_partitions()
        state.data["partitions"] = offsets
        scraper.scrape(offsets)
        state.save_checkpoint("fs_scrape")

    if not state.is_completed("carve"):
        print("[*] Phase 3: Carving & Validation...")
        carver = CarvingEngine(state)
        state.data["findings"]["carved"] = carver.carve()
        state.save_checkpoint("carve")

    if not state.is_completed("ntfs_review"):
        print("[*] Phase 4: NTFS Record Review...")
        reviewer = NTFSReviewer(state)
        state.data["findings"]["ntfs_records"] = reviewer.review(
            state.data["findings"]["raw_hits"], 
            state.data.get("partitions", [])
        )
        state.save_checkpoint("ntfs_review")

    if not state.is_completed("rank"):
        print("[*] Phase 5: Profiling & Ranking...")
        carved_profs = [MediaProfiler.profile(c["path"]) for c in state.data["findings"]["carved"]]
        rec_profs = []
        for p in state.dirs["ext"].rglob("*"):
            if p.is_file() and p.suffix.lower() in [".jpg", ".jpeg"]:
                rec_profs.append(MediaProfiler.profile(str(p)))
                
        state.data["findings"]["rankings"] = ArtifactRanker.rank(carved_profs, rec_profs)
        state.save_checkpoint("rank")

    print("[*] Phase 6: Reporting...")
    ReportGenerator(state).generate()
    print(f"[+] Complete. Output saved to: {state.case_dir}")

def main() -> None:
    parser = argparse.ArgumentParser(prog="forensic-platform")
    subparsers = parser.add_subparsers(dest="command", required=True)
    
    init_p = subparsers.add_parser("init", help="Initialize a new config")
    init_p.add_argument("-o", "--output", required=True, help="Output config path")
    
    run_p = subparsers.add_parser("run", help="Run the pipeline")
    run_p.add_argument("-c", "--config", required=True, help="Path to config YAML/JSON")
    
    res_p = subparsers.add_parser("resume", help="Resume from state file")
    res_p.add_argument("-s", "--state", required=True, help="Path to state.json")
    
    args = parser.parse_args()
    
    if args.command == "init":
        ForensicConfig().save(args.output)
        print(f"[+] Created default config at {args.output}")
    elif args.command == "run":
        config = ForensicConfig.load(args.config)
        state = JobState(config)
        run_pipeline(state)
    elif args.command == "resume":
        # Load dummy config, it will be overwritten by state
        state = JobState(ForensicConfig(), existing_state_path=args.state)
        run_pipeline(state)

if __name__ == "__main__":
    main()
