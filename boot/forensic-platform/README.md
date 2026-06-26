# Forensic Platform
An industry-grade, validated, auditable digital forensic investigation platform.

## Installation
```bash
make install
Usage
code
Bash
# Initialize a new case config
forensic-platform init -o configs/my_case.yaml

# Run the pipeline
forensic-platform run -c configs/my_case.yaml

# Resume a failed/stopped pipeline
forensic-platform resume -s forensic_output/my_case_123/state.json
code
Code
#### `SECURITY.md`
```markdown
# Security Policy
This tool processes hostile data. 
- Never run as root unless strictly required for raw disk access.
- Evidence is opened read-only.
- Subprocesses are executed without `shell=True`.
