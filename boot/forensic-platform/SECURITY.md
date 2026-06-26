# Security Policy
This tool processes hostile data. 
- Never run as root unless strictly required for raw disk access.
- Evidence is opened read-only.
- Subprocesses are executed without `shell=True`.
