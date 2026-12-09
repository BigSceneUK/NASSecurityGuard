# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in **NAS Security Guard** (for example, credential leakage, command injection in SSH/AI fix execution, or unsafe file handling), please **do not** open a public GitHub issue with exploit details.

Instead, please report it privately using one of the following methods:
- Use GitHub's **Private Vulnerability Reporting** ("Security" → "Advisories" → "Report a vulnerability") on this repository.
- Contact the repository maintainers privately before disclosing details publicly.

Please include:
- A description of the vulnerability and its potential impact.
- Steps to reproduce or a minimal proof of concept.
- The version or commit you tested.

## Security Design Notes

- **In-Memory Secrets:** SSH usernames, passwords, and SSH key passphrases are kept in memory only and are never written to `localStorage` or disk.
- **No Built-in Telemetry:** All NAS probes run over SSH from your local machine, and analysis is performed by your locally installed AI CLI (`agy`, `gemini`, or `claude`).
