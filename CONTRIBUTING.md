# Contributing to NAS Security Guard

Thank you for considering contributing to **NAS Security Guard**!

## Development Setup

See [README.md](README.md) for prerequisites, setup, and build commands:

```bash
npm install
npm run tauri dev
```

## Before Submitting a Pull Request

1. **Verify frontend typechecking & build:**
   ```bash
   npm run build
   ```
2. **Verify Rust backend tests:**
   ```bash
   cd src-tauri && cargo test
   ```
3. **Check for sensitive data:** Ensure no real NAS hostnames, internal IP addresses, usernames, passwords, SSH keys, or personal paths are included in code, tests, screenshots, or documentation.

## Adding Support for Other NAS Versions or Brands

- See `src/nasBrands.ts` for brand/platform definitions and `src-tauri/src/nas_audit.rs` for SSH probes.
- When adding probes for untested DSM versions (such as DSM 6.x) or other NAS platforms (TrueNAS, QNAP, OpenMediaVault, etc.), please include the exact paths/commands you verified and note which OS version you tested against.
