# NAS Security Guard

A desktop application (Tauri 2 + React + TypeScript + Rust) for auditing Synology NAS and Docker security over SSH and analyzing findings with a local AI CLI (**Antigravity CLI (`agy`)**, **Gemini CLI (`gemini`)**, or **Claude Code (`claude`)**).

- Official Website: [bigscene.uk/NASSecurityGuard](https://bigscene.uk/NASSecurityGuard/)
- Latest Releases: [GitHub Releases](https://github.com/BigSceneUK/NASSecurityGuard/releases)

[!["Buy Me A Coffee"](https://www.buymeacoffee.com/assets/img/custom_images/orange_img.png)](https://www.buymeacoffee.com/bigsceneuk)

![NAS Security Guard Screenshot](resource/screen03.jpeg)

> [!WARNING]
> **Security, Admin Privilege & Disclaimer Notice**
> This tool connects to your NAS over SSH with **administrative (`sudo`) privileges** and can use a local AI CLI to inspect configurations and propose or execute remediation commands.
> - **Inspect the source code first:** Before building or running this project, review the source code (you can ask your own AI assistant to help audit it) to verify there is no malicious code, backdoor, or unwanted behavior.
> - **Always confirm AI actions:** Never allow an AI to execute any command or change on your NAS without reviewing and explicitly confirming what it will do first.
> - **Use at your own risk:** The authors and contributors take **no responsibility or liability** for any actions performed by the AI or any changes made to your system.
> - **AI-dependent results:** The quality, accuracy, and completeness of the inspection results and recommendations depend directly on the capabilities of the AI CLI and model you use.

## Prerequisites

1. **Node.js & npm** (for the React/Vite frontend and Tauri CLI)
2. **Rust & Cargo** (for the Tauri backend in `src-tauri/`) and platform build tools:
   - **macOS:** Ensure Xcode Command Line Tools are installed, plus Node.js and Rust:
     ```bash
     xcode-select --install
     brew install node
     curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
     ```
   - **Windows:**
     - Install **Microsoft C++ Build Tools** (Visual Studio Build Tools with the **"Desktop development with C++"** workload).
     - Ensure **WebView2** is installed (pre-installed on Windows 10/11).
     - Install **Perl** (e.g., Strawberry Perl), required by `ssh2`'s `vendored-openssl` build.
     - You can install Node.js, Rust, Strawberry Perl, and C++ Build Tools in one go via PowerShell (`winget`), then open a new terminal:
       ```powershell
       winget install -e --id OpenJS.NodeJS.LTS
       winget install -e --id Rustlang.Rustup
       winget install -e --id StrawberryPerl.StrawberryPerl
       winget install -e --id Microsoft.VisualStudio.2022.BuildTools --override "--wait --passive --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended"
       ```
   - **Linux (Debian / Ubuntu):** Install Tauri 2 system libraries, C/OpenSSL build tools, Node.js, and Rust:
     ```bash
     sudo apt update
     sudo apt install -y \
       libwebkit2gtk-4.1-dev \
       build-essential \
       curl \
       wget \
       file \
       libxdo-dev \
       libssl-dev \
       libayatana-appindicator3-dev \
       librsvg2-dev \
       perl \
       nodejs \
       npm
     curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
     ```
3. **An AI CLI** installed locally (recommended: **Antigravity CLI (`agy`)**):
   - Auto-detected from `PATH` and standard locations such as `~/.gemini/bin/agy`, `~/.local/bin`, `/opt/homebrew/bin`, `/usr/local/bin`, `/Applications/Antigravity.app/Contents/Resources/app/bin`, and Windows `%LOCALAPPDATA%\agy\bin`.
   - You can also enter a custom executable path in the **CLI Path (optional)** field in the app header.

## Setup

Install frontend dependencies from the project root:

```bash
npm install
```

## Run in Development

Start both the Vite dev server (`http://localhost:1420`) and the Tauri desktop window:

```bash
npm run tauri dev
```

## Build for Production

Build the frontend and bundle the native desktop application (output under `src-tauri/target/release/bundle/`):

```bash
npm run tauri build
```

## Verification & Individual Checks

- **Frontend typecheck & production bundle:**
  ```bash
  npm run build
  ```
- **Rust backend unit tests:**
  ```bash
  cd src-tauri && cargo test
  ```

## Usage Notes

- **Credentials:** NAS host, SSH port, auth method, and optional SSH key path can be saved as profiles in `localStorage`. Your SSH username, password, and key passphrase are kept **in-memory only** and are never saved to disk.
- **Dynamic Models:** Available models for Antigravity (`agy`) are fetched dynamically via `agy models` (no hardcoded model list).
- **Risk Checks:** Select built-in risk categories and/or add custom check items in the **Risk Checks** panel before clicking **Run Security Audit**.

## Compatibility & Tested Versions

- **Tested:** Synology **DSM 7** (some probes—such as Snapshot Replication under `/volume*/@sharesnap` and Hyper Backup config under `/usr/syno/etc/packages/HyperBackup/synobackup.conf`—are tailored to DSM 7 paths, with legacy fallbacks where known).
- **Untested:** Earlier DSM versions (e.g., **DSM 6.x** or older) and non-Synology NAS platforms have **not** been tested. Some probe paths, service commands, or package config locations may differ or return empty output on untested versions.
- **Contributions welcome:** If you test on DSM 6.x, another DSM minor release, or want to add support for another NAS brand (see `src/nasBrands.ts`), please open an issue or pull request with the exact paths/commands for your version.

## Support

If you find this project useful, you can support its development here:

[!["Buy Me A Coffee"](https://www.buymeacoffee.com/assets/img/custom_images/orange_img.png)](https://www.buymeacoffee.com/bigsceneuk)

