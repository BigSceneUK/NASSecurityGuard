---
name: Connect to NAS via SSH
description: Connect to your NAS over SSH using key-based authentication so the AI can run commands and answer follow-up questions after a security scan.
---

# Connect to NAS via SSH

Use this skill when the user asks you to connect to their NAS over SSH to check details, inspect a file or setting, or investigate findings further.

## Connection Details

Replace the placeholders below with your own NAS details (or use the **Help -> Ready-to-Use Skill (SKILL.md)** generator inside NAS Security Guard):

- **Host:** `<NAS_HOST_OR_IP>`
- **SSH Port:** `<SSH_PORT>` (default `22`)
- **Username:** `<SSH_USERNAME>`
- **SSH Key (recommended):** `~/.ssh/id_ed25519`

> **Security Rule:** Never store SSH or `sudo` passwords inside `SKILL.md`. Always use SSH key authentication (`ssh-copy-id`) with `BatchMode=yes`.

## How to Run Commands

Run non-interactive SSH commands with `BatchMode=yes` and `ConnectTimeout=10`:

```bash
ssh -i ~/.ssh/id_ed25519 -p <SSH_PORT> -o BatchMode=yes -o ConnectTimeout=10 <SSH_USERNAME>@<NAS_HOST_OR_IP> "<command>"
```

If you configured a host alias (for example `my-nas`) in `~/.ssh/config`, you can run:

```bash
ssh my-nas "<command>"
```
