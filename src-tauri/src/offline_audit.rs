use crate::nas_audit::AuditProbeResult;
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;
use std::process::Command;

const MAX_DSS_ENTRIES_TO_EXTRACT: usize = 40;
const MAX_ENTRY_BYTES: usize = 8192;
const MAX_TOTAL_DSS_CHARS: usize = 36_000;
const MAX_LOG_LINES_PER_FILE: usize = 4000;

/// Redacts obvious password/hash/secret values while preserving key names and weak/empty indicators.
pub fn redact_sensitive_line(line: &str) -> String {
    let lower = line.to_ascii_lowercase();
    // Redact Unix shadow-style hashes ($6$, $5$, $y$, $2b$, etc.)
    if line.contains("$6$") || line.contains("$5$") || line.contains("$y$") || line.contains("$2a$") || line.contains("$2b$") {
        if let Some((user_part, _)) = line.split_once(':') {
            return format!("{user_part}:[HASH_REDACTED]");
        }
        return "[HASH_REDACTED]".to_string();
    }

    // Redact key=value or key: value lines for sensitive keys
    let sensitive_keys = ["pass", "passwd", "password", "secret", "token", "api_key", "apikey", "private_key", "psk"];
    if let Some((k, v)) = line.split_once('=') {
        let k_low = k.trim().to_ascii_lowercase();
        if sensitive_keys.iter().any(|sk| k_low.contains(sk)) {
            let val = v.trim().trim_matches('"').trim_matches('\'');
            if val.is_empty() {
                return format!("{k}=[EMPTY]");
            }
            return format!("{k}=[REDACTED len={}]", val.len());
        }
    }
    if lower.contains("password") || lower.contains("secret") || lower.contains("token") {
        if let Some((k, v)) = line.split_once(':') {
            let k_low = k.trim().to_ascii_lowercase();
            if sensitive_keys.iter().any(|sk| k_low.contains(sk)) && !v.trim().is_empty() {
                return format!("{k}: [REDACTED len={}]", v.trim().len());
            }
        }
    }

    line.to_string()
}

fn is_relevant_dss_entry(entry: &str) -> bool {
    let low = entry.to_ascii_lowercase();
    if low.ends_with('/') {
        return false;
    }
    let keywords = [
        "synoinfo.conf",
        "smb.conf",
        "smb.share.conf",
        "sshd_config",
        "firewall",
        "autoblock",
        "reverseproxy",
        "crontab",
        "scheduled_task",
        "version",
        "passwd",
        "group",
        "exports",
        "nginx",
        "security",
        "preference",
        "config",
        ".json",
        ".conf",
    ];
    keywords.iter().any(|kw| low.contains(kw))
}

fn detect_archive_kind(bytes: &[u8]) -> &'static str {
    if bytes.starts_with(b"Salted__") {
        return "encrypted_openssl";
    }
    if bytes.len() >= 2 && bytes[0] == 0x1F && bytes[1] == 0x8B {
        return "gzip_tar";
    }
    if bytes.len() >= 6 && bytes[0..6] == [0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00] {
        return "xz_tar";
    }
    if bytes.len() >= 4 && bytes[0..4] == [0x50, 0x4B, 0x03, 0x04] {
        return "zip";
    }
    if bytes.len() > 262 && &bytes[257..262] == b"ustar" {
        return "tar";
    }
    if bytes.starts_with(b"SQLite format 3") {
        return "sqlite";
    }
    "unknown"
}

fn read_magic_bytes(path: &Path) -> Result<Vec<u8>, String> {
    let mut file = File::open(path).map_err(|e| format!("Failed to open file: {e}"))?;
    let mut buf = vec![0u8; 512];
    let n = file.read(&mut buf).map_err(|e| format!("Failed to read file header: {e}"))?;
    buf.truncate(n);
    Ok(buf)
}

fn is_relevant_debug_config(entry: &str) -> bool {
    let low = entry.to_ascii_lowercase();
    if low.ends_with('/') {
        return false;
    }
    let priority_suffixes = [
        "dsm/result/netstat.result",
        "dsm/result/synoblock_enum.result",
        "dsm/result/ps-aux-www.result",
        "dsm/result/ifconfig.result",
        "dsm/result/route.result",
        "dsm/result/synoselfcheck_dsm_full.result",
        "dsm/result/dpkg.result",
        "dsm/result/mount.result",
        "dsm/result/df-h.result",
        "smbservice/etc/samba/smb.conf",
        "smbservice/etc/samba/smb.share.conf",
        "quickconnect/usr/syno/etc/synorelayd/synorelayd.conf",
        "quickconnect/usr/syno/etc/synorelayd/services.conf",
        "quickconnect/tmp/.synorelayd.status",
        "quickconnect/result/quickconnect_support_sop.result",
    ];
    if priority_suffixes.iter().any(|s| low.ends_with(s)) {
        return true;
    }
    is_relevant_dss_entry(entry) && !low.ends_with(".xz") && !low.ends_with(".gz")
}

fn is_relevant_debug_log(entry: &str) -> bool {
    let low = entry.to_ascii_lowercase();
    if low.ends_with('/') || low.ends_with(".xz") || low.ends_with(".gz") {
        return false;
    }
    let log_targets = [
        "dsm/var/log/auth.log",
        "dsm/var/log/synolog/synosys.log",
        "dsm/var/log/messages",
        "dsm/var/log/kern.log",
        "dsm/var/log/nginx/error.log",
        "dsm/var/log/nginx/error_default.log",
        "dsm/var/log/systemd/securityscan.service.log",
        "dsm/var/log/systemd/pkg-containermanager-dockerd.service.log",
    ];
    log_targets.iter().any(|t| low.ends_with(t))
}

fn parse_debug_dat_zip(path: &Path) -> String {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| path.display().to_string());

    let magic = match read_magic_bytes(path) {
        Ok(b) => b,
        Err(e) => return format!("=== SYNOLOGY DEBUG ARCHIVE: {name} ===\n{e}"),
    };
    let kind = detect_archive_kind(&magic);
    if kind != "zip" {
        return format!(
            "=== SYNOLOGY DEBUG ARCHIVE: {name} (format={kind}) ===\nExpected a ZIP-based Synology Support Center debug.dat archive."
        );
    }

    let list_out = match Command::new("unzip").arg("-Z1").arg(path).output() {
        Ok(o) if o.status.success() => o,
        Ok(o) => {
            let err = String::from_utf8_lossy(&o.stderr);
            return format!("=== SYNOLOGY DEBUG ARCHIVE: {name} ===\nFailed to list archive entries: {err}");
        }
        Err(e) => return format!("=== SYNOLOGY DEBUG ARCHIVE: {name} ===\nFailed to run unzip: {e}"),
    };

    let listing = String::from_utf8_lossy(&list_out.stdout);
    let entries: Vec<&str> = listing.lines().map(|l| l.trim()).filter(|l| !l.is_empty()).collect();

    let mut out = format!(
        "=== SYNOLOGY DEBUG ARCHIVE: {name} (format=zip, entries={}) ===\n",
        entries.len()
    );

    let config_entries: Vec<&str> = entries
        .iter()
        .copied()
        .filter(|e| is_relevant_debug_config(e))
        .take(MAX_DSS_ENTRIES_TO_EXTRACT)
        .collect();

    for entry in config_entries {
        if out.len() >= MAX_TOTAL_DSS_CHARS {
            out.push_str("\n[Truncated remaining debug archive config entries to keep prompt concise]\n");
            break;
        }
        if let Ok(cat) = Command::new("unzip").arg("-p").arg(path).arg(entry).output() {
            if cat.status.success() && !cat.stdout.is_empty() {
                let slice = &cat.stdout[..cat.stdout.len().min(MAX_ENTRY_BYTES)];
                let text = String::from_utf8_lossy(slice);
                let non_printable = text
                    .chars()
                    .take(200)
                    .filter(|c| c.is_control() && *c != '\n' && *c != '\r' && *c != '\t')
                    .count();
                if non_printable > 10 {
                    continue;
                }
                out.push_str(&format!("\n--- {entry} ---\n"));
                for line in text.lines().take(120) {
                    let t = line.trim();
                    if !t.is_empty() && !t.starts_with('#') {
                        out.push_str(&redact_sensitive_line(t));
                        out.push('\n');
                    }
                }
            }
        }
    }

    let log_entries: Vec<&str> = entries
        .iter()
        .copied()
        .filter(|e| is_relevant_debug_log(e))
        .take(10)
        .collect();

    for entry in log_entries {
        if out.len() >= MAX_TOTAL_DSS_CHARS + 16_000 {
            out.push_str("\n[Truncated remaining debug archive logs]\n");
            break;
        }
        if let Ok(cat) = Command::new("unzip").arg("-p").arg(path).arg(entry).output() {
            if cat.status.success() && !cat.stdout.is_empty() {
                let text = String::from_utf8_lossy(&cat.stdout);
                out.push('\n');
                out.push_str(&summarize_log_text(entry, &text));
            }
        }
    }

    out
}

fn parse_dss_file(path: &Path) -> String {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| path.display().to_string());

    let head = match fs::read(path) {
        Ok(b) => b,
        Err(e) => return format!("=== DSS BACKUP: {name} ===\nFailed to read file: {e}"),
    };

    let kind = detect_archive_kind(&head[..head.len().min(512)]);
    if kind == "encrypted_openssl" {
        return format!(
            "=== DSS BACKUP: {name} ===\n[ENCRYPTED .DSS DETECTED] This .dss backup is password-encrypted (OpenSSL Salted__). Please export an unencrypted .dss from DSM (Control Panel -> Update & Restore -> Configuration Backup) or also export plain .csv/.log files from DSM Log Center."
        );
    }

    let mut out = format!("=== DSS BACKUP: {name} (format={kind}) ===\n");

    // Try tar listing (works for .tar, .tar.gz, .tar.xz via system tar/bsdtar)
    if let Ok(list_out) = Command::new("tar").arg("-tf").arg(path).output() {
        if list_out.status.success() {
            let listing = String::from_utf8_lossy(&list_out.stdout);
            let entries: Vec<&str> = listing
                .lines()
                .map(|l| l.trim())
                .filter(|l| !l.is_empty())
                .collect();
            out.push_str(&format!("Archive entries: {} total\n", entries.len()));

            let relevant: Vec<&str> = entries
                .iter()
                .copied()
                .filter(|e| is_relevant_dss_entry(e))
                .take(MAX_DSS_ENTRIES_TO_EXTRACT)
                .collect();

            if relevant.is_empty() {
                out.push_str("Sample entries:\n");
                for e in entries.iter().take(25) {
                    out.push_str(&format!("  - {e}\n"));
                }
                return out;
            }

            let mut total_chars = out.len();
            for entry in relevant {
                if total_chars >= MAX_TOTAL_DSS_CHARS {
                    out.push_str("\n[Truncated remaining .dss entries to keep prompt concise]\n");
                    break;
                }
                if let Ok(cat) = Command::new("tar").arg("-xOf").arg(path).arg(entry).output() {
                    if cat.status.success() && !cat.stdout.is_empty() {
                        let slice = &cat.stdout[..cat.stdout.len().min(MAX_ENTRY_BYTES)];
                        let text = String::from_utf8_lossy(slice);
                        // Skip obvious binary blobs
                        let non_printable = text
                            .chars()
                            .take(200)
                            .filter(|c| c.is_control() && *c != '\n' && *c != '\r' && *c != '\t')
                            .count();
                        if non_printable > 10 {
                            out.push_str(&format!("\n--- {entry} (binary, {} bytes) ---\n", cat.stdout.len()));
                            continue;
                        }
                        out.push_str(&format!("\n--- {entry} ---\n"));
                        for line in text.lines().take(120) {
                            let trimmed = line.trim();
                            if trimmed.is_empty() || trimmed.starts_with('#') {
                                continue;
                            }
                            let safe = redact_sensitive_line(trimmed);
                            out.push_str(&safe);
                            out.push('\n');
                        }
                        total_chars = out.len();
                    }
                }
            }
            return out;
        }
    }

    // Fallback: zip archive
    if kind == "zip" {
        if let Ok(list_out) = Command::new("unzip").arg("-Z1").arg(path).output() {
            if list_out.status.success() {
                let listing = String::from_utf8_lossy(&list_out.stdout);
                let relevant: Vec<&str> = listing
                    .lines()
                    .filter(|l| is_relevant_dss_entry(l))
                    .take(MAX_DSS_ENTRIES_TO_EXTRACT)
                    .collect();
                for entry in relevant {
                    if out.len() >= MAX_TOTAL_DSS_CHARS {
                        break;
                    }
                    if let Ok(cat) = Command::new("unzip").arg("-p").arg(path).arg(entry).output() {
                        if cat.status.success() {
                            let text = String::from_utf8_lossy(&cat.stdout[..cat.stdout.len().min(MAX_ENTRY_BYTES)]);
                            out.push_str(&format!("\n--- {entry} ---\n"));
                            for line in text.lines().take(120) {
                                let t = line.trim();
                                if !t.is_empty() && !t.starts_with('#') {
                                    out.push_str(&redact_sensitive_line(t));
                                    out.push('\n');
                                }
                            }
                        }
                    }
                }
                return out;
            }
        }
    }

    // Fallback: if the user uploaded a plain text config/dss export
    if head.iter().take(256).filter(|&&b| b == 0).count() == 0 {
        let text = String::from_utf8_lossy(&head[..head.len().min(MAX_TOTAL_DSS_CHARS)]);
        for line in text.lines().take(200) {
            let t = line.trim();
            if !t.is_empty() && !t.starts_with('#') {
                out.push_str(&redact_sensitive_line(t));
                out.push('\n');
            }
        }
    } else {
        out.push_str(
            "[UNSUPPORTED OR ENCRYPTED .DSS FORMAT] Could not unpack this .dss file as an unencrypted tar/zip archive. In DSM, export an unencrypted .dss configuration backup or export .csv/.log files from DSM Log Center.\n",
        );
    }

    out
}

/// Summarizes exported DSM Log Center (.csv/.log/.txt) files, aggregating repeated security events.
pub fn summarize_log_text(filename: &str, content: &str) -> String {
    let mut out = format!("=== EXPORTED LOG FILE: {filename} ===\n");
    let mut total_lines = 0usize;
    let mut security_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut notable_lines: Vec<String> = Vec::new();

    let security_keywords = [
        "fail",
        "invalid",
        "denied",
        "blocked",
        "block",
        "unauthorized",
        "brute",
        "error",
        "critical",
        "warn",
        "sudo",
        "root",
        "admin",
        "ssh",
        "login",
        "logout",
        "password",
    ];

    for raw_line in content.lines().take(MAX_LOG_LINES_PER_FILE) {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        total_lines += 1;
        let low = line.to_ascii_lowercase();
        let is_security = security_keywords.iter().any(|kw| low.contains(kw));
        if is_security {
            // Normalize numbers/timestamps slightly for grouping repeated patterns
            let normalized = normalize_log_pattern(line);
            *security_counts.entry(normalized).or_insert(0) += 1;
            if notable_lines.len() < 40 {
                notable_lines.push(redact_sensitive_line(line));
            }
        }
    }

    out.push_str(&format!("Lines scanned: {total_lines}\n"));
    if security_counts.is_empty() {
        out.push_str("No security/auth/error events matched in this log.\n");
        // Include first 15 lines as context so AI sees the log format
        for line in content.lines().filter(|l| !l.trim().is_empty()).take(15) {
            out.push_str(&format!("  {}\n", redact_sensitive_line(line.trim())));
        }
        return out;
    }

    let mut ranked: Vec<(String, usize)> = security_counts.into_iter().collect();
    ranked.sort_by(|a, b| b.1.cmp(&a.1));

    out.push_str("Top aggregated security/system event patterns:\n");
    for (pattern, count) in ranked.iter().take(30) {
        out.push_str(&format!("  [x{count}] {pattern}\n"));
    }

    if !notable_lines.is_empty() {
        out.push_str("\nSample matching lines (redacted):\n");
        for line in notable_lines.iter().take(20) {
            out.push_str(&format!("  {line}\n"));
        }
    }

    out
}

fn normalize_log_pattern(line: &str) -> String {
    // Strip leading ISO or syslog timestamp prefix to group identical events cleanly
    let trimmed = line.trim();
    let without_ts = if trimmed.len() > 20 && trimmed.chars().take(4).all(|c| c.is_ascii_digit()) {
        trimmed.splitn(2, ' ').nth(1).unwrap_or(trimmed)
    } else {
        trimmed
    };
    let clipped: String = without_ts.chars().take(140).collect();
    redact_sensitive_line(&clipped)
}

pub fn parse_offline_files(paths: &[String]) -> Result<AuditProbeResult, String> {
    if paths.is_empty() {
        return Err("Select at least one .dss backup, debug.dat archive, or DSM log (.csv/.log/.txt) file.".to_string());
    }

    let mut sections = Vec::new();
    for raw_path in paths {
        let p = Path::new(raw_path.trim());
        if !p.is_file() {
            sections.push(format!("=== MISSING FILE: {} ===", p.display()));
            continue;
        }
        let ext = p
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();

        if ext == "dss" {
            sections.push(parse_dss_file(p));
        } else if ext == "dat" || ext == "zip" {
            sections.push(parse_debug_dat_zip(p));
        } else {
            let is_zip_magic = read_magic_bytes(p)
                .map(|b| detect_archive_kind(&b) == "zip")
                .unwrap_or(false);
            if is_zip_magic {
                sections.push(parse_debug_dat_zip(p));
                continue;
            }
            let name = p
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| p.display().to_string());
            match fs::read(p) {
                Ok(bytes) => {
                    let text = String::from_utf8_lossy(&bytes);
                    sections.push(summarize_log_text(&name, &text));
                }
                Err(e) => {
                    sections.push(format!("=== EXPORTED LOG FILE: {name} ===\nFailed to read: {e}"));
                }
            }
        }
    }

    Ok(AuditProbeResult {
        category: "dsm_logs_config".to_string(),
        output: sections.join("\n\n"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_secrets_and_hashes() {
        assert_eq!(
            redact_sensitive_line("DB_PASSWORD=supersecretvalue"),
            "DB_PASSWORD=[REDACTED len=16]"
        );
        assert_eq!(
            redact_sensitive_line("admin:$6$xyz123$abcdef:19000:0:99999:7:::"),
            "admin:[HASH_REDACTED]"
        );
        assert_eq!(
            redact_sensitive_line("PermitRootLogin no"),
            "PermitRootLogin no"
        );
    }

    #[test]
    fn summarizes_repeated_log_events() {
        let mut sample = String::new();
        for _ in 0..15 {
            sample.push_str("2026-12-06T10:00:01Z Failed password for invalid user admin from 185.10.10.5 port 55221 ssh2\n");
        }
        let summary = summarize_log_text("auth.log", &sample);
        assert!(summary.contains("[x15]"));
        assert!(summary.contains("185.10.10.5"));
    }

    #[test]
    fn detects_encrypted_openssl_dss() {
        assert_eq!(detect_archive_kind(b"Salted__12345678"), "encrypted_openssl");
        assert_eq!(detect_archive_kind(&[0x1F, 0x8B, 0x08, 0x00]), "gzip_tar");
        assert_eq!(detect_archive_kind(&[0x50, 0x4B, 0x03, 0x04]), "zip");
    }

    #[test]
    fn matches_debug_dat_configs_and_logs() {
        assert!(is_relevant_debug_config("dsm/result/netstat.result"));
        assert!(is_relevant_debug_config("SMBService/etc/samba/smb.conf"));
        assert!(is_relevant_debug_config("QuickConnect/usr/syno/etc/synorelayd/synorelayd.conf"));
        assert!(is_relevant_debug_log("dsm/var/log/auth.log"));
        assert!(is_relevant_debug_log("dsm/var/log/synolog/synosys.log"));
        assert!(!is_relevant_debug_log("dsm/var/log/auth.log.1.xz"));
    }
}
