mod ai_cli;
mod nas_audit;
mod offline_audit;
mod pdf_report;

use ai_cli::{AiBackendInfo, AiModelInfo, AiRunRequest, AiRunResponse};
use nas_audit::{AuditProbeResult, ConnectionInfo, FixExecutionResult, NasCredentials};
use pdf_report::{ExportPdfResult, PdfReportRequest};
use tauri::Emitter;

#[tauri::command]
async fn discover_ai_backends(
    custom_backend: Option<String>,
    custom_program: Option<String>,
) -> Result<Vec<AiBackendInfo>, String> {
    tauri::async_runtime::spawn_blocking(move || {
        ai_cli::discover_backends(custom_backend.as_deref(), custom_program.as_deref())
    })
    .await
    .map_err(|e| format!("Task join error: {e}"))
}

#[tauri::command]
async fn list_ai_models(
    backend_id: String,
    custom_program: Option<String>,
) -> Result<Vec<AiModelInfo>, String> {
    tauri::async_runtime::spawn_blocking(move || {
        ai_cli::list_models(&backend_id, custom_program.as_deref())
    })
    .await
    .map_err(|e| format!("Task join error: {e}"))
}

#[tauri::command]
async fn run_ai_analysis(
    app: tauri::AppHandle,
    request: AiRunRequest,
) -> Result<AiRunResponse, String> {
    tauri::async_runtime::spawn_blocking(move || {
        ai_cli::run_ai_prompt(&request, |msg| {
            let _ = app.emit("ai-progress", msg);
        })
    })
    .await
    .map_err(|e| format!("Task join error: {e}"))?
}

#[tauri::command]
fn cancel_ai_analysis() -> bool {
    ai_cli::cancel_active_ai()
}

#[tauri::command]
async fn test_nas_connection(creds: NasCredentials) -> Result<ConnectionInfo, String> {
    tauri::async_runtime::spawn_blocking(move || nas_audit::test_connection(&creds))
        .await
        .map_err(|e| format!("Task join error: {e}"))?
}

#[tauri::command]
async fn run_nas_audit(
    creds: NasCredentials,
    categories: Vec<String>,
) -> Result<Vec<AuditProbeResult>, String> {
    tauri::async_runtime::spawn_blocking(move || nas_audit::run_audit_probes(&creds, &categories))
        .await
        .map_err(|e| format!("Task join error: {e}"))?
}

#[tauri::command]
async fn run_remote_audit(
    host: String,
    categories: Vec<String>,
) -> Result<Vec<AuditProbeResult>, String> {
    tauri::async_runtime::spawn_blocking(move || nas_audit::run_remote_audit_probes(&host, &categories))
        .await
        .map_err(|e| format!("Task join error: {e}"))?
}

#[tauri::command]
async fn pick_offline_files(app: tauri::AppHandle) -> Result<Vec<String>, String> {
    let (tx, rx) = std::sync::mpsc::channel();
    app.run_on_main_thread(move || {
        let mut dialog = rfd::FileDialog::new()
            .set_title("Select Synology .dss, debug.dat, or DSM Log Files")
            .add_filter("Synology Backup, Debug & Logs", &["dss", "dat", "zip", "csv", "log", "txt"]);
        if let Some(dl) = dirs::download_dir() {
            dialog = dialog.set_directory(dl);
        }
        let picked = dialog.pick_files();
        let _ = tx.send(picked);
    })
    .map_err(|e| format!("Failed to open file dialog: {e}"))?;

    let paths = tauri::async_runtime::spawn_blocking(move || {
        rx.recv().map_err(|e| format!("File dialog closed unexpectedly: {e}"))
    })
    .await
    .map_err(|e| format!("Task join error: {e}"))??;

    Ok(paths
        .unwrap_or_default()
        .into_iter()
        .map(|p| p.to_string_lossy().to_string())
        .collect())
}

#[tauri::command]
async fn run_offline_file_audit(paths: Vec<String>) -> Result<AuditProbeResult, String> {
    tauri::async_runtime::spawn_blocking(move || offline_audit::parse_offline_files(&paths))
        .await
        .map_err(|e| format!("Task join error: {e}"))?
}

#[tauri::command]
async fn run_ssh_sudo_script(
    creds: NasCredentials,
    script: String,
) -> Result<FixExecutionResult, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let (code, output) = nas_audit::run_sudo_script_once(&creds, &script)?;
        Ok(FixExecutionResult {
            id: "ai-fix".to_string(),
            success: code == 0,
            exit_code: code,
            output,
        })
    })
    .await
    .map_err(|e| format!("Task join error: {e}"))?
}

#[tauri::command]
async fn apply_nas_fixes(
    creds: NasCredentials,
    fixes: Vec<(String, String)>,
) -> Result<Vec<FixExecutionResult>, String> {
    tauri::async_runtime::spawn_blocking(move || nas_audit::execute_fix_commands(&creds, &fixes))
        .await
        .map_err(|e| format!("Task join error: {e}"))?
}

#[tauri::command]
fn discover_ssh_keys() -> Vec<String> {
    nas_audit::discover_local_ssh_keys()
}

#[tauri::command]
async fn save_screenshot(base64_data: String, ext: String) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || nas_audit::save_temp_screenshot(&base64_data, &ext))
        .await
        .map_err(|e| format!("Task join error: {e}"))?
}

fn sanitize_skill_name(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim().to_lowercase();
    if trimmed.is_empty() {
        return Err("Skill folder name cannot be empty.".to_string());
    }
    if trimmed.len() > 64 {
        return Err("Skill folder name must be 64 characters or fewer.".to_string());
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
    {
        return Err(
            "Skill folder name may only contain lowercase letters, digits, '-' and '_'."
                .to_string(),
        );
    }
    Ok(trimmed)
}

fn resolve_skill_file_path(
    home: &std::path::Path,
    backend_id: &str,
    skill_name: &str,
) -> Result<std::path::PathBuf, String> {
    let sanitized = sanitize_skill_name(skill_name)?;
    let rel = match backend_id.trim().to_lowercase().as_str() {
        "antigravity" | "agy" => std::path::PathBuf::from(".gemini")
            .join("config")
            .join("skills"),
        "gemini-cli" | "gemini" => std::path::PathBuf::from(".gemini").join("skills"),
        "claude-code" | "claude" => std::path::PathBuf::from(".claude").join("skills"),
        other => {
            return Err(format!(
                "Unsupported AI backend '{other}'. Choose antigravity, gemini-cli, or claude-code."
            ))
        }
    };
    Ok(home.join(rel).join(sanitized).join("SKILL.md"))
}

#[tauri::command]
async fn install_ai_ssh_skill(
    backend_id: String,
    skill_name: String,
    content: String,
) -> Result<String, String> {
    if content.trim().is_empty() {
        return Err("Skill content cannot be empty.".to_string());
    }
    let home = dirs::home_dir()
        .ok_or_else(|| "Could not determine your home directory.".to_string())?;
    let target_path = resolve_skill_file_path(&home, &backend_id, &skill_name)?;
    tauri::async_runtime::spawn_blocking(move || {
        if let Some(parent) = target_path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("Failed to create skill directory: {e}"))?;
        }
        std::fs::write(&target_path, content.as_bytes())
            .map_err(|e| format!("Failed to write SKILL.md: {e}"))?;
        Ok(target_path.to_string_lossy().to_string())
    })
    .await
    .map_err(|e| format!("Task join error: {e}"))?
}

#[tauri::command]
async fn export_encrypted_pdf(
    app: tauri::AppHandle,
    request: PdfReportRequest,
) -> Result<ExportPdfResult, String> {
    if request.password.trim().is_empty() {
        return Err("A non-empty password is required to encrypt the PDF report.".to_string());
    }

    let default_name = pdf_report::default_report_filename(&request.nas_host);
    let (tx, rx) = std::sync::mpsc::channel();

    app.run_on_main_thread(move || {
        let mut dialog = rfd::FileDialog::new()
            .set_title("Export Encrypted Security Report")
            .set_file_name(&default_name)
            .add_filter("PDF Document", &["pdf"]);
        if let Some(dl) = dirs::download_dir() {
            dialog = dialog.set_directory(dl);
        }
        let picked = dialog.save_file();
        let _ = tx.send(picked);
    })
    .map_err(|e| format!("Failed to open save dialog: {e}"))?;

    let picked_path = tauri::async_runtime::spawn_blocking(move || {
        rx.recv().map_err(|e| format!("Save dialog closed unexpectedly: {e}"))
    })
    .await
    .map_err(|e| format!("Task join error: {e}"))??;

    let Some(path) = picked_path else {
        return Ok(ExportPdfResult {
            saved: false,
            path: None,
        });
    };

    let path_str = path.to_string_lossy().to_string();
    tauri::async_runtime::spawn_blocking(move || {
        pdf_report::generate_encrypted_pdf_to_path(&request, &path)?;
        Ok(ExportPdfResult {
            saved: true,
            path: Some(path_str),
        })
    })
    .await
    .map_err(|e| format!("Task join error: {e}"))?
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_opener::init())
        .invoke_handler(tauri::generate_handler![
            discover_ai_backends,
            list_ai_models,
            run_ai_analysis,
            cancel_ai_analysis,
            discover_ssh_keys,
            test_nas_connection,
            run_nas_audit,
            run_remote_audit,
            pick_offline_files,
            run_offline_file_audit,
            run_ssh_sudo_script,
            apply_nas_fixes,
            save_screenshot,
            install_ai_ssh_skill,
            export_encrypted_pdf,
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}

#[cfg(test)]
mod tests {
    use super::{resolve_skill_file_path, sanitize_skill_name};
    use std::path::PathBuf;

    #[test]
    fn sanitize_skill_name_accepts_valid_and_rejects_traversal() {
        assert_eq!(sanitize_skill_name("nas-ssh").unwrap(), "nas-ssh");
        assert_eq!(sanitize_skill_name(" My_NAS_01 ").unwrap(), "my_nas_01");
        assert!(sanitize_skill_name("").is_err());
        assert!(sanitize_skill_name("../escape").is_err());
        assert!(sanitize_skill_name("a/b").is_err());
        assert!(sanitize_skill_name("bad name").is_err());
    }

    #[test]
    fn resolve_skill_file_path_maps_supported_backends() {
        let home = PathBuf::from("/tmp/test-home");
        assert_eq!(
            resolve_skill_file_path(&home, "antigravity", "nas-ssh").unwrap(),
            home.join(".gemini/config/skills/nas-ssh/SKILL.md")
        );
        assert_eq!(
            resolve_skill_file_path(&home, "gemini-cli", "nas-ssh").unwrap(),
            home.join(".gemini/skills/nas-ssh/SKILL.md")
        );
        assert_eq!(
            resolve_skill_file_path(&home, "claude-code", "nas-ssh").unwrap(),
            home.join(".claude/skills/nas-ssh/SKILL.md")
        );
        assert!(resolve_skill_file_path(&home, "unknown", "nas-ssh").is_err());
    }
}
