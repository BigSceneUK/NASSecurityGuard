use serde::{Deserialize, Serialize};
use std::ffi::OsString;
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

static ACTIVE_AI_PIDS: Mutex<Vec<u32>> = Mutex::new(Vec::new());
static CANCEL_REQUESTED: AtomicBool = AtomicBool::new(false);

fn kill_pid(pid: u32) {
    #[cfg(unix)]
    {
        let _ = Command::new("kill").args(["-TERM", &pid.to_string()]).status();
    }
    #[cfg(windows)]
    {
        let _ = Command::new("taskkill")
            .args(["/PID", &pid.to_string(), "/T", "/F"])
            .status();
    }
}

pub fn cancel_active_ai() -> bool {
    CANCEL_REQUESTED.store(true, Ordering::SeqCst);
    let pids: Vec<u32> = {
        let mut guard = ACTIVE_AI_PIDS.lock().unwrap_or_else(|e| e.into_inner());
        std::mem::take(&mut *guard)
    };
    if pids.is_empty() {
        return false;
    }
    for pid in pids {
        kill_pid(pid);
    }
    true
}

#[cfg(unix)]
const USUAL_HOME_DIRS: &[&str] = &[
    ".local/bin",
    ".claude/local",
    ".gemini/bin",
    ".npm-global/bin",
    ".bun/bin",
    ".volta/bin",
    ".cargo/bin",
    ".opencode/bin",
    ".grok/bin",
    "bin",
];

#[cfg(unix)]
const USUAL_DIRS: &[&str] = &["/opt/homebrew/bin", "/usr/local/bin"];

#[cfg(windows)]
const USUAL_HOME_DIRS: &[&str] = &[
    r".local\bin",
    r".gemini\bin",
    r"AppData\Roaming\npm",
    r"AppData\Local\Microsoft\WinGet\Links",
    r".bun\bin",
    r".cargo\bin",
    r"AppData\Local\hermes\bin",
    r".grok\bin",
];

#[cfg(windows)]
const USUAL_DIRS: &[&str] = &[r"C:\Program Files\WinGet\Links"];

#[cfg(not(any(unix, windows)))]
const USUAL_HOME_DIRS: &[&str] = &[];
#[cfg(not(any(unix, windows)))]
const USUAL_DIRS: &[&str] = &[];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiBackendInfo {
    pub id: String,
    pub label: String,
    pub program_path: Option<String>,
    pub available: bool,
    pub supports_effort: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiModelInfo {
    pub id: String,
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiRunRequest {
    pub backend_id: String,
    pub custom_program: Option<String>,
    pub model: String,
    pub effort: Option<String>,
    pub conversation_id: Option<String>,
    pub prompt: String,
    pub screenshot_paths: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiRunResponse {
    pub text: String,
    pub conversation_id: Option<String>,
    pub raw_stderr: String,
}

fn is_valid_cli_file(path: &Path) -> bool {
    if !path.is_file() {
        return false;
    }
    // Never mistake Antigravity.app or Antigravity.exe for the `agy` CLI
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    if name.eq_ignore_ascii_case("Antigravity.exe") || name.eq_ignore_ascii_case("Antigravity") {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = path.metadata() {
            if meta.permissions().mode() & 0o111 == 0 {
                return false;
            }
        }
    }
    true
}

#[cfg(any(unix, windows))]
fn newest_versions(root: &Path) -> Vec<PathBuf> {
    let Ok(versions) = std::fs::read_dir(root) else {
        return Vec::new();
    };
    let mut found: Vec<(Vec<u64>, PathBuf)> = versions
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().into_string().ok()?;
            let number = name
                .strip_prefix('v')
                .filter(|n| n.starts_with(|c: char| c.is_ascii_digit()))?;
            let path = e.path();
            path.is_dir().then(|| {
                (
                    number.split('.').map(|n| n.parse().unwrap_or(0)).collect(),
                    path,
                )
            })
        })
        .collect();
    found.sort_by(|a, b| b.0.cmp(&a.0));
    found.into_iter().map(|(_, dir)| dir).take(8).collect()
}

#[cfg(unix)]
fn nvm_bins(home: &Path) -> Vec<PathBuf> {
    newest_versions(&home.join(".nvm/versions/node"))
        .into_iter()
        .map(|v| v.join("bin"))
        .collect()
}

#[cfg(windows)]
fn nvm_bins(home: &Path) -> Vec<PathBuf> {
    let root = std::env::var_os("NVM_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| home.join(r"AppData\Roaming\nvm"));
    newest_versions(&root)
}

#[cfg(not(any(unix, windows)))]
fn nvm_bins(_home: &Path) -> Vec<PathBuf> {
    Vec::new()
}

fn npmrc_prefix(home: &Path) -> Option<PathBuf> {
    let file = home.join(".npmrc");
    let text = std::fs::metadata(&file)
        .ok()
        .filter(|m| m.len() <= 64 * 1024)
        .and_then(|_| std::fs::read_to_string(&file).ok())?;
    let value = text
        .lines()
        .rev()
        .filter_map(|l| l.split_once('='))
        .find(|(k, _)| k.trim() == "prefix")?
        .1
        .trim()
        .trim_matches('"');
    if value.is_empty() {
        return None;
    }
    Some(
        match value
            .strip_prefix("~/")
            .or_else(|| value.strip_prefix("~\\"))
        {
            Some(rest) => home.join(rest),
            None => PathBuf::from(value),
        },
    )
}

fn npm_global_bin(home: &Path) -> Option<PathBuf> {
    let set = ["NPM_CONFIG_PREFIX", "npm_config_prefix"]
        .iter()
        .find_map(std::env::var_os)
        .filter(|v| !v.is_empty());
    let prefix = set.map(PathBuf::from).or_else(|| npmrc_prefix(home))?;
    Some(if cfg!(windows) {
        prefix
    } else {
        prefix.join("bin")
    })
}

/// Builds a search path matching CraftAnything's `which::search_path()`:
/// `PATH` followed by standard user/system install locations (including `~/.gemini/bin`,
/// `~/.local/bin`, nvm, npm global bin, Homebrew, and Windows `%LOCALAPPDATA%\agy\bin`).
pub fn search_path() -> Option<OsString> {
    let mut dirs: Vec<PathBuf> = std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).collect())
        .unwrap_or_default();

    let home = dirs::home_dir();
    if let Some(ref h) = home {
        for d in USUAL_HOME_DIRS {
            let p = h.join(d);
            if !dirs.contains(&p) {
                dirs.push(p);
            }
        }
        for p in nvm_bins(h) {
            if !dirs.contains(&p) {
                dirs.push(p);
            }
        }
        if let Some(p) = npm_global_bin(h) {
            if !dirs.contains(&p) {
                dirs.push(p);
            }
        }
    }

    if let Ok(ag_home) = std::env::var("ANTIGRAVITY_HOME") {
        let p = PathBuf::from(&ag_home).join(".gemini").join("bin");
        if !dirs.contains(&p) {
            dirs.push(p);
        }
    }

    if cfg!(target_os = "macos") {
        let app_bin = PathBuf::from("/Applications/Antigravity.app/Contents/Resources/app/bin");
        if !dirs.contains(&app_bin) {
            dirs.push(app_bin);
        }
    }

    if cfg!(windows) {
        let local_data = dirs::data_local_dir().or_else(|| {
            home.as_ref()
                .map(|h| h.join("AppData").join("Local"))
        });
        if let Some(ld) = local_data {
            for p in [ld.join("agy").join("bin"), ld.join("Antigravity")] {
                if !dirs.contains(&p) {
                    dirs.push(p);
                }
            }
        }
    }

    for d in USUAL_DIRS {
        let p = PathBuf::from(d);
        if !dirs.contains(&p) {
            dirs.push(p);
        }
    }

    std::env::join_paths(&dirs).ok()
}

fn find_in_dir(dir: &Path, name: &str) -> Option<PathBuf> {
    let candidate = dir.join(name);
    if is_valid_cli_file(&candidate) {
        return Some(candidate);
    }
    if cfg!(windows) {
        for ext in [".exe", ".cmd", ".bat"] {
            let c = dir.join(format!("{name}{ext}"));
            if is_valid_cli_file(&c) {
                return Some(c);
            }
        }
    }
    None
}

pub fn find_program(name: &str, custom: Option<&str>) -> Option<PathBuf> {
    if let Some(c) = custom.map(str::trim).filter(|s| !s.is_empty()) {
        let p = PathBuf::from(c);
        if p.components().count() > 1 || p.is_absolute() {
            if is_valid_cli_file(&p) {
                return Some(p);
            }
            if cfg!(windows) {
                for ext in [".exe", ".cmd", ".bat"] {
                    let with_ext = PathBuf::from(format!("{c}{ext}"));
                    if is_valid_cli_file(&with_ext) {
                        return Some(with_ext);
                    }
                }
            }
        } else if let Some(sp) = search_path() {
            for dir in std::env::split_paths(&sp) {
                if let Some(found) = find_in_dir(&dir, c) {
                    return Some(found);
                }
            }
        }
    }

    let sp = search_path()?;
    for dir in std::env::split_paths(&sp) {
        if dir.as_os_str().is_empty() {
            continue;
        }
        if let Some(found) = find_in_dir(&dir, name) {
            return Some(found);
        }
    }
    None
}

pub fn discover_backends(
    custom_backend: Option<&str>,
    custom_program: Option<&str>,
) -> Vec<AiBackendInfo> {
    let custom_for = |id: &str| -> Option<&str> {
        match custom_backend {
            Some(b) if b == id => custom_program,
            None => custom_program,
            _ => None,
        }
    };

    let agy = find_program("agy", custom_for("antigravity"));
    let gemini = find_program("gemini", custom_for("gemini-cli"));
    let claude = find_program("claude", custom_for("claude-code"));

    vec![
        AiBackendInfo {
            id: "antigravity".into(),
            label: "Antigravity CLI (agy)".into(),
            program_path: agy.as_ref().map(|p| p.display().to_string()),
            available: agy.is_some(),
            supports_effort: true,
        },
        AiBackendInfo {
            id: "gemini-cli".into(),
            label: "Gemini CLI (gemini)".into(),
            program_path: gemini.as_ref().map(|p| p.display().to_string()),
            available: gemini.is_some(),
            supports_effort: false,
        },
        AiBackendInfo {
            id: "claude-code".into(),
            label: "Claude Code (claude)".into(),
            program_path: claude.as_ref().map(|p| p.display().to_string()),
            available: claude.is_some(),
            supports_effort: true,
        },
    ]
}

fn run_with_timeout(mut cmd: Command, timeout: Duration) -> Result<std::process::Output, String> {
    let mut child = cmd
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("Failed to spawn process: {e}"))?;

    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(_)) => {
                return child
                    .wait_with_output()
                    .map_err(|e| format!("Failed to read process output: {e}"));
            }
            Ok(None) => {
                if start.elapsed() >= timeout {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err("Command timed out".to_string());
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(e) => return Err(format!("Failed waiting for process: {e}")),
        }
    }
}

/// Dynamically fetches available models from the selected backend CLI without hardcoding.
pub fn list_models(backend_id: &str, custom_program: Option<&str>) -> Vec<AiModelInfo> {
    match backend_id {
        "antigravity" | "agy" => {
            let Some(prog) = find_program("agy", custom_program) else {
                return Vec::new();
            };
            let mut cmd = Command::new(&prog);
            cmd.arg("models");
            if let Some(sp) = search_path() {
                cmd.env("PATH", sp);
            }
            let Ok(out) = run_with_timeout(cmd, Duration::from_secs(10)) else {
                return Vec::new();
            };
            if !out.status.success() {
                return Vec::new();
            }
            String::from_utf8_lossy(&out.stdout)
                .lines()
                .filter_map(|raw_line| {
                    let line = raw_line.trim();
                    if line.is_empty() {
                        return None;
                    }
                    // `agy models` outputs tab-separated `<id>\t<Display Name>`
                    if let Some((id, name)) = line.split_once('\t') {
                        let id = id.trim();
                        let name = name.trim();
                        if !id.is_empty()
                            && id
                                .chars()
                                .all(|c| c.is_ascii_alphanumeric() || "-_.:/".contains(c))
                        {
                            return Some(AiModelInfo {
                                id: id.to_string(),
                                name: if name.is_empty() {
                                    id.to_string()
                                } else {
                                    name.to_string()
                                },
                            });
                        }
                    }
                    let mut parts = line.split_whitespace();
                    let first = parts.next()?;
                    if first
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || "-_.:/".contains(c))
                        && first.contains('-')
                    {
                        let rest: Vec<&str> = parts.collect();
                        let name = if rest.is_empty() {
                            first.to_string()
                        } else {
                            rest.join(" ")
                        };
                        return Some(AiModelInfo {
                            id: first.to_string(),
                            name,
                        });
                    }
                    None
                })
                .collect()
        }
        // gemini-cli and claude-code do not expose a dynamic `models` subcommand;
        // return empty so the UI lets the user use the CLI default or type a model ID.
        _ => Vec::new(),
    }
}

fn parse_stream_json_output(raw: &str) -> Result<(String, Option<String>), String> {
    let mut collected = String::new();
    let mut conv_id: Option<String> = None;
    let mut last_error: Option<String> = None;

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) else {
            continue;
        };

        if conv_id.is_none() {
            if let Some(id) = val
                .get("conversation_id")
                .or_else(|| val.get("session_id"))
                .and_then(|v| v.as_str())
            {
                conv_id = Some(id.to_string());
            }
        }

        // Antigravity (`agy`) stream-json format (matching CraftAnything's adapters/antigravity.rs)
        if let Some(event) = val.get("event").and_then(|v| v.as_str()) {
            match event {
                "init" => {
                    if let Some(id) = val.get("conversation_id").and_then(|v| v.as_str()) {
                        conv_id = Some(id.to_string());
                    }
                }
                "step_update" => {
                    if let Some(su) = val.get("step_update") {
                        if conv_id.is_none() {
                            if let Some(id) = su.get("conversation_id").and_then(|v| v.as_str()) {
                                conv_id = Some(id.to_string());
                            }
                        }
                        if su.get("step_type").and_then(|v| v.as_str()) == Some("agent_response") {
                            if let Some(delta) = su.get("text_delta").and_then(|v| v.as_str()) {
                                collected.push_str(delta);
                            }
                        }
                    }
                }
                "result" => {
                    if let Some(res) = val.get("result") {
                        if collected.is_empty() {
                            if let Some(reply) = res.get("response").and_then(|v| v.as_str()) {
                                if !reply.is_empty() {
                                    collected = reply.to_string();
                                }
                            }
                        }
                        if res.get("status").and_then(|v| v.as_str()) == Some("ERROR") {
                            let reply = res
                                .get("response")
                                .and_then(|v| v.as_str())
                                .unwrap_or_default();
                            if reply.trim().is_empty() {
                                let why = res
                                    .get("error")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("run failed");
                                last_error = Some(format!("Antigravity: {why}"));
                            }
                        }
                    }
                }
                "error" => {
                    let msg = val
                        .pointer("/error/message")
                        .or_else(|| val.get("error"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("unknown error");
                    last_error = Some(format!("Antigravity: {msg}"));
                }
                _ => {}
            }
            continue;
        }

        // Claude Code / Gemini CLI stream-json format
        if let Some(t) = val.get("type").and_then(|v| v.as_str()) {
            match t {
                "assistant" | "message" | "result" => {
                    if let Some(text) = val
                        .get("result")
                        .or_else(|| val.get("text"))
                        .or_else(|| val.get("content"))
                        .and_then(|v| v.as_str())
                    {
                        if !text.is_empty() {
                            collected = text.to_string();
                        }
                    } else if let Some(msg) = val.get("message") {
                        if let Some(arr) = msg.get("content").and_then(|c| c.as_array()) {
                            let mut buf = String::new();
                            for item in arr {
                                if let Some(txt) = item.get("text").and_then(|x| x.as_str()) {
                                    buf.push_str(txt);
                                }
                            }
                            if !buf.is_empty() {
                                collected = buf;
                            }
                        }
                    }
                }
                "content_block_delta" => {
                    if let Some(txt) = val.pointer("/delta/text").and_then(|v| v.as_str()) {
                        collected.push_str(txt);
                    }
                }
                "error" => {
                    let msg = val
                        .pointer("/error/message")
                        .or_else(|| val.get("message"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("unknown error");
                    last_error = Some(msg.to_string());
                }
                _ => {}
            }
        }
    }

    if collected.is_empty() {
        if let Some(err) = last_error {
            return Err(err);
        }
        Ok((raw.to_string(), conv_id))
    } else {
        Ok((collected, conv_id))
    }
}

fn summarize_stream_line(line: &str, total_chars: &mut usize) -> Option<String> {
    let val = serde_json::from_str::<serde_json::Value>(line.trim()).ok()?;
    if let Some(event) = val.get("event").and_then(|v| v.as_str()) {
        return match event {
            "init" => Some("AI session initialized...".to_string()),
            "step_update" => {
                let su = val.get("step_update")?;
                let step_type = su.get("step_type").and_then(|v| v.as_str()).unwrap_or_default();
                match step_type {
                    "agent_response" => {
                        if let Some(delta) = su.get("text_delta").and_then(|v| v.as_str()) {
                            *total_chars += delta.len();
                        }
                        Some(format!("AI is writing response... ({total_chars} chars)"))
                    }
                    "tool" => {
                        let name = su
                            .get("tool_name")
                            .or_else(|| su.pointer("/tool_info/name"))
                            .and_then(|v| v.as_str())
                            .unwrap_or("tool");
                        Some(format!("AI is running tool: {name}..."))
                    }
                    "thinking" | "thought" => Some("AI is thinking...".to_string()),
                    other if !other.is_empty() => Some(format!("AI step: {other}...")),
                    _ => None,
                }
            }
            "result" => Some("AI finished generating response.".to_string()),
            _ => None,
        };
    }

    if let Some(t) = val.get("type").and_then(|v| v.as_str()) {
        return match t {
            "assistant" | "message" => Some("AI received response...".to_string()),
            "content_block_delta" => {
                if let Some(txt) = val.pointer("/delta/text").and_then(|v| v.as_str()) {
                    *total_chars += txt.len();
                }
                Some(format!("AI is writing response... ({total_chars} chars)"))
            }
            "result" => Some("AI finished generating response.".to_string()),
            _ => None,
        };
    }
    None
}

pub fn run_ai_prompt<F>(req: &AiRunRequest, on_progress: F) -> Result<AiRunResponse, String>
where
    F: Fn(&str),
{
    {
        let guard = ACTIVE_AI_PIDS.lock().unwrap_or_else(|e| e.into_inner());
        if guard.is_empty() {
            CANCEL_REQUESTED.store(false, Ordering::SeqCst);
        }
    }

    let program: PathBuf = match req.backend_id.as_str() {
        "antigravity" | "agy" => find_program("agy", req.custom_program.as_deref()).ok_or_else(
            || {
                "Antigravity CLI (agy) not found. Set its path in the top bar or install Antigravity CLI."
                    .to_string()
            },
        )?,
        "gemini-cli" => find_program("gemini", req.custom_program.as_deref())
            .ok_or_else(|| "Gemini CLI (`gemini`) not found.".to_string())?,
        "claude-code" => find_program("claude", req.custom_program.as_deref())
            .ok_or_else(|| "Claude Code (`claude`) not found.".to_string())?,
        other => return Err(format!("Unsupported backend: {other}")),
    };

    let mut cmd = Command::new(&program);
    if let Some(sp) = search_path() {
        cmd.env("PATH", sp);
    }

    let mut full_prompt = req.prompt.clone();
    if !req.screenshot_paths.is_empty() {
        full_prompt.push_str("\n\nAttached user screenshots (read/inspect these image files):\n");
        for p in &req.screenshot_paths {
            full_prompt.push_str(&format!("- {p}\n"));
        }
    }

    match req.backend_id.as_str() {
        "antigravity" | "agy" => {
            cmd.arg("--dangerously-skip-permissions");
            if !req.model.trim().is_empty() {
                cmd.args(["--model", req.model.trim()]);
            }
            if let Some(eff) = req.effort.as_deref().filter(|s| !s.is_empty()) {
                cmd.args(["--effort", eff]);
            }
            if let Some(conv) = req.conversation_id.as_deref().filter(|s| !s.is_empty()) {
                cmd.args(["--conversation", conv]);
            }
            cmd.args(["--output-format", "stream-json", "-p", &full_prompt]);
        }
        "gemini-cli" => {
            if !req.model.trim().is_empty() {
                cmd.args(["-m", req.model.trim()]);
            }
            cmd.args(["--output-format", "stream-json", "-p", &full_prompt]);
        }
        "claude-code" => {
            if !req.model.trim().is_empty() {
                cmd.args(["--model", req.model.trim()]);
            }
            if let Some(eff) = req.effort.as_deref().filter(|s| !s.is_empty()) {
                cmd.args(["--effort", eff]);
            }
            if let Some(conv) = req.conversation_id.as_deref().filter(|s| !s.is_empty()) {
                cmd.args(["--resume", conv]);
            }
            cmd.args(["--output-format", "stream-json", "--verbose", "-p", &full_prompt]);
        }
        _ => {}
    }

    on_progress(&format!(
        "Starting {} ({})...",
        req.backend_id,
        if req.model.trim().is_empty() { "default" } else { req.model.trim() }
    ));

    let mut child = cmd
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("Failed to launch {}: {e}", program.display()))?;

    let child_pid = child.id();
    {
        let mut guard = ACTIVE_AI_PIDS.lock().unwrap_or_else(|e| e.into_inner());
        guard.push(child_pid);
    }

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let stderr_handle = std::thread::spawn(move || {
        let mut buf = String::new();
        if let Some(mut err) = stderr_pipe {
            let _ = err.read_to_string(&mut buf);
        }
        buf
    });

    let mut stdout_str = String::new();
    let mut total_chars = 0usize;
    if let Some(out) = stdout_pipe {
        let reader = BufReader::new(out);
        for line in reader.lines().map_while(Result::ok) {
            if let Some(msg) = summarize_stream_line(&line, &mut total_chars) {
                on_progress(&msg);
            }
            stdout_str.push_str(&line);
            stdout_str.push('\n');
        }
    }

    let status = child
        .wait()
        .map_err(|e| format!("Failed waiting for {}: {e}", program.display()))?;
    {
        let mut guard = ACTIVE_AI_PIDS.lock().unwrap_or_else(|e| e.into_inner());
        guard.retain(|&p| p != child_pid);
    }

    let stderr_str = stderr_handle.join().unwrap_or_default();

    if CANCEL_REQUESTED.load(Ordering::SeqCst) {
        return Err("AI processing stopped by user.".to_string());
    }

    if !status.success() && stdout_str.trim().is_empty() {
        return Err(format!("AI CLI exited with {status}: {stderr_str}"));
    }

    let (text, conv_id) = parse_stream_json_output(&stdout_str)?;
    Ok(AiRunResponse {
        text,
        conversation_id: conv_id.or_else(|| req.conversation_id.clone()),
        raw_stderr: stderr_str,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_antigravity_stream_json() {
        let raw = r#"{"event":"init","conversation_id":"conv-123"}
{"event":"step_update","step_update":{"conversation_id":"conv-123","step_type":"agent_response","text_delta":"Hello "}}
{"event":"step_update","step_update":{"conversation_id":"conv-123","step_type":"agent_response","text_delta":"world!"}}
{"event":"result","result":{"status":"SUCCESS"}}"#;
        let (text, conv) = parse_stream_json_output(raw).unwrap();
        assert_eq!(text, "Hello world!");
        assert_eq!(conv.as_deref(), Some("conv-123"));
    }

    #[test]
    fn parses_antigravity_error() {
        let raw = r#"{"event":"result","result":{"status":"ERROR","error":"auth expired","response":""}}"#;
        let err = parse_stream_json_output(raw).unwrap_err();
        assert!(err.contains("auth expired"));
    }
}
