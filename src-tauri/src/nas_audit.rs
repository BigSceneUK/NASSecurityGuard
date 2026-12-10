use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use serde::{Deserialize, Serialize};
use ssh2::Session;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::time::Duration;

#[derive(Debug, Clone, Deserialize)]
pub struct NasCredentials {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: String,
    #[serde(default)]
    pub auth_method: Option<String>,
    #[serde(default)]
    pub ssh_key_path: Option<String>,
    #[serde(default)]
    pub ssh_key_passphrase: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ConnectionInfo {
    pub hostname: String,
    pub uname: String,
    pub uptime: String,
    pub dsm_version: String,
    pub can_sudo: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditProbeResult {
    pub category: String,
    pub output: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct FixExecutionResult {
    pub id: String,
    pub success: bool,
    pub exit_code: i32,
    pub output: String,
}

fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
}

fn expand_tilde(raw: &str) -> PathBuf {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix("~/").or_else(|| trimmed.strip_prefix("~\\")) {
        if let Some(home) = home_dir() {
            return home.join(rest);
        }
    }
    PathBuf::from(trimmed)
}

fn default_ssh_key_candidates() -> Vec<PathBuf> {
    let Some(home) = home_dir() else {
        return Vec::new();
    };
    let ssh_dir = home.join(".ssh");
    ["id_ed25519", "id_rsa", "id_ecdsa", "id_ed25519_sk"]
        .into_iter()
        .map(|name| ssh_dir.join(name))
        .filter(|p| p.is_file())
        .collect()
}

pub fn discover_local_ssh_keys() -> Vec<String> {
    default_ssh_key_candidates()
        .into_iter()
        .map(|p| p.display().to_string())
        .collect()
}

fn try_pubkey_auth(
    sess: &Session,
    username: &str,
    key_path: &PathBuf,
    passphrase: Option<&str>,
) -> Result<(), String> {
    if !key_path.is_file() {
        return Err(format!("SSH key not found: {}", key_path.display()));
    }
    sess.userauth_pubkey_file(username, None, key_path, passphrase)
        .map_err(|e| format!("Key {} rejected: {e}", key_path.display()))?;
    if sess.authenticated() {
        Ok(())
    } else {
        Err(format!("Key {} did not authenticate", key_path.display()))
    }
}

fn connect_ssh(creds: &NasCredentials) -> Result<Session, String> {
    let addr_str = format!("{}:{}", creds.host.trim(), creds.port);
    let mut addrs = addr_str
        .to_socket_addrs()
        .map_err(|e| format!("Failed to resolve {addr_str}: {e}"))?;
    let sock_addr = addrs
        .next()
        .ok_or_else(|| format!("No IP address resolved for {addr_str}"))?;

    let tcp = TcpStream::connect_timeout(&sock_addr, Duration::from_secs(10))
        .map_err(|e| format!("TCP connection to {addr_str} failed: {e}"))?;
    tcp.set_read_timeout(Some(Duration::from_secs(30))).ok();
    tcp.set_write_timeout(Some(Duration::from_secs(30))).ok();

    let mut sess = Session::new().map_err(|e| format!("SSH session init failed: {e}"))?;
    sess.set_tcp_stream(tcp);
    sess.handshake()
        .map_err(|e| format!("SSH handshake failed: {e}"))?;

    let user = creds.username.trim();
    if user.is_empty() {
        return Err("SSH username is required.".to_string());
    }

    let method = creds
        .auth_method
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("auto");
    let passphrase = creds
        .ssh_key_passphrase
        .as_deref()
        .filter(|s| !s.is_empty());
    let explicit_key = creds
        .ssh_key_path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(expand_tilde);

    let mut attempts: Vec<String> = Vec::new();

    match method {
        "password" => {
            if creds.password.is_empty() {
                return Err("SSH password is required for password authentication.".to_string());
            }
            sess.userauth_password(user, &creds.password)
                .map_err(|e| format!("SSH password authentication failed for {user}: {e}"))?;
        }
        "ssh_agent" => {
            sess.userauth_agent(user)
                .map_err(|e| format!("SSH agent authentication failed for {user}: {e}"))?;
        }
        "ssh_key" => {
            let candidates = if let Some(k) = explicit_key {
                vec![k]
            } else {
                let found = default_ssh_key_candidates();
                if found.is_empty() {
                    return Err(
                        "No SSH private key found in ~/.ssh/ (specify a key path).".to_string()
                    );
                }
                found
            };
            for key in &candidates {
                match try_pubkey_auth(&sess, user, key, passphrase) {
                    Ok(()) => break,
                    Err(err) => attempts.push(err),
                }
            }
        }
        _ => {
            // "auto": explicit key -> ssh-agent -> default ~/.ssh keys -> password
            if let Some(key) = explicit_key {
                match try_pubkey_auth(&sess, user, &key, passphrase) {
                    Ok(()) => {}
                    Err(err) => attempts.push(err),
                }
            }
            if !sess.authenticated() {
                if let Err(e) = sess.userauth_agent(user) {
                    attempts.push(format!("SSH agent: {e}"));
                }
            }
            if !sess.authenticated() {
                for key in default_ssh_key_candidates() {
                    match try_pubkey_auth(&sess, user, &key, passphrase) {
                        Ok(()) => break,
                        Err(err) => attempts.push(err),
                    }
                }
            }
            if !sess.authenticated() && !creds.password.is_empty() {
                if let Err(e) = sess.userauth_password(user, &creds.password) {
                    attempts.push(format!("Password: {e}"));
                }
            }
        }
    }

    if !sess.authenticated() {
        let detail = if attempts.is_empty() {
            "No authentication method succeeded.".to_string()
        } else {
            attempts.join("; ")
        };
        return Err(format!("SSH authentication failed for {user}: {detail}"));
    }
    Ok(sess)
}

fn run_sudo_script(sess: &Session, password: &str, script: &str) -> Result<(i32, String), String> {
    let encoded = B64.encode(script.as_bytes());
    let cmd = if password.is_empty() {
        format!(
            "sudo -n sh -c 'export PATH=$PATH:/usr/local/bin:/usr/syno/bin:/usr/syno/sbin; echo {encoded} | base64 -d | sh'"
        )
    } else {
        format!(
            "sudo -S -p '' sh -c 'export PATH=$PATH:/usr/local/bin:/usr/syno/bin:/usr/syno/sbin; echo {encoded} | base64 -d | sh'"
        )
    };

    let mut channel = sess
        .channel_session()
        .map_err(|e| format!("Failed to open SSH channel: {e}"))?;
    channel
        .exec(&cmd)
        .map_err(|e| format!("Failed to execute remote command: {e}"))?;

    if !password.is_empty() {
        // Feed sudo password via stdin (never logged or saved)
        let pw_line = format!("{password}\n");
        channel
            .write_all(pw_line.as_bytes())
            .map_err(|e| format!("Failed to write sudo password: {e}"))?;
        channel.flush().ok();
    }
    channel.send_eof().ok();

    let mut stdout = String::new();
    channel.read_to_string(&mut stdout).ok();
    let mut stderr = String::new();
    channel.stderr().read_to_string(&mut stderr).ok();

    channel.wait_close().ok();
    let exit_code = channel.exit_status().unwrap_or(-1);

    let mut combined = stdout;
    if !stderr.trim().is_empty() {
        if !combined.is_empty() {
            combined.push('\n');
        }
        combined.push_str(&stderr);
    }
    Ok((exit_code, combined))
}

fn run_plain_script(sess: &Session, script: &str) -> Result<(i32, String), String> {
    let encoded = B64.encode(script.as_bytes());
    let cmd = format!(
        "sh -c 'export PATH=$PATH:/usr/local/bin:/usr/syno/bin:/usr/syno/sbin; echo {encoded} | base64 -d | sh'"
    );
    let mut channel = sess
        .channel_session()
        .map_err(|e| format!("Failed to open SSH channel: {e}"))?;
    channel
        .exec(&cmd)
        .map_err(|e| format!("Failed to execute remote command: {e}"))?;
    channel.send_eof().ok();

    let mut stdout = String::new();
    channel.read_to_string(&mut stdout).ok();
    let mut stderr = String::new();
    channel.stderr().read_to_string(&mut stderr).ok();

    channel.wait_close().ok();
    let exit_code = channel.exit_status().unwrap_or(-1);

    let mut combined = stdout;
    if !stderr.trim().is_empty() {
        if !combined.is_empty() {
            combined.push('\n');
        }
        combined.push_str(&stderr);
    }
    Ok((exit_code, combined))
}

pub fn test_connection(creds: &NasCredentials) -> Result<ConnectionInfo, String> {
    let sess = connect_ssh(creds)?;
    let (sudo_code, sudo_out) = run_sudo_script(&sess, &creds.password, "id -u")?;
    let can_sudo = sudo_code == 0 && sudo_out.trim() == "0";

    let info_script = "hostname; echo '---'; uname -a; echo '---'; uptime; echo '---'; grep -E 'productversion|buildnumber' /etc/VERSION 2>/dev/null | tr '\n' ' '";
    let (_, out) = if can_sudo {
        run_sudo_script(&sess, &creds.password, info_script)?
    } else {
        run_plain_script(&sess, info_script)?
    };
    let parts: Vec<&str> = out.split("---").map(str::trim).collect();
    Ok(ConnectionInfo {
        hostname: parts.first().copied().unwrap_or("unknown").to_string(),
        uname: parts.get(1).copied().unwrap_or("").to_string(),
        uptime: parts.get(2).copied().unwrap_or("").to_string(),
        dsm_version: parts.get(3).copied().unwrap_or("").to_string(),
        can_sudo,
    })
}

fn probe_script_for_category(category: &str) -> Option<&'static str> {
    match category {
        "backdoors" => Some(
            r#"
echo "=== NON-STANDARD BINARIES IN /usr/local/bin ==="
ls -la /usr/local/bin/ 2>/dev/null | grep -v "^l" | head -n 40
echo "=== CUSTOM SYSTEMD & RC.D ==="
ls -la /etc/systemd/system/*.service /usr/local/etc/rc.d/ 2>/dev/null
echo "=== /var/tmp & /volume1 SUSPICIOUS FILES ==="
ls -la /var/tmp/ 2>/dev/null
ls -la /volume1/ 2>/dev/null | grep -E "\.sh$|\.py$|\.log$|_h$" || true
echo "=== OUTBOUND ESTABLISHED CONNECTIONS ==="
(ss -tupn 2>/dev/null || netstat -tupn 2>/dev/null) | grep -E "ESTAB|SYN" | head -n 35
"#,
        ),
        "ports_firewall" => Some(
            r#"
echo "=== LISTENING TCP/UDP PORTS (NON-LOOPBACK) ==="
(ss -tulnp 2>/dev/null || netstat -tulnp 2>/dev/null) | grep -v "127\.0\.0\.1" | grep -v "::1:" | grep -v ":53 " | head -n 60
if [ "$(id -u)" -ne 0 ]; then
  echo "=== IPTABLES INPUT ==="
  echo "(iptables/ip6tables inspection requires root/sudo)"
else
  echo "=== IPTABLES INPUT ==="
  iptables -L INPUT -n -v 2>/dev/null | head -n 40
  echo "=== IPTABLES INPUT_FIREWALL (SYNOLOGY DSM) ==="
  iptables -L INPUT_FIREWALL -n -v 2>/dev/null | head -n 80 || true
  echo "=== IPTABLES DOS_PROTECT & VPN_SERVER_INPUT ==="
  iptables -L DOS_PROTECT -n -v 2>/dev/null | head -n 30 || true
  iptables -L VPN_SERVER_INPUT -n -v 2>/dev/null | head -n 30 || true
  echo "=== IP6TABLES INPUT & INPUT_FIREWALL ==="
  ip6tables -L INPUT -n -v 2>/dev/null | head -n 30 || true
  ip6tables -L INPUT_FIREWALL -n -v 2>/dev/null | head -n 80 || true
fi
echo "=== SYNOFIREWALL ==="
synofirewall --info 2>/dev/null || true
ls -la /usr/syno/etc/firewall.d/ 2>/dev/null || true
python3 - <<'PY' 2>/dev/null || true
import glob, json, os
base = "/usr/syno/etc/firewall.d"
if os.path.isdir(base):
    for p in sorted(glob.glob(os.path.join(base, "*.json"))):
        try:
            with open(p) as f:
                data = json.load(f)
            name = os.path.basename(p)
            if name == "firewall_settings.json":
                print(f"{name}: {json.dumps(data)}")
            elif isinstance(data, dict):
                policy = data.get("policy")
                rules = data.get("rules", [])
                print(f"{name}: name={data.get('name')} policy={policy} (1=Deny/DROP, 0=Allow) rules_count={len(rules) if isinstance(rules, list) else 'n/a'}")
        except Exception as e:
            print(f"{os.path.basename(p)}: unreadable ({e})")
PY
"#,
        ),
        "docker" => Some(
            r#"
echo "=== DOCKER CONTAINERS ==="
docker ps -a --format "table {{.Names}}\t{{.Image}}\t{{.Status}}\t{{.Ports}}" 2>/dev/null
echo "=== DOCKER SECURITY & COMPOSE CONFIG ==="
docker ps -q 2>/dev/null | xargs -r docker inspect --format "{{.Name}} | Image={{.Config.Image}} | Priv={{.HostConfig.Privileged}} | Net={{.HostConfig.NetworkMode}} | User={{.Config.User}} | SecOpt={{.HostConfig.SecurityOpt}} | ReadOnly={{.HostConfig.ReadonlyRootfs}} | Project={{index .Config.Labels \"com.docker.compose.project\"}} | Compose={{index .Config.Labels \"com.docker.compose.project.config_files\"}} | Mounts={{range .Mounts}}{{.Source}}:{{.Destination}}({{.RW}}) {{end}}" 2>/dev/null
echo "=== DOCKER RUNNING PROCESS UIDS (docker top) ==="
for c in $(docker ps --format '{{.Names}}' 2>/dev/null); do
  echo "--- $c ---"
  docker top "$c" -o uid,pid,cmd 2>/dev/null | head -n 6
done
echo "=== DOCKER NON-ROOT UID/GID ENV VARS ==="
docker ps -q 2>/dev/null | xargs -r docker inspect --format "{{.Name}}: {{range .Config.Env}}{{println .}}{{end}}" 2>/dev/null | grep -E "^/|^(UID|GID|PUID|PGID|USER_UID|USER_GID)=" | grep -B1 -E "^(UID|GID|PUID|PGID|USER_UID|USER_GID)=" || true
echo "=== DOCKER COMPOSE & ENV PERMISSIONS ==="
find /volume1/docker -maxdepth 3 \( -name "docker-compose*.yml" -o -name "compose*.yml" -o -name ".env*" \) -exec ls -la {} + 2>/dev/null
echo "=== WEAK/EMPTY SENSITIVE ENV NAMES (VALUES REDACTED) ==="
docker ps -q 2>/dev/null | xargs -r docker inspect --format "{{.Name}}: {{range .Config.Env}}{{println .}}{{end}}" 2>/dev/null | grep -iE "pass|secret|token|key|auth|admin|db_" | awk -F= '{
  val=$2; flag="";
  if (length(val) < 8 && length(val) > 0) flag="[SHORT:<8]";
  if (tolower(val) ~ /^(admin|password|123456|odoo|postgres|secret|changeme)$/) flag="[DEFAULT/WEAK]";
  if (flag != "") print $1 "=*** " flag;
  else if (length(val) == 0) print $1 "=[EMPTY]";
}'
"#,
        ),
        "anonymous_web" => Some(
            r#"
echo "=== REVERSE PROXY RULES ==="
python3 -c '
import json
d = json.load(open("/usr/syno/etc/www/ReverseProxy.json"))
for k,v in d.items():
    if isinstance(v, dict):
        f, b = v.get("frontend", {}), v.get("backend", {})
        print(f"{v.get(\"description\")} | {f.get(\"fqdn\")}:{f.get(\"port\")} (proto={f.get(\"protocol\")}) -> {b.get(\"fqdn\")}:{b.get(\"port\")}")
' 2>/dev/null || true
echo "=== WEB STATION ALIASES & ACL INCLUDES (.w3conf) ==="
grep -HnE "location |allow |deny |include .*\.acl\." /usr/local/etc/nginx/conf.d-available/*.w3conf /usr/local/etc/nginx/conf.d/.acl.*.conf 2>/dev/null | head -n 80 || true
echo "=== WEB STATION PORTAL ACLS (Portal.json) ==="
python3 -c '
import json, os
acls = {}
if os.path.exists("/usr/syno/etc/www/AccessControl.json"):
    for k, v in json.load(open("/usr/syno/etc/www/AccessControl.json")).items():
        if isinstance(v, dict):
            acls[k] = v.get("name", k)
if os.path.exists("/usr/syno/etc/packages/WebStation/Portal.json"):
    for k, v in json.load(open("/usr/syno/etc/packages/WebStation/Portal.json")).items():
        if isinstance(v, dict):
            acl_id = v.get("acl")
            acl_name = acls.get(acl_id, acl_id) if acl_id else "NONE"
            print(f"portal={k} | alias={v.get(\"alias\")} | fqdn={v.get(\"fqdn\")} | acl={acl_name}")
' 2>/dev/null || true
PHPMYADMIN_CODE=$(curl -sk -o /dev/null -w "%{http_code}" --max-time 2 https://127.0.0.1/phpMyAdmin/ 2>/dev/null || echo "000")
[ "$PHPMYADMIN_CODE" != "000" ] && echo "FACT: LOCAL_PHPMYADMIN_HTTPS_CODE=$PHPMYADMIN_CODE (403 indicates ACL blocking non-LAN)"
echo "=== NGINX CONFIG TEST ==="
nginx -t 2>&1 | tail -n 5 || true
echo "=== WEB STATION ARCHIVES / SENSITIVE FILES ==="
ls -la /volume1/web/ 2>/dev/null | grep -iE "\.zip$|\.tar|\.gz$|\.sql$|\.bak$|\.env|backup" || true
echo "=== WEB SERVER DIRECTORY BROWSING & WEB FILE ACCESS ==="
python3 - <<'PY'
import glob, json, os, re, stat

web_roots = set()
for p in glob.glob("/volume*/web"):
    if os.path.isdir(p):
        web_roots.add(os.path.realpath(p))

# Discover Apache DocumentRoots and Indexes directives
apache_confs = sorted(
    glob.glob("/usr/local/etc/apache24/sites-enabled/*.conf")
    + glob.glob("/usr/local/etc/apache24/conf/*.conf")
)
indexes_enabled_roots = set()
for cf in apache_confs:
    try:
        txt = open(cf, "r", errors="ignore").read()
    except Exception:
        continue
    doc_roots = re.findall(r'(?im)^\s*DocumentRoot\s+"?([^"\s]+)"?', txt)
    for dr in doc_roots:
        if os.path.isdir(dr):
            web_roots.add(os.path.realpath(dr))
    # Check for Options containing Indexes (and not -Indexes)
    has_indexes = False
    for opt_line in re.findall(r'(?im)^\s*Options\s+([^\r\n#]+)', txt):
        tokens = opt_line.split()
        if any(t.lstrip("+").lower() == "indexes" for t in tokens if not t.startswith("-")):
            has_indexes = True
    if has_indexes:
        print(f"APACHE_INDEXES_ENABLED: {cf} (DocumentRoots: {', '.join(doc_roots) or 'global'})")
        for dr in doc_roots:
            if os.path.isdir(dr):
                indexes_enabled_roots.add(os.path.realpath(dr))

# Discover nginx autoindex on
for cf in sorted(
    glob.glob("/usr/local/etc/nginx/conf.d*/*.conf")
    + glob.glob("/usr/local/etc/nginx/sites-enabled/*")
):
    try:
        txt = open(cf, "r", errors="ignore").read()
        if re.search(r'(?im)^\s*autoindex\s+on\s*;', txt):
            print(f"NGINX_AUTOINDEX_ON: {cf}")
    except Exception:
        pass

# Discover Web Station VirtualHost roots
for vh in ("/usr/syno/etc/packages/WebStation/VirtualHost.json", "/usr/syno/etc/www/VirtualHost.json"):
    if os.path.isfile(vh):
        try:
            data = json.load(open(vh))
            for _, v in (data.items() if isinstance(data, dict) else []):
                if isinstance(v, dict) and v.get("root") and os.path.isdir(v["root"]):
                    web_roots.add(os.path.realpath(v["root"]))
        except Exception:
            pass

def has_disable_indexes_htaccess(dirpath, root):
    cur = dirpath
    while True:
        ht = os.path.join(cur, ".htaccess")
        if os.path.isfile(ht):
            try:
                txt = open(ht, "r", errors="ignore").read()
                if re.search(r'(?i)\bOptions\b[^\r\n]*-Indexes\b', txt):
                    return True
            except Exception:
                pass
        if cur == root or os.path.dirname(cur) == cur:
            break
        cur = os.path.dirname(cur)
    return False

index_files = {"index.html", "index.htm", "index.php", "default.html", "default.htm"}
exposed_dirs = []
perm_issues = []
checked_entries = 0

for root in sorted(web_roots):
    root_has_indexes = any(
        root == ir or root.startswith(ir + os.sep) for ir in indexes_enabled_roots
    )
    for cur, dirs, files in os.walk(root, followlinks=False):
        rel = os.path.relpath(cur, root)
        depth = 0 if rel == "." else rel.count(os.sep) + 1
        if depth > 3:
            dirs[:] = []
            continue
        dirs[:] = [d for d in sorted(dirs) if not d.startswith(".git")]
        try:
            st = os.stat(cur)
            mode = stat.S_IMODE(st.st_mode)
            if mode & 0o002:
                perm_issues.append(f"DIR_WORLD_WRITABLE {cur} mode={oct(mode)}")
            elif not (mode & 0o005):
                perm_issues.append(f"DIR_NO_WEB_TRAVERSE {cur} mode={oct(mode)}")
        except Exception:
            pass

        lower_files = {f.lower() for f in files}
        if root_has_indexes and files and not (lower_files & index_files):
            if not has_disable_indexes_htaccess(cur, root):
                exposed_dirs.append(f"DIR_LISTING_RISK: {cur} ({len(files)} files, no index.*, no Options -Indexes)")

        for fn in sorted(files):
            checked_entries += 1
            if checked_entries > 3000:
                break
            fp = os.path.join(cur, fn)
            try:
                st = os.lstat(fp)
                if stat.S_ISLNK(st.st_mode):
                    continue
                mode = stat.S_IMODE(st.st_mode)
                if mode & 0o002:
                    perm_issues.append(f"FILE_WORLD_WRITABLE {fp} mode={oct(mode)}")
                elif not (mode & 0o004):
                    perm_issues.append(f"FILE_NO_OTHER_READ {fp} mode={oct(mode)}")
            except Exception:
                pass
        if checked_entries > 3000:
            break

for line in exposed_dirs[:30]:
    print(line)
for line in perm_issues[:40]:
    print(line)
if not exposed_dirs and not perm_issues:
    print(f"FACT: WEB_ACCESS_PERMS_AND_INDEXING_OK (checked_roots={len(web_roots)}, files={checked_entries})")
PY
echo "=== NON-LOOPBACK WEB PORT ANON PROBES ==="
SOCKETS=$(ss -tuln 2>/dev/null || netstat -tuln 2>/dev/null)
for p in 5000 8005 8006 8069 8084 9000 9001 9002 9003 3199 3456 4292 5471; do
  if echo "$SOCKETS" | grep -E ":$p\b" | grep -qvE "127\.0\.0\.1:|::1:"; then
    code=$(curl -sk -o /dev/null -w "%{http_code}" --max-time 2 http://127.0.0.1:$p/ 2>/dev/null || echo "ERR")
    [ "$code" != "000" ] && echo "NON_LOOPBACK_PORT:$p -> HTTP $code (check firewall/reverse-proxy/auth)"
  elif echo "$SOCKETS" | grep -qE "(127\.0\.0\.1|::1):$p\b"; then
    echo "FACT: 127.0.0.1:$p is LOOPBACK_ONLY (not reachable from LAN/WAN)"
  fi
done
"#,
        ),
        "permissions_users" => Some(
            r#"
echo "=== SSHD CONFIG & LIVE SOCKETS ==="
grep -E "^(Port|PermitRootLogin|PasswordAuthentication|PubkeyAuthentication|MaxAuthTries)" /etc/ssh/sshd_config 2>/dev/null
(ss -tulnp 2>/dev/null || netstat -tulnp 2>/dev/null) | grep sshd || true
echo "=== ADMIN & GUEST STATUS ==="
synouser --get admin 2>/dev/null | grep -E "User Name|Expired" || true
synouser --get guest 2>/dev/null | grep -E "User Name|Expired" || true
echo "=== SMB GUEST FLAGS ==="
grep -E "^\[|guest ok" /etc/samba/smb.share.conf 2>/dev/null | head -n 50
echo "=== NFS EXPORTS ==="
cat /etc/exports 2>/dev/null
echo "=== WEB FOLDER & FILE PERMISSIONS & OWNERSHIP ==="
python3 - <<'PY'
import glob, grp, json, os, pwd, stat

web_roots = set()
for p in glob.glob("/volume*/web"):
    if os.path.isdir(p):
        web_roots.add(os.path.realpath(p))

for vh in ("/usr/syno/etc/packages/WebStation/VirtualHost.json", "/usr/syno/etc/www/VirtualHost.json"):
    if os.path.isfile(vh):
        try:
            data = json.load(open(vh))
            for _, v in (data.items() if isinstance(data, dict) else []):
                if isinstance(v, dict) and v.get("root") and os.path.isdir(v["root"]):
                    web_roots.add(os.path.realpath(v["root"]))
        except Exception:
            pass

static_exts = {
    ".html", ".htm", ".css", ".js", ".mjs", ".png", ".jpg", ".jpeg",
    ".gif", ".svg", ".webp", ".ico", ".json", ".txt", ".xml", ".pdf",
    ".woff", ".woff2", ".ttf", ".eot", ".map",
}
standard_groups = {"users", "http", "administrators", "root"}

def fmt_owner(st):
    try:
        u = pwd.getpwuid(st.st_uid).pw_name
        u_unmapped = False
    except KeyError:
        u = str(st.st_uid)
        u_unmapped = True
    try:
        g = grp.getgrgid(st.st_gid).gr_name
        g_unmapped = False
    except KeyError:
        g = str(st.st_gid)
        g_unmapped = True
    return u, g, u_unmapped, g_unmapped

if not web_roots:
    print("(no /volume*/web or WebStation VirtualHost roots found)")
else:
    findings = []
    checked = 0
    for root in sorted(web_roots):
        print(f"--- WEB_ROOT: {root} ---")
        try:
            for entry in sorted(os.listdir(root))[:40]:
                ep = os.path.join(root, entry)
                st = os.lstat(ep)
                u, g, _, _ = fmt_owner(st)
                kind = "d" if stat.S_ISDIR(st.st_mode) else "-"
                print(f"  {kind} {oct(stat.S_IMODE(st.st_mode))} {u}:{g} {ep}")
        except Exception as e:
            print(f"  (unreadable root {root}: {e})")

        for cur, dirs, files in os.walk(root, followlinks=False):
            rel = os.path.relpath(cur, root)
            depth = 0 if rel == "." else rel.count(os.sep) + 1
            if depth > 4:
                dirs[:] = []
                continue
            dirs[:] = [d for d in sorted(dirs) if d not in (".git", "node_modules")]

            items = [(cur, True)] + [(os.path.join(cur, f), False) for f in sorted(files)]
            for path, is_dir in items:
                checked += 1
                if checked > 3000:
                    break
                try:
                    st = os.lstat(path)
                except Exception:
                    continue
                if stat.S_ISLNK(st.st_mode):
                    continue
                mode = stat.S_IMODE(st.st_mode)
                u, g, u_unmapped, g_unmapped = fmt_owner(st)
                flags = []
                if st.st_uid == 0 and path != root:
                    flags.append("ROOT_OWNED")
                if u_unmapped:
                    flags.append(f"UNMAPPED_UID({u})")
                if g_unmapped or g not in standard_groups:
                    flags.append(f"NON_STANDARD_GROUP({g})")
                if mode & 0o002:
                    flags.append("WORLD_WRITABLE")
                if mode & 0o020 and g == "users":
                    flags.append("GROUP_WRITABLE_USERS")
                if is_dir:
                    if not (mode & 0o005):
                        flags.append("DIR_NOT_WEB_READABLE")
                else:
                    if not (mode & 0o004):
                        flags.append("FILE_NOT_WEB_READABLE")
                    ext = os.path.splitext(path)[1].lower()
                    if ext in static_exts and (mode & 0o111):
                        flags.append("STATIC_FILE_EXECUTABLE")
                if flags:
                    findings.append(f"{path} | owner={u}:{g} | mode={oct(mode)} | flags={','.join(flags)}")
            if checked > 3000:
                break

    if findings:
        print(f"--- WEB_PERMISSION_ISSUES ({len(findings)} found, showing up to 50) ---")
        for line in findings[:50]:
            print(line)
    else:
        print(f"FACT: WEB_FOLDER_OWNERSHIP_AND_PERMISSIONS_OK (checked={checked})")
PY
"#,
        ),
        "secrets_leakage" => Some(
            r#"
echo "=== WORLD-READABLE/WRITABLE CONFIGS IN /volume1/docker & /volume1/web ==="
find /volume1/docker /volume1/web -maxdepth 3 \( -name "*.env*" -o -name "docker-compose*.yml" -o -name "configuration.php" -o -name "app.ini" \) -perm -004 -exec ls -la {} + 2>/dev/null | head -n 40
echo "=== .git FOLDERS IN /volume1/web ==="
find /volume1/web -maxdepth 3 -name ".git" 2>/dev/null
"#,
        ),
        "storage_capacity" => Some(
            r#"
echo "=== FILESYSTEM & VOLUME CAPACITY (df -h) ==="
df -h 2>/dev/null
echo "=== ROOT PARTITION LARGEST DIRECTORIES (EXCLUDING /volume* & VIRTUAL FS) ==="
cd / && du -ch --exclude=./dev --exclude=./run --exclude=./sys --exclude=./tmp --exclude=./proc --exclude='./volume*' . 2>/dev/null | sort -h | tail -n 50
echo "=== COMMON ROOT / SYSTEM CACHES ==="
du -sh /root/.npm /root/.cache /var/log/journal 2>/dev/null || true
"#,
        ),
        "dsm_logs_config" => Some(
            r#"
echo "=== DSM VERSION & SECURITY SETTINGS (synoinfo.conf) ==="
cat /etc.defaults/VERSION 2>/dev/null || true
grep -iE "^(run_https|https_redirect|hsts|autoblock|enable_autoblock|pass_strength|otp|two_factor|security|ssh_port|support_ssh|admin_port)" /etc/synoinfo.conf 2>/dev/null | head -n 60
OTP_OPT=$(grep -m1 '^otp_enforce_option=' /etc/synoinfo.conf 2>/dev/null | cut -d= -f2- | tr -d '"'\'' ')
case "$OTP_OPT" in
  user) echo "FACT: OTP_ENFORCE_OPTION=user (DSM UI: All users — 2FA is MANDATORY for all users including admins)" ;;
  admin) echo "FACT: OTP_ENFORCE_OPTION=admin (DSM UI: Administrator group users — 2FA is MANDATORY for admins)" ;;
  custom) echo "FACT: OTP_ENFORCE_OPTION=custom (DSM UI: Specific users or groups)" ;;
  ""|none) echo "FACT: OTP_ENFORCE_OPTION=${OTP_OPT:-unset} (DSM UI: 2FA is NOT enforced — optional per user)" ;;
  *) echo "FACT: OTP_ENFORCE_OPTION=$OTP_OPT" ;;
esac
echo "=== LOCAL USERS (synouser) ==="
synouser --enum local 2>/dev/null | head -n 40
echo "=== SMB PROTOCOL & SIGNING ==="
grep -iE "^(min protocol|max protocol|server min protocol|server max protocol|server signing|smb encrypt)" /etc/samba/smb.conf 2>/dev/null | head -n 30
echo "=== SCHEDULED TASKS & CRONTAB ==="
cat /etc/crontab 2>/dev/null | grep -v "^#" | head -n 40
ls -la /usr/syno/etc/scheduled_tasks/ 2>/dev/null | head -n 30
echo "=== AUTOBLOCK DB STATUS ==="
ls -lh /etc/synoautoblock.db 2>/dev/null || true
AB_COUNT=$(sqlite3 /etc/synoautoblock.db "SELECT COUNT(*) FROM AutoBlockIP;" 2>/dev/null || echo "UNKNOWN")
echo "FACT: AUTOBLOCK_BLOCKED_IPS=$AB_COUNT"
echo "=== NOTIFICATION / SMTP ERRORS ==="
grep -iE "synonotify|abnormalloginmail|SYNO\.Core\.Notif|535 5\.7\.8|SLIBPluginSDKInit" /var/log/messages /var/log/synolog/*.log 2>/dev/null | tail -n 25 || true
echo "=== AUTH & INTRUSION LOGS (RECENT FAILED/ACCEPTED) ==="
grep -iE "Failed password|Invalid user|Accepted |authentication failure|blocked|autoblock" /var/log/auth.log /var/log/messages /var/log/synolog/*.log 2>/dev/null | tail -n 80
"#,
        ),
        "tls_crypto" => Some(
            r#"
echo "=== SSHD CRYPTO & ALGORITHMS ==="
grep -iE "^(Ciphers|MACs|KexAlgorithms|HostKeyAlgorithms|Protocol)" /etc/ssh/sshd_config 2>/dev/null || echo "(default sshd crypto algorithms in use)"
echo "=== SYNOLOGY TLS CERTIFICATES EXPIRY ==="
for cert in /usr/syno/etc/certificate/*/*/cert.pem /usr/syno/etc/certificate/system/default/cert.pem; do
  if [ -f "$cert" ]; then
    echo "--- $cert ---"
    openssl x509 -in "$cert" -noout -subject -issuer -dates 2>/dev/null
  fi
done | head -n 60
echo "=== LOCAL HTTPS TLS CHECK (5001/443) ==="
for p in 443 5001; do
  echo | timeout 3 openssl s_client -connect 127.0.0.1:$p 2>/dev/null | grep -E "Protocol|Cipher|Verify return code" | head -n 5
done
"#,
        ),
        "packages_kernel" => Some(
            r#"
echo "=== INSTALLED DSM PACKAGES ==="
synopkg list 2>/dev/null | head -n 60
echo "=== LOCAL DB SOCKETS (MariaDB/Postgres) ==="
(ss -tulnp 2>/dev/null || netstat -tulnp 2>/dev/null) | grep -E ":(3306|3307|5432)\b" || true
echo "=== THIRD-PARTY PACKAGE CGI AUTH CHECKS ==="
grep -HnE "syno_cgi|usr_priv|app_priv|isAdmin" /var/packages/*/target/ui/*.cgi 2>/dev/null | head -n 30 || true
echo "FACT: PACKAGES_WITH_CGI_AUTH=$(grep -lE 'syno_cgi|usr_priv|app_priv|isAdmin' /var/packages/*/target/ui/*.cgi 2>/dev/null | tr '\n' ' ')"
echo "=== LEGACY / RISKY SERVICES IN synoinfo.conf ==="
grep -iE "^(enable_telnet|enable_ftp|ftp_port|enable_rsync|support_snmp|snmp|upnp|quickconnect)" /etc/synoinfo.conf 2>/dev/null | head -n 40
echo "=== KERNEL SYSCTL HARDENING ==="
sysctl net.ipv4.ip_forward net.ipv4.conf.all.accept_redirects net.ipv4.conf.all.rp_filter kernel.randomize_va_space 2>/dev/null
"#,
        ),
        "ransomware_backup" => Some(
            r#"
echo "=== BTRFS SNAPSHOTS & BACKUP CONFIG ==="
ls -la /volume*/@sharesnap /volume*/@snapshot 2>/dev/null | head -n 60
echo "=== SNAPSHOT SCHEDULE & IMMUTABILITY (WORM) ==="
grep -H -E "^(schedule_snapshot|worm_lock)=" /volume*/@sharesnap/*.meta 2>/dev/null | head -n 60
echo "=== HYPER BACKUP CONFIG ==="
for bf in /usr/syno/etc/packages/HyperBackup/synobackup.conf /var/packages/HyperBackup/etc/synobackup.conf /usr/syno/etc/synobackup.conf; do
  if [ -s "$bf" ]; then
    echo "--- $bf ---"
    grep -E "^\[|type=|target=|schedule=" "$bf" 2>/dev/null | head -n 50
    break
  fi
done
echo "=== SSH AUTHORIZED KEYS ==="
for kf in /root/.ssh/authorized_keys /var/services/homes/*/.ssh/authorized_keys; do
  if [ -f "$kf" ]; then
    echo "--- $kf ---"
    awk '{print $1, substr($2,1,24)"...", $3}' "$kf" 2>/dev/null | head -n 20
  fi
done
echo "=== RANSOMWARE INDICATOR CHECK (TOP-LEVEL /volume*) ==="
find /volume* -maxdepth 2 -type f \( -iname "*README_FOR_DECRYPT*" -o -iname "*HELP_DECRYPT*" -o -iname "*.locked" -o -iname "*.c3rb3r" -o -iname "*.L0CK3D" \) 2>/dev/null | head -n 30
"#,
        ),
        "database_security" => Some(
            r##"
echo "=== DATABASE LISTENING SOCKETS (SQL & NoSQL) ==="
(ss -tulnp 2>/dev/null || netstat -tulnp 2>/dev/null) | grep -E ":(3306|3307|5432|6379|27017|11211|9200|1433)\b" || echo "(no standard DB ports listening on host)"

echo "=== DOCKER DATABASE / CACHE / ADMIN CONTAINERS ==="
docker ps -a --format "{{.Names}}\t{{.Image}}\t{{.Status}}\t{{.Ports}}" 2>/dev/null | grep -iE "maria|mysql|postgres|pg|redis|mongo|memcache|elastic|opensearch|sqlite|adminer|phpmyadmin|pgadmin" || echo "(no matching DB containers)"

echo "=== WEB STATION & DOCKER DB CREDENTIAL HYGIENE (VALUES REDACTED) ==="
python3 - <<'PY' 2>/dev/null || true
import os, re, glob

WEAK = {
    "admin", "password", "123456", "12345678", "123456789", "qwerty",
    "root", "postgres", "mariadb", "mysql", "odoo", "redis", "mongo",
    "secret", "changeme", "default", "test", "guest", "pass", "letmein"
}

def classify_secret(val):
    v = val.strip().strip('"').strip("'")
    if not v or v.startswith("${"):
        return "[EMPTY]" if not v else "[ENV_VAR_REF]"
    if v.lower() in WEAK:
        return f"[DEFAULT/WEAK len={len(v)}]"
    if len(v) < 12:
        return f"[SHORT:<12 len={len(v)}]"
    return f"[OK len={len(v)}]"

def scan_kv_file(path):
    try:
        with open(path, "r", errors="ignore") as f:
            lines = f.readlines()
    except Exception:
        return
    for line in lines:
        s = line.strip()
        if not s or s.startswith("#") or s.startswith("//"):
            continue
        # .env / yaml key=value or key: value
        m = re.match(r'^([A-Za-z0-9_]*(?:DB_USER|DB_USERNAME|DB_PASS|DB_PASSWORD|MYSQL_USER|MYSQL_PASSWORD|MYSQL_ROOT_PASSWORD|MARIADB_USER|MARIADB_PASSWORD|MARIADB_ROOT_PASSWORD|POSTGRES_USER|POSTGRES_PASSWORD|REDIS_PASSWORD|MONGO_INITDB_ROOT_USERNAME|MONGO_INITDB_ROOT_PASSWORD|POSTGRES_HOST_AUTH_METHOD|MYSQL_ALLOW_EMPTY_PASSWORD|MARIADB_ALLOW_EMPTY_PASSWORD))\s*[:=]\s*(.+)$', s, re.I)
        if m:
            k, v = m.group(1), m.group(2).split("#")[0].strip().strip('"').strip("'")
            if any(x in k.upper() for x in ("PASS", "SECRET")):
                print(f"{path} | {k}={classify_secret(v)}")
            else:
                print(f"{path} | {k}={v}")
            continue
        # PHP define('DB_USER', '...') / $cfg['Servers'][$i]['AllowNoPassword']
        pm = re.search(r"define\(\s*['\"](DB_USER|DB_PASSWORD|DB_HOST)['\"]\s*,\s*['\"]([^'\"]*)['\"]", s)
        if pm:
            k, v = pm.group(1), pm.group(2)
            if "PASS" in k:
                print(f"{path} | {k}={classify_secret(v)}")
            else:
                print(f"{path} | {k}={v}")
        pma = re.search(r"(AllowNoPassword|AllowRoot|blowfish_secret)\s*['\"]?\]?\s*=\s*([^;]+);", s)
        if pma:
            k, v = pma.group(1), pma.group(2).strip().strip("'\"")
            if k == "blowfish_secret":
                print(f"{path} | {k}={classify_secret(v)}")
            else:
                print(f"{path} | {k}={v}")

paths = []
for base, maxd in [("/volume1/web", 4), ("/volume1/docker", 3)]:
    if not os.path.isdir(base):
        continue
    for root, dirs, files in os.walk(base):
        depth = root[len(base):].count(os.sep)
        if depth >= maxd:
            dirs[:] = []
            continue
        for fn in files:
            if fn in ("wp-config.php", "configuration.php", "config.inc.php", "app.ini") or fn.startswith(".env") or (fn.startswith("docker-compose") and fn.endswith((".yml", ".yaml"))) or (fn.startswith("compose") and fn.endswith((".yml", ".yaml"))):
                paths.append(os.path.join(root, fn))

for p in sorted(set(paths))[:120]:
    scan_kv_file(p)
PY

echo "=== DSM MARIADB / POSTGRES CONFIG FLAGS ==="
for cnf in /var/packages/MariaDB*/etc/my.cnf /usr/syno/etc/packages/MariaDB*/my.cnf /etc/mysql/my.cnf; do
  if [ -f "$cnf" ]; then
    echo "--- $cnf ---"
    grep -iE "^(bind-address|port|local_infile|secure_file_priv|require_secure_transport|skip-networking)" "$cnf" 2>/dev/null || true
  fi
done
for pg in /etc/postgresql/*/main/pg_hba.conf /var/packages/PostgreSQL*/etc/pg_hba.conf /volume1/docker/*/*postgres*/pg_hba.conf; do
  if [ -f "$pg" ]; then
    echo "--- $pg ---"
    grep -vE "^\s*(#|$)" "$pg" 2>/dev/null | head -n 30
  fi
done

echo "=== LIVE DSM MARIADB ACCOUNT AUDIT (HASHES EXCLUDED) ==="
MYSQL_BIN=$(command -v mysql || command -v mariadb || find /var/packages/MariaDB*/target/usr/bin -name mysql 2>/dev/null | head -n 1)
if [ -n "$MYSQL_BIN" ]; then
  $MYSQL_BIN -NBe "SELECT User, Host, plugin, IF(authentication_string='' AND Password='', 'EMPTY_PASS', 'HAS_PASS') AS pw_state FROM mysql.user;" 2>/dev/null || \
  $MYSQL_BIN -NBe "SELECT User, Host, plugin, IF(authentication_string='', 'EMPTY_PASS', 'HAS_PASS') AS pw_state FROM mysql.user;" 2>/dev/null || \
  echo "(MariaDB socket auth not available without DB password)"
  $MYSQL_BIN -NBe "SHOW DATABASES LIKE 'test';" 2>/dev/null || true
else
  echo "(No local mysql/mariadb CLI found)"
fi

echo "=== DOCKER REDIS AUTH CHECK ==="
for rc in $(docker ps --format '{{.Names}} {{.Image}}' 2>/dev/null | awk 'tolower($2) ~ /redis/ {print $1}'); do
  pong=$(docker exec "$rc" redis-cli PING 2>/dev/null || true)
  if [ "$pong" = "PONG" ]; then
    echo "FACT: REDIS_NO_AUTH container=$rc (responded PONG without password)"
  else
    echo "REDIS_AUTH_REQUIRED container=$rc"
  fi
done

echo "=== EXPOSED SQL DUMPS, SQLITE FILES & DB DATA PERMISSIONS ==="
find /volume1/web -maxdepth 4 -type f \( -iname "*.sql" -o -iname "*.sql.gz" -o -iname "*.dump" -o -iname "*.sqlite" -o -iname "*.sqlite3" -o -iname "*.db" \) -exec ls -la {} + 2>/dev/null | head -n 40
find /volume1/docker -maxdepth 3 -type f \( -iname "*.sql" -o -iname "*.sql.gz" -o -iname "*.dump" \) -perm -004 -exec ls -la {} + 2>/dev/null | head -n 30
find /volume1/docker -maxdepth 3 -type d \( -iname "*mysql*" -o -iname "*mariadb*" -o -iname "*postgres*" -o -iname "*mongo*" -o -iname "*redis*" \) -perm -005 -exec ls -ld {} + 2>/dev/null | head -n 30
"##,
        ),
        "scheduled_tasks" => Some(
            r##"
echo "=== CRONTAB & CRON DIRECTORIES ==="
cat /etc/crontab 2>/dev/null | grep -vE "^\s*(#|$)" | head -n 60
for d in /etc/cron.d /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly /var/spool/cron/crontabs; do
  if [ -d "$d" ]; then
    echo "--- $d ---"
    ls -la "$d" 2>/dev/null | head -n 40
    for f in "$d"/*; do
      [ -f "$f" ] && echo "[$f]" && grep -vE "^\s*(#|$)" "$f" 2>/dev/null | head -n 30
    done
  fi
done
[ -f /etc/rc.local ] && echo "=== /etc/rc.local ===" && cat /etc/rc.local 2>/dev/null | head -n 40

echo "=== SYNOLOGY TASK SCHEDULER & SCRIPT INTEGRITY ==="
python3 - <<'PY' 2>/dev/null || true
import datetime, glob, hashlib, json, os, pwd, grp, re, sqlite3, stat

SUSPICIOUS_RE = [
    ("PIPE_TO_SHELL", re.compile(r'(curl|wget)\b[^|\n]*\|\s*(sh|bash|ash|dash|python)', re.I)),
    ("BASE64_DECODE", re.compile(r'base64\s+(-d|--decode)', re.I)),
    ("EVAL_EXEC", re.compile(r'\beval\b', re.I)),
    ("REVERSE_SHELL", re.compile(r'(/dev/tcp/|/dev/udp/|\bnc\b[^\n]*-e\b|mkfifo\s+)', re.I)),
    ("INLINE_INTERPRETER", re.compile(r'\b(python[23]?|perl|ruby|php)\s+-[ce]\b', re.I)),
    ("SSH_KEY_MOD", re.compile(r'authorized_keys', re.I)),
    ("ACCOUNT_MOD", re.compile(r'\b(synouser|useradd|usermod|adduser|chpasswd)\b', re.I)),
    ("SETUID_CHMOD", re.compile(r'chmod\s+[+0-7]*s', re.I)),
    ("MARKER_GUARD_COMMENT", re.compile(r'#\s*i\d{4,}\b')),
    ("EXTERNAL_URL", re.compile(r'https?://[^\s\'"`<>]+', re.I)),
]
SECRET_LINE_RE = re.compile(r'(pass(word)?|token|secret|api[_-]?key|auth)\s*=', re.I)
PATH_RE = re.compile(r'(/[A-Za-z0-9_.\-/]+\.(?:sh|py|pl|rb|php)|/(?:volume\d+|root|usr/local|etc/cron\.[^/]+)/[A-Za-z0-9_.\-/]+)')

discovered_paths = set()

# 1. Inspect Synology esynoscheduler.db
db_path = "/usr/syno/etc/esynoscheduler/esynoscheduler.db"
if os.path.isfile(db_path):
    print("--- esynoscheduler.db ---")
    try:
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
        cur = conn.cursor()
        cols = [r[1] for r in cur.execute("PRAGMA table_info(task)").fetchall()]
        want = [c for c in ("task_name", "owner", "enable", "type", "cmd", "extra") if c in cols]
        if want:
            for row in cur.execute(f"SELECT {', '.join(want)} FROM task"):
                rec = dict(zip(want, row))
                cmd_text = str(rec.get("cmd") or "")
                extra_text = str(rec.get("extra") or "")
                if not cmd_text and extra_text:
                    try:
                        ej = json.loads(extra_text)
                        cmd_text = str(ej.get("script") or ej.get("cmd") or "")
                    except Exception:
                        pass
                for m in PATH_RE.findall(cmd_text):
                    discovered_paths.add(m)
                redacted_cmd = SECRET_LINE_RE.sub(lambda mm: mm.group(1) + "=***", cmd_text).replace("\n", " ; ")
                print(f"TASK={rec.get('task_name')} | owner={rec.get('owner')} | enable={rec.get('enable')} | type={rec.get('type')} | cmd={redacted_cmd[:220]}")
        conn.close()
    except Exception as e:
        print(f"(esynoscheduler.db read error: {e})")

# 2. Inspect /usr/syno/etc/scheduled_tasks/
st_dir = "/usr/syno/etc/scheduled_tasks"
if os.path.isdir(st_dir):
    print("--- /usr/syno/etc/scheduled_tasks ---")
    for p in sorted(glob.glob(os.path.join(st_dir, "*"))):
        if os.path.isfile(p):
            try:
                txt = open(p, "r", errors="ignore").read(16384)
                for m in PATH_RE.findall(txt):
                    discovered_paths.add(m)
                summary = [ln.strip() for ln in txt.splitlines() if any(k in ln.lower() for k in ("name=", "owner=", "enable=", "cmd=", "script="))]
                print(f"{os.path.basename(p)}: " + " | ".join(summary[:6]))
            except Exception:
                pass

# 3. Collect script paths from cron files and standard script dirs
for cf in ["/etc/crontab", "/etc/rc.local"] + glob.glob("/etc/cron.d/*") + glob.glob("/var/spool/cron/crontabs/*"):
    if os.path.isfile(cf):
        try:
            for ln in open(cf, "r", errors="ignore"):
                if ln.strip().startswith("#"):
                    continue
                for m in PATH_RE.findall(ln):
                    discovered_paths.add(m)
        except Exception:
            pass

for pat in ["/etc/cron.hourly/*", "/etc/cron.daily/*", "/etc/cron.weekly/*", "/etc/cron.monthly/*", "/root/*.sh", "/root/scripts/*", "/usr/local/sbin/*"]:
    for p in glob.glob(pat):
        if os.path.isfile(p):
            discovered_paths.add(p)

for vol_scripts in glob.glob("/volume*/scripts/*"):
    if os.path.isfile(vol_scripts):
        discovered_paths.add(vol_scripts)

# 4. Audit each discovered script
print("--- REFERENCED SCRIPT INTEGRITY & CONTENT SCAN ---")
valid_files = [p for p in sorted(discovered_paths) if os.path.isfile(p)]
if not valid_files:
    print("(no referenced scheduled scripts found)")
for p in valid_files[:60]:
    try:
        st = os.stat(p)
        mode = stat.S_IMODE(st.st_mode)
        owner = pwd.getpwuid(st.st_uid).pw_name if st.st_uid is not None else str(st.st_uid)
        group = grp.getgrgid(st.st_gid).gr_name if st.st_gid is not None else str(st.st_gid)
        mtime = datetime.datetime.fromtimestamp(st.st_mtime, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        flags = []
        if st.st_uid != 0:
            flags.append(f"NON_ROOT_OWNER({owner})")
        if mode & 0o002:
            flags.append("WORLD_WRITABLE")
        elif mode & 0o020:
            flags.append("GROUP_WRITABLE")
        if p.startswith("/volume"):
            flags.append("STORED_ON_VOLUME_SHARE")
        if st.st_size > 524288:
            flags.append(f"LARGE_FILE({st.st_size}B)")
            print(f"{p} | owner={owner}:{group} | mode={oct(mode)} | mtime={mtime} | flags={','.join(flags) or 'OK'}")
            continue
        raw = open(p, "rb").read()
        sha = hashlib.sha256(raw).hexdigest()[:16]
        text = raw.decode("utf-8", errors="ignore")
        hits = []
        saw_exit0 = False
        for idx, line in enumerate(text.splitlines(), 1):
            s = line.strip()
            if not s:
                continue
            if saw_exit0 and not s.startswith("#"):
                hits.append((idx, "CODE_AFTER_EXIT_0", s))
            if re.match(r'^exit\s+0\b', s):
                saw_exit0 = True
            for label, rx in SUSPICIOUS_RE:
                if rx.search(line):
                    safe_line = SECRET_LINE_RE.sub(lambda mm: mm.group(1) + "=***", s)
                    hits.append((idx, label, safe_line[:180]))
                    break
        if hits:
            flags.append(f"SUSPICIOUS_PATTERNS({len(hits)})")
        print(f"{p} | owner={owner}:{group} | mode={oct(mode)} | mtime={mtime} | sha256={sha} | flags={','.join(flags) or 'OK'}")
        for idx, label, safe_line in hits[:12]:
            print(f"  L{idx} [{label}]: {safe_line}")
    except Exception as e:
        print(f"{p} | ERROR: {e}")
PY
"##,
        ),
        "custom_context" => Some(
            r#"
echo "=== SYSTEM & NETWORK OVERVIEW ==="
uname -a
ip -brief addr 2>/dev/null || ifconfig 2>/dev/null | head -n 40
echo "=== LISTENING PORTS ==="
(ss -tulnp 2>/dev/null || netstat -tulnp 2>/dev/null) | head -n 60
echo "=== INSTALLED PACKAGES ==="
synopkg list 2>/dev/null | head -n 40
echo "=== RUNNING SERVICES / PROCESSES ==="
ps aux 2>/dev/null | head -n 50
echo "=== DOCKER CONTAINERS ==="
docker ps -a --format "table {{.Names}}\t{{.Image}}\t{{.Status}}\t{{.Ports}}" 2>/dev/null
echo "=== SMB / NFS / SSH SUMMARY ==="
grep -E "^(min protocol|max protocol|server min protocol|guest ok|\[)" /etc/samba/smb.conf /etc/samba/smb.share.conf 2>/dev/null | head -n 50
grep -E "^(Port|PermitRootLogin|PasswordAuthentication|PubkeyAuthentication)" /etc/ssh/sshd_config 2>/dev/null
"#,
        ),
        _ => None,
    }
}

pub fn run_audit_probes(
    creds: &NasCredentials,
    categories: &[String],
) -> Result<Vec<AuditProbeResult>, String> {
    let sess = connect_ssh(creds)?;
    let all_cats = [
        "backdoors",
        "ports_firewall",
        "docker",
        "anonymous_web",
        "permissions_users",
        "secrets_leakage",
        "storage_capacity",
        "dsm_logs_config",
        "tls_crypto",
        "packages_kernel",
        "ransomware_backup",
        "database_security",
        "scheduled_tasks",
    ];

    let mut selected: Vec<&str> = if categories.iter().any(|c| c == "all") {
        all_cats.to_vec()
    } else {
        all_cats
            .iter()
            .copied()
            .filter(|c| categories.iter().any(|u| u == c))
            .collect()
    };

    if categories.iter().any(|c| c == "custom") && selected.is_empty() {
        selected.push("custom_context");
    }

    let (sudo_code, sudo_out) = run_sudo_script(&sess, &creds.password, "id -u")?;
    let can_sudo = sudo_code == 0 && sudo_out.trim() == "0";

    let mut results = Vec::new();
    for cat in selected {
        if let Some(script) = probe_script_for_category(cat) {
            let (_, output) = if can_sudo {
                run_sudo_script(&sess, &creds.password, script)?
            } else {
                run_plain_script(&sess, script)?
            };
            results.push(AuditProbeResult {
                category: cat.to_string(),
                output: preprocess_probe_output(cat, &output),
            });
        }
    }
    Ok(results)
}

pub fn run_sudo_script_once(
    creds: &NasCredentials,
    script: &str,
) -> Result<(i32, String), String> {
    let sess = connect_ssh(creds)?;
    run_sudo_script(&sess, &creds.password, script)
}

pub fn run_remote_audit_probes(
    host: &str,
    categories: &[String],
) -> Result<Vec<AuditProbeResult>, String> {
    let clean_host = host.trim();
    if clean_host.is_empty() {
        return Err("Enter a NAS host or URL to scan.".to_string());
    }

    let want_ports = categories.iter().any(|c| c == "ports_firewall" || c == "all");
    let want_web = categories
        .iter()
        .any(|c| c == "anonymous_web" || c == "custom" || c == "all");
    let want_tls = categories.iter().any(|c| c == "tls_crypto" || c == "all");

    let mut results = Vec::new();

    if want_ports {
        let ports: &[u16] = &[
            21, 22, 23, 25, 53, 80, 110, 139, 143, 443, 445, 465, 587, 631, 873, 993, 995, 1194,
            2233, 3000, 3306, 5000, 5001, 5432, 6379, 8000, 8005, 8006, 8069, 8080, 8443, 9000,
            9001, 9090, 32400,
        ];
        let mut open_ports = Vec::new();
        for &p in ports {
            let addr_str = format!("{clean_host}:{p}");
            if let Ok(mut addrs) = addr_str.to_socket_addrs() {
                if let Some(sock) = addrs.next() {
                    if TcpStream::connect_timeout(&sock, Duration::from_millis(800)).is_ok() {
                        open_ports.push(format!("OPEN TCP {clean_host}:{p}"));
                    }
                }
            }
        }
        let output = if open_ports.is_empty() {
            format!("No common TCP ports were reachable on {clean_host} (without SSH).")
        } else {
            format!(
                "=== REMOTE TCP PORT SCAN (NO SSH) ON {clean_host} ===\n{}",
                open_ports.join("\n")
            )
        };
        results.push(AuditProbeResult {
            category: "ports_firewall".to_string(),
            output,
        });
    }

    if want_web {
        let web_targets: &[(&str, u16)] = &[
            ("http", 80),
            ("https", 443),
            ("http", 5000),
            ("https", 5001),
            ("http", 8000),
            ("http", 8005),
            ("http", 8006),
            ("http", 8069),
            ("http", 8080),
            ("https", 8443),
            ("http", 9000),
            ("http", 9001),
        ];
        let mut web_lines = Vec::new();
        for (scheme, p) in web_targets {
            let url = format!("{scheme}://{clean_host}:{p}/");
            let out = std::process::Command::new("curl")
                .args([
                    "-sk",
                    "--max-time",
                    "4",
                    "-o",
                    "/dev/null",
                    "-w",
                    "HTTP %{http_code} -> %{redirect_url}",
                    &url,
                ])
                .output();
            if let Ok(o) = out {
                let txt = String::from_utf8_lossy(&o.stdout).trim().to_string();
                if !txt.starts_with("HTTP 000") && !txt.is_empty() {
                    web_lines.push(format!("{url} => {txt}"));
                }
            }
        }
        let output = if web_lines.is_empty() {
            format!("No HTTP/HTTPS endpoints responded on common ports for {clean_host}.")
        } else {
            format!(
                "=== REMOTE ANONYMOUS WEB PROBE (NO SSH) ON {clean_host} ===\n{}",
                web_lines.join("\n")
            )
        };
        results.push(AuditProbeResult {
            category: "anonymous_web".to_string(),
            output,
        });
    }

    if want_tls {
        let tls_ports: &[u16] = &[443, 5001, 8443];
        let mut tls_lines = Vec::new();
        for &p in tls_ports {
            let url = format!("https://{clean_host}:{p}/");
            let out = std::process::Command::new("curl")
                .args(["-vkI", "--max-time", "4", &url])
                .output();
            if let Ok(o) = out {
                let stderr = String::from_utf8_lossy(&o.stderr);
                let interesting: Vec<&str> = stderr
                    .lines()
                    .filter(|l| {
                        let low = l.to_ascii_lowercase();
                        low.contains("ssl connection")
                            || low.contains("subject:")
                            || low.contains("issuer:")
                            || low.contains("expire date:")
                            || low.contains("ssl certificate problem")
                            || low.contains("tls")
                    })
                    .take(8)
                    .collect();
                if !interesting.is_empty() {
                    tls_lines.push(format!("--- {url} ---\n{}", interesting.join("\n")));
                }
            }
        }
        let output = if tls_lines.is_empty() {
            format!("No HTTPS/TLS endpoints responded on ports 443/5001/8443 for {clean_host}.")
        } else {
            format!(
                "=== REMOTE TLS & CERTIFICATE PROBE (NO SSH) ON {clean_host} ===\n{}",
                tls_lines.join("\n")
            )
        };
        results.push(AuditProbeResult {
            category: "tls_crypto".to_string(),
            output,
        });
    }

    Ok(results)
}

pub fn execute_fix_commands(
    creds: &NasCredentials,
    fixes: &[(String, String)],
) -> Result<Vec<FixExecutionResult>, String> {
    let sess = connect_ssh(creds)?;
    let mut results = Vec::new();
    for (id, cmd) in fixes {
        let (code, output) = run_sudo_script(&sess, &creds.password, cmd)?;
        results.push(FixExecutionResult {
            id: id.clone(),
            success: code == 0,
            exit_code: code,
            output,
        });
    }
    Ok(results)
}

pub fn save_temp_screenshot(base64_data: &str, ext: &str) -> Result<String, String> {
    let clean_b64 = base64_data
        .split(',')
        .next_back()
        .unwrap_or(base64_data)
        .trim();
    let bytes = B64
        .decode(clean_b64)
        .map_err(|e| format!("Invalid base64 image data: {e}"))?;

    let dir: PathBuf = std::env::temp_dir().join("nas-security-guard");
    std::fs::create_dir_all(&dir).map_err(|e| format!("Failed to create temp dir: {e}"))?;

    let safe_ext = match ext.to_lowercase().as_str() {
        "jpg" | "jpeg" => "jpg",
        "webp" => "webp",
        _ => "png",
    };
    let file_path = dir.join(format!("screenshot-{}.{}", uuid::Uuid::new_v4(), safe_ext));
    std::fs::write(&file_path, bytes).map_err(|e| format!("Failed to write screenshot: {e}"))?;

    Ok(file_path.display().to_string())
}

/// Lossless-first preprocessor: preserves small outputs intact (with secret redaction)
/// and deduplicates/caps only when output exceeds safe thresholds.
pub fn preprocess_probe_output(_category: &str, raw: &str) -> String {
    const SAFE_CHAR_LIMIT: usize = 14_000;
    const SAFE_LINE_LIMIT: usize = 220;

    let redacted_lines: Vec<String> = raw
        .lines()
        .map(|l| crate::offline_audit::redact_sensitive_line(l))
        .collect();

    if raw.len() <= SAFE_CHAR_LIMIT && redacted_lines.len() <= SAFE_LINE_LIMIT {
        return redacted_lines.join("\n");
    }

    // Deduplicate consecutive or repeated non-header lines while preserving order
    let mut out: Vec<String> = Vec::new();
    let mut counts: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    let mut order: Vec<String> = Vec::new();

    let flush = |order: &mut Vec<String>,
                 counts: &mut std::collections::HashMap<String, usize>,
                 out: &mut Vec<String>| {
        for item in order.drain(..) {
            let n = counts.remove(&item).unwrap_or(1);
            if n > 1 {
                out.push(format!("[x{n}] {item}"));
            } else {
                out.push(item);
            }
        }
    };

    for line in redacted_lines {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with("===") {
            flush(&mut order, &mut counts, &mut out);
            out.push(line);
            continue;
        }
        if !counts.contains_key(trimmed) {
            order.push(trimmed.to_string());
        }
        *counts.entry(trimmed.to_string()).or_insert(0) += 1;
    }
    flush(&mut order, &mut counts, &mut out);

    if out.len() > SAFE_LINE_LIMIT {
        let omitted = out.len() - SAFE_LINE_LIMIT;
        out.truncate(SAFE_LINE_LIMIT);
        out.push(format!("... (+{omitted} repeated/extra lines omitted to preserve token budget)"));
    }

    out.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preprocessor_keeps_small_output_intact() {
        let raw = "=== PORTS ===\nOPEN 22\nOPEN 443";
        assert_eq!(preprocess_probe_output("ports_firewall", raw), raw);
    }

    #[test]
    fn preprocessor_deduplicates_huge_output() {
        let mut raw = String::from("=== LOGS ===\n");
        for _ in 0..250 {
            raw.push_str("Failed password for root from 1.2.3.4\n");
        }
        let processed = preprocess_probe_output("dsm_logs_config", &raw);
        assert!(processed.contains("[x250] Failed password for root from 1.2.3.4"));
    }
}
