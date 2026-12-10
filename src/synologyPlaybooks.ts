/**
 * Category-matched Synology DSM & Docker remediation playbooks.
 * Injected into the AI Fix loop based on finding category and title
 * so each run gets focused domain guidance without bloating the prompt.
 */

const DOCKER_PLAYBOOK = `Docker on Synology DSM Playbook:
- Inspect before editing: check "docker inspect --format '{{index .Config.Labels \"com.docker.compose.project\"}} | {{index .Config.Labels \"com.docker.compose.project.config_files\"}} | User={{.Config.User}} | SecOpt={{.HostConfig.SecurityOpt}}' <container>".
- Portainer stacks under /volume1/docker/portainer/compose/<id>/ MUST be recreated with "docker compose -p <project_name> up -d" (matching com.docker.compose.project) so you do not create duplicate stacks.
- Recreate one container/stack at a time and check "docker ps", "docker logs --tail 20 <container>", and "curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:<port>/" after each change.
- If a database container (e.g. Postgres) is recreated, check dependent app containers in the same compose stack—bring up the full stack ("docker compose -p <project> up -d") if any app stopped or stayed in Created state.
- Non-root user rules:
  * Postgres images: use UID/GID matching the existing DB directory owner (usually 999:999 for Debian postgres, 70:70 for Alpine postgres) so existing data remains accessible.
  * Images with root init / privilege-drop entrypoints (e.g. gosu, s6-svscan/sshd, clamav /init): do NOT force "user:" if the entrypoint fails with "operation not permitted"; keep their UID/GID or USER_UID/USER_GID env vars and add "security_opt: [no-new-privileges:true]".
  * Portainer: requires root to access /var/run/docker.sock (root:root 0660 on Synology), so only add "--security-opt no-new-privileges:true".
- Distroless / minimal images (no /bin/sh): healthchecks must use "CMD" array with an existing runtime (e.g. ["CMD", "node", "-e", "..."]), never shell-form strings.
- Never build Docker images on Synology NAS.`;

const REVERSE_PROXY_WEB_PLAYBOOK = `Synology Reverse Proxy & Web Playbook:
- Synology Reverse Proxy rules are stored in /usr/syno/etc/www/ReverseProxy.json (do NOT hand-edit generated .w3conf files under /usr/local/etc/nginx/sites-available/ because DSM overwrites them).
- After updating ReverseProxy.json (always make a .bak first), regenerate and reload nginx via:
  /usr/syno/bin/synow3tool --gen-all && nginx -t && nginx -s reload
- Include WebSocket Upgrade/Connection headers and HSTS when adding HTTPS reverse proxy rules.
- Web Station document roots live under /volume1/web/; never delete user app data without backing up first, and check for exposed .zip/.sql/.bak/.env/.git files.
- Prevent public directory listings on Apache VirtualHosts with "Options Indexes" by adding "Options -Indexes" to .htaccess (chmod 644) or disabling autoindex in Nginx.
- Web-accessible static files should be 644 (not world-writable, not executable) and directories 755, owned by the site user and group "users" (e.g. "chown -R <user>:users <site_dir>").`;

const PERMISSIONS_SSH_PLAYBOOK = `Synology Users, SSH & Shares Playbook:
- SSH daemon config is /etc/ssh/sshd_config. ALWAYS validate with "sshd -t" before reloading sshd, and NEVER disable the currently active auth method or lock out the active SSH port.
- Note that DSM Control Panel ("Terminal & SNMP") can rewrite/manage SSH port settings on service restart or reboot; verify live listening ports with "ss -tulnp | grep sshd" and report if a DSM UI toggle is also needed.
- Synology local accounts use "synouser" (e.g. "synouser --get admin"); SMB share guest settings are in /etc/samba/smb.share.conf and NFS exports in /etc/exports.
- For Web Station folders under /volume*/web, keep directories at 755 and static files at 644, owned by the non-root site user with group "users" (fix leftover numeric GIDs with "chgrp -R users <dir>" and root-owned site folders with "chown <user>:users <dir>"). Never leave web files world-writable (777/666).`;

const PORTS_FIREWALL_PLAYBOOK = `Synology Ports & Firewall Playbook:
- Check live sockets with "ss -tulnp" (or "netstat -tulnp") and firewall state with "synofirewall --info", "/usr/syno/etc/firewall.d/firewall_settings.json", "iptables -L INPUT -n -v", "iptables -L INPUT_FIREWALL -n -v", and "ip6tables -L INPUT_FIREWALL -n -v" (Synology DSM delegates INPUT filtering to custom chains like INPUT_FIREWALL, DOS_PROTECT, and VPN_SERVER_INPUT).
- Distinguish DSM-managed services (5000/5001, SMB 445, SSH) from Docker port bindings: Docker services fronted by Synology Reverse Proxy should bind to "127.0.0.1:<host_port>:<container_port>" instead of "0.0.0.0".
- Never apply firewall rules that drop the active SSH port.
- If the NAS has a mail server running (e.g., MailPlus Server, Mail Server, Postfix, Dovecot), ensure ports 25 (SMTP), 465 (SMTPS), 587 (Submission), and 993 (IMAPS) are in the firewall allow list (Open) and never block or remove them.`;

const SECRETS_PLAYBOOK = `Secrets & Permissions Playbook:
- Check file permissions on /volume1/docker/**/.env*, docker-compose*.yml, app.ini, and /volume1/web/** configs. Tighten world-readable secret files with "chmod 600" or "chmod 640" while keeping container UID/GID read access intact.
- When rotating weak/default database or app passwords in docker-compose.yml or .env, generate strong 20+ character alphanumeric passwords, update BOTH the compose/env file AND the live database user password if needed, recreate the stack, and list every new credential in "credentials_or_changes".`;

const BACKDOORS_PLAYBOOK = `Persistence & Anomaly Investigation Playbook:
- Inspect suspicious binaries/scripts in /usr/local/bin/, /etc/systemd/system/, /usr/local/etc/rc.d/, /var/tmp/, and /volume1/ before taking action.
- Check process trees ("ps auxf"), listening sockets ("ss -tupn"), and Synology Task Scheduler (/etc/crontab, /usr/syno/etc/scheduled_tasks) to confirm whether an item is legitimate Synology/Docker tooling or unauthorized persistence.`;

const STORAGE_CAPACITY_PLAYBOOK = `Synology DSM System Capacity & Storage Playbook:
- DSM root (/) is typically a ~2.3G-8G system partition; if usage is high (>=80%), DSM updates can fail with "insufficient system capacity for update".
- NEVER delete DSM system directories (/usr, /etc, /lib, /bin, /sbin, /var/packages, /var/lib) or user data (/volume*).
- Safe-to-remove items on / include package manager caches (/root/.npm/_cacache, /root/.cache/pip, /root/.cache/yarn), old rotated logs (*.gz, *.1), or orphaned files mistakenly written to /root or /var/log.
- Always verify freed space afterward with "df -h /".`;

const DATABASE_PLAYBOOK = `Synology & Docker Database Security Playbook:
- Never drop databases or delete live DB data directories. Always back up configs (.bak) and verify dependent web/app containers stay healthy after changes.
- When rotating weak/empty DB passwords or replacing root DB users in Docker compose/.env or Web Station configs (wp-config.php, configuration.php):
  * Generate 20+ character alphanumeric passwords.
  * Update BOTH the live database user/password (e.g. ALTER USER in MariaDB/Postgres) AND the app config/.env file, then restart/recreate the stack and list new credentials in "credentials_or_changes".
- Bind DB ports to 127.0.0.1 or remove host port mappings when apps communicate over an internal Docker network.
- For Redis without auth, set a strong "requirepass" in redis.conf or "--requirepass" in compose command and update dependent app configs.`;

const SCHEDULED_TASKS_PLAYBOOK = `Synology Scheduled Tasks & Script Integrity Playbook:
- Never delete legitimate backup or maintenance tasks blindly; inspect the full script and back it up (.bak) before editing.
- Root-executed Task Scheduler / cron scripts MUST be owned by root:root ("chown root:root <script>") and not group/world-writable ("chmod 700 <script>").
- Avoid storing root-executed scripts inside user-writable SMB shares or Docker-mounted /volume* folders; prefer /root/scripts/ or /usr/local/sbin/ (with 0700 directory permissions) and update the Task Scheduler command path accordingly.
- If a script contains injected code (e.g. guard/marker blocks, unexpected curl|sh, base64 payloads, or code after exit 0), remove the malicious block, rotate any credentials that the script had access to, and audit SSH/DSM login logs and Docker volume mounts to determine how write access occurred.`;

export function getSynologyPlaybook(category: string, title: string): string {
  const cat = category.toLowerCase();
  const t = title.toLowerCase();
  const sections: string[] = [];

  if (cat.includes("docker") || t.includes("docker") || t.includes("container")) {
    sections.push(DOCKER_PLAYBOOK);
  }
  if (
    cat.includes("anonymous_web") ||
    cat.includes("web") ||
    t.includes("reverse proxy") ||
    t.includes("nginx") ||
    t.includes("http")
  ) {
    sections.push(REVERSE_PROXY_WEB_PLAYBOOK);
  }
  if (
    cat.includes("permissions") ||
    cat.includes("users") ||
    t.includes("ssh") ||
    t.includes("smb") ||
    t.includes("nfs") ||
    t.includes("guest")
  ) {
    sections.push(PERMISSIONS_SSH_PLAYBOOK);
  }
  if (cat.includes("ports") || cat.includes("firewall") || t.includes("port") || t.includes("firewall")) {
    sections.push(PORTS_FIREWALL_PLAYBOOK);
  }
  if (cat.includes("secrets") || t.includes("password") || t.includes("secret") || t.includes("permission")) {
    sections.push(SECRETS_PLAYBOOK);
  }
  if (cat.includes("backdoor") || t.includes("backdoor") || t.includes("suspicious")) {
    sections.push(BACKDOORS_PLAYBOOK);
  }
  if (
    cat.includes("storage") ||
    cat.includes("capacity") ||
    t.includes("capacity") ||
    t.includes("storage") ||
    t.includes("disk")
  ) {
    sections.push(STORAGE_CAPACITY_PLAYBOOK);
  }
  if (
    cat.includes("database") ||
    t.includes("database") ||
    t.includes("mariadb") ||
    t.includes("mysql") ||
    t.includes("postgres") ||
    t.includes("redis") ||
    t.includes("mongo") ||
    t.includes("phpmyadmin") ||
    t.includes("sql")
  ) {
    sections.push(DATABASE_PLAYBOOK);
  }
  if (
    cat.includes("scheduled_tasks") ||
    cat.includes("cron") ||
    t.includes("scheduled") ||
    t.includes("crontab") ||
    t.includes("task scheduler")
  ) {
    sections.push(SCHEDULED_TASKS_PLAYBOOK);
  }

  if (sections.length === 0) {
    return [DOCKER_PLAYBOOK, PERMISSIONS_SSH_PLAYBOOK].join("\n\n");
  }
  return sections.join("\n\n");
}
