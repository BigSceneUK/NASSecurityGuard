import React, { useEffect, useMemo, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { getVersion } from "@tauri-apps/api/app";
import { openUrl } from "@tauri-apps/plugin-opener";
import {
  ShieldAlert,
  Server,
  KeyRound,
  Play,
  Wrench,
  Image as ImageIcon,
  Send,
  CheckCircle2,
  XCircle,
  Terminal,
  Plus,
  Trash2,
  RefreshCw,
  X,
  Square,
  Loader2,
  Sparkles,
  Copy,
  Activity,
  Filter,
  Settings,
  Sun,
  Moon,
  AlertTriangle,
  Info,
  FileDown,
  FileUp,
  Lock,
  Eye,
  EyeOff,
  HelpCircle,
  ChevronDown,
  ThumbsUp,
  Star,
  Coffee,
  Globe,
  PlayCircle,
  ExternalLink,
} from "lucide-react";
import type {
  AiBackendInfo,
  AiFixReport,
  AiModelInfo,
  AppSettings,
  AttackChain,
  AuditProbeResult,
  ChatMessage,
  ConnectionInfo,
  CustomRiskCheck,
  FixExecutionResult,
  FontSizeOption,
  NasProfile,
  ReasoningMode,
  SecurityFinding,
  SshAuthMethod,
  ThemeMode,
} from "./types";
import { NAS_BRANDS, getNasBrand } from "./nasBrands";
import { MarkdownPreview } from "./MarkdownPreview";
import dsmSupportCenter1 from "./assets/dsm-support-center-1.jpg";
import dsmSupportCenter2 from "./assets/dsm-support-center-2.jpg";
import dsmSshTerminal from "./assets/dsm-ssh-terminal.jpg";
import "./App.css";

const OFFICIAL_WEBSITE_URL = "https://bigscene.uk/NASSecurityGuard/";
const YOUTUBE_GUIDE_URL = "https://youtu.be/yMb0R_kNuWE";
const GITHUB_REPO_URL = "https://github.com/BigSceneUK/NASSecurityGuard";
const BUY_ME_A_COFFEE_URL = "https://buymeacoffee.com/bigsceneuk";

function openExternalUrl(url: string) {
  openUrl(url).catch(() => {
    window.open(url, "_blank", "noopener,noreferrer");
  });
}

const RISK_CATEGORIES: {
  id: string;
  label: string;
  requirement: "none" | "ssh" | "sudo" | "ssh_or_offline";
  checkFocus: string;
}[] = [
  // 1. Offline / .dss & Logs (works offline with .dss/logs OR online via SSH)
  {
    id: "dsm_logs_config",
    label: "DSM Logs & Config (.dss)",
    requirement: "ssh_or_offline",
    checkFocus:
      "Check DSM version, HTTPS redirect/HSTS, auto-block, 2FA/OTP flags, local user accounts, SMB min protocol/signing, scheduled tasks/crontab, and auth/intrusion log events (or offline .dss backup & exported DSM logs).",
  },
  // 2. Without SSH (External Network Probes)
  {
    id: "anonymous_web",
    label: "Anonymous & Web Access",
    requirement: "none",
    checkFocus:
      "Check Synology Reverse Proxy rules (HTTPS/exposure), exposed backups/archives/sensitive files in /volume1/web, Apache/Nginx directory browsing (Options Indexes / autoindex on without Options -Indexes), web-accessible file/folder permissions (world-writable or unreadable), and unauthenticated web endpoints.",
  },
  {
    id: "ports_firewall",
    label: "Ports & Firewall",
    requirement: "none",
    checkFocus:
      "Check exposed listening TCP/UDP ports, unnecessary public services, iptables/ip6tables INPUT and custom Synology chains (INPUT_FIREWALL, DOS_PROTECT, VPN_SERVER_INPUT), and Synology firewall status/rules.",
  },
  {
    id: "tls_crypto",
    label: "TLS, Certs & Weak Crypto",
    requirement: "none",
    checkFocus:
      "Check HTTPS/TLS certificate expiry and self-signed/untrusted certs on ports 443/5001/8443, weak TLS versions, and (if SSH) sshd_config Ciphers/MACs/KexAlgorithms.",
  },
  // 3. SSH Without Sudo (Standard SSH User)
  {
    id: "backdoors",
    label: "Backdoors & Malware",
    requirement: "ssh",
    checkFocus:
      "Check non-standard binaries in /usr/local/bin, unauthorized systemd/rc.d persistence, suspicious scripts/files in /var/tmp or /volume1, and unexpected outbound connections.",
  },
  {
    id: "permissions_users",
    label: "Folder Permissions & Users",
    requirement: "ssh",
    checkFocus:
      "Check sshd_config (PermitRootLogin, PasswordAuthentication, MaxAuthTries, port), default admin/guest account status, SMB guest access, NFS exports, and web folder/file permissions & ownership under /volume*/web and Web Station VirtualHost roots (644 files, 755 dirs, non-root owner, standard users group, no world-writable or leftover numeric UID/GID).",
  },
  {
    id: "packages_kernel",
    label: "Packages, Services & Kernel",
    requirement: "ssh",
    checkFocus:
      "Check installed DSM packages, risky legacy services (Telnet, FTP, SNMP, rsync, UPnP, QuickConnect), and kernel sysctl hardening (ip_forward, accept_redirects, rp_filter, ASLR).",
  },
  // 4. Superuser (SSH + Sudo)
  {
    id: "database_security",
    label: "Database Security (Web & Docker)",
    requirement: "sudo",
    checkFocus:
      "Check DB listening sockets (MariaDB, Postgres, Redis, MongoDB), Web Station & Docker DB credentials (root usage, empty/short/weak passwords), phpMyAdmin config, live DB accounts, Redis auth, and exposed .sql/.sqlite dumps.",
  },
  {
    id: "docker",
    label: "Docker & Secrets",
    requirement: "sudo",
    checkFocus:
      "Check privileged containers, host network mode, actual root app processes (per accuracy rules below), missing no-new-privileges, risky mounts, compose/.env permissions, and weak/empty sensitive env vars.",
  },
  {
    id: "secrets_leakage",
    label: "Password & Config Leakage",
    requirement: "sudo",
    checkFocus:
      "Check world-readable/writable .env, docker-compose, configuration.php, or app.ini files under /volume1/docker and /volume1/web, and exposed .git folders.",
  },
  {
    id: "ransomware_backup",
    label: "Ransomware & Snapshot Readiness",
    requirement: "sudo",
    checkFocus:
      "Check Btrfs @sharesnap / @snapshot & Hyper Backup readiness, unexpected SSH authorized_keys, and ransomware note or encrypted file extension indicators on /volume*.",
  },
  {
    id: "scheduled_tasks",
    label: "Scheduled Tasks & Script Integrity",
    requirement: "sudo",
    checkFocus:
      "Check /etc/crontab, /etc/cron.*, /var/spool/cron, Synology Task Scheduler (esynoscheduler.db and /usr/syno/etc/scheduled_tasks), and referenced scripts for non-root ownership, group/world-writability, volume-share placement, and tampering indicators (curl|sh, base64, eval, reverse shells, guard/marker blocks, or code after exit 0).",
  },
  {
    id: "storage_capacity",
    label: "Storage & DSM Capacity",
    requirement: "sudo",
    checkFocus:
      "Check df -h for volume health and DSM root (/) partition capacity (e.g., insufficient capacity for DSM updates), and identify large safe-to-remove caches/logs on / (such as /root/.npm/_cacache or /root/.cache) without affecting DSM or user data.",
  },
];

const CHECK_TIERS: {
  id: "ssh_or_offline" | "none" | "ssh" | "sudo";
  title: string;
  subtitle: string;
}[] = [
  {
    id: "ssh_or_offline",
    title: "1. Offline / .dss & Logs",
    subtitle: "Works with .dss/log files or SSH",
  },
  {
    id: "none",
    title: "2. External (No SSH)",
    subtitle: "Remote network & TLS checks",
  },
  {
    id: "ssh",
    title: "3. SSH Standard (No Sudo)",
    subtitle: "Requires verified SSH login",
  },
  {
    id: "sudo",
    title: "4. Superuser (SSH + Sudo)",
    subtitle: "Deep root & container checks",
  },
];

const DEFAULT_PROFILES: NasProfile[] = [
  {
    id: "default-nas",
    name: "My NAS",
    host: "",
    port: 22,
  },
];

function normalizeStepText(val: unknown): string {
  if (Array.isArray(val)) {
    return val.map((v) => String(v)).join("\n");
  }
  return val ? String(val) : "";
}

function splitIntoSteps(text: string): string[] {
  const trimmed = text.trim();
  if (!trimmed) return [];

  // Split on newlines first
  let lines = trimmed
    .split(/\r?\n+/)
    .map((l) => l.trim())
    .filter(Boolean);

  // If it came back as a single paragraph with inline numbered steps (e.g. "1. ... 2. ..."), split them
  if (lines.length === 1 && /\b\d+\.\s+/.test(lines[0])) {
    lines = lines[0]
      .split(/(?=\b\d+\.\s+)/)
      .map((l) => l.trim())
      .filter(Boolean);
  } else if (lines.length === 1 && lines[0].includes(" -> ")) {
    lines = lines[0]
      .split(/\s*->\s*/)
      .map((l) => l.trim())
      .filter(Boolean);
  }

  return lines.map((l) => l.replace(/^(?:\d+[.)]\s*|[-*•]\s*)/, "").trim()).filter(Boolean);
}

function extractJsonObject<T = Record<string, unknown>>(raw: string): T | null {
  const fenceMatch = raw.match(/```json\s*([\s\S]*?)```/i);
  const candidate = fenceMatch ? fenceMatch[1] : raw;
  const start = candidate.indexOf("{");
  const end = candidate.lastIndexOf("}");
  if (start === -1 || end === -1 || end <= start) return null;
  try {
    return JSON.parse(candidate.slice(start, end + 1)) as T;
  } catch {
    return null;
  }
}

function normalizeForMatch(text: string): string {
  return text.replace(/\s+/g, " ").trim().toLowerCase();
}

function isEvidenceGrounded(quote: string, evidence: string, sourceLogs?: string): boolean | undefined {
  if (!sourceLogs || !sourceLogs.trim()) return undefined;
  const hay = normalizeForMatch(sourceLogs);

  const checkCandidate = (cand: string): boolean => {
    const norm = normalizeForMatch(cand);
    if (norm.length >= 6 && hay.includes(norm)) return true;
    // Also check individual lines/tokens >= 8 chars (e.g. file paths, ports, config keys)
    const lines = cand
      .split(/\r?\n|;|,/)
      .map((s) => normalizeForMatch(s))
      .filter((s) => s.length >= 8);
    return lines.some((line) => hay.includes(line));
  };

  if (quote.trim() && checkCandidate(quote)) return true;
  if (evidence.trim() && checkCandidate(evidence)) return true;
  return false;
}

function extractJsonFindings(raw: string, sourceLogs?: string): SecurityFinding[] {
  const fenceMatch = raw.match(/```json\s*([\s\S]*?)```/i);
  const candidate = fenceMatch ? fenceMatch[1] : raw;

  let items: unknown[] = [];
  const objStart = candidate.indexOf("{");
  const arrStart = candidate.indexOf("[");

  if (objStart !== -1 && (arrStart === -1 || objStart < arrStart)) {
    const objEnd = candidate.lastIndexOf("}");
    if (objEnd > objStart) {
      try {
        const parsedObj = JSON.parse(candidate.slice(objStart, objEnd + 1)) as {
          findings?: unknown[];
        };
        if (Array.isArray(parsedObj.findings)) {
          items = parsedObj.findings;
        }
      } catch {
        // fallback to array extraction below
      }
    }
  }

  if (items.length === 0 && arrStart !== -1) {
    const arrEnd = candidate.lastIndexOf("]");
    if (arrEnd > arrStart) {
      try {
        const parsedArr = JSON.parse(candidate.slice(arrStart, arrEnd + 1));
        if (Array.isArray(parsedArr)) {
          items = parsedArr;
        }
      } catch {
        return [];
      }
    }
  }

  return items.map((rawItem, idx) => {
    const item = (rawItem || {}) as Record<string, unknown>;
    const refs = Array.isArray(item.compliance_refs)
      ? item.compliance_refs.map((r) => String(r).trim()).filter(Boolean)
      : undefined;
    const evidence = String(item.evidence || "");
    const evidenceQuote = item.evidence_quote ? String(item.evidence_quote).trim() : "";
    const verified = isEvidenceGrounded(evidenceQuote, evidence, sourceLogs);
    return {
      id: String(item.id || `finding-${idx + 1}`),
      severity: (["Critical", "High", "Medium", "Low", "Info"].includes(String(item.severity))
        ? String(item.severity)
        : "Medium") as SecurityFinding["severity"],
      category: String(item.category || "general"),
      title: String(item.title || "Security Finding"),
      evidence,
      evidence_quote: evidenceQuote || undefined,
      verified,
      simple_example: item.simple_example ? String(item.simple_example) : null,
      recommendation: normalizeStepText(item.recommendation),
      fix_command: item.fix_command ? String(item.fix_command) : null,
      manual_ui_step: item.manual_ui_step ? normalizeStepText(item.manual_ui_step) : null,
      compliance_refs: refs && refs.length > 0 ? refs : undefined,
    };
  });
}

function extractAttackChains(raw: string, findings: SecurityFinding[] = []): AttackChain[] {
  const fenceMatch = raw.match(/```json\s*([\s\S]*?)```/i);
  const candidate = fenceMatch ? fenceMatch[1] : raw;
  const objStart = candidate.indexOf("{");
  const objEnd = candidate.lastIndexOf("}");
  if (objStart === -1 || objEnd <= objStart) return [];
  try {
    const parsed = JSON.parse(candidate.slice(objStart, objEnd + 1)) as {
      attack_chains?: unknown[];
    };
    if (!Array.isArray(parsed.attack_chains)) return [];
    const findingMap = new Map(findings.map((f) => [f.id, f]));
    return parsed.attack_chains
      .map((rawChain) => {
        const c = (rawChain || {}) as Record<string, unknown>;
        const steps = Array.isArray(c.steps)
          ? c.steps.map((s) => String(s).trim()).filter(Boolean)
          : [];
        const rawIds = Array.isArray(c.finding_ids)
          ? c.finding_ids.map((id) => String(id).trim()).filter(Boolean)
          : [];
        const linkedFindings = rawIds
          .map((id) => findingMap.get(id))
          .filter((f): f is SecurityFinding => Boolean(f));
        const verified =
          findings.length > 0
            ? linkedFindings.length >= 2 && linkedFindings.every((f) => f.verified === true)
            : undefined;
        return {
          title: String(c.title || "Combined Attack Chain"),
          severity: (["Critical", "High", "Medium", "Low"].includes(String(c.severity))
            ? String(c.severity)
            : "High") as AttackChain["severity"],
          steps,
          impact: String(c.impact || ""),
          finding_ids: rawIds.length > 0 ? rawIds : undefined,
          verified,
        };
      })
      .filter((c) => c.steps.length > 0 || c.impact.trim().length > 0)
      .filter((c) => {
        // If AI supplied finding_ids, drop chains where none of the referenced findings actually exist
        if (c.finding_ids && findings.length > 0) {
          return c.finding_ids.some((id) => findingMap.has(id));
        }
        return true;
      });
  } catch {
    return [];
  }
}

export function App() {
  // AI Backend & Model state (Analysis AI — modeled on CraftAnything, no hardcoded models)
  const [backends, setBackends] = useState<AiBackendInfo[]>([]);
  const [selectedBackend, setSelectedBackend] = useState<string>("antigravity");
  const [customCliPath, setCustomCliPath] = useState<string>("");
  const [models, setModels] = useState<AiModelInfo[]>([]);
  const [modelsLoading, setModelsLoading] = useState<boolean>(false);
  const [selectedModel, setSelectedModel] = useState<string>("");
  const [effort, setEffort] = useState<string>("high");
  const [conversationId, setConversationId] = useState<string | null>(null);

  // Fix AI Backend & Model state (separate model setup for remediation)
  const [fixBackend, setFixBackend] = useState<string>("antigravity");
  const [fixModels, setFixModels] = useState<AiModelInfo[]>([]);
  const [fixModelsLoading, setFixModelsLoading] = useState<boolean>(false);
  const [fixModel, setFixModel] = useState<string>("");
  const [fixEffort, setFixEffort] = useState<string>("medium");

  // NAS Profiles (host/port only; username & password are NEVER saved)
  const [profiles, setProfiles] = useState<NasProfile[]>(() => {
    try {
      const saved = localStorage.getItem("nas_profiles_v1");
      if (!saved) return DEFAULT_PROFILES;
      const parsed = JSON.parse(saved) as Array<Partial<NasProfile>>;
      return parsed.map((p, idx) => ({
        id: String(p.id || `nas-${idx + 1}`),
        name: String(p.name || p.host || `NAS ${idx + 1}`),
        host: String(p.host || ""),
        port: Number(p.port || 22),
        auth_method: (p.auth_method as SshAuthMethod) || "auto",
        ssh_key_path: p.ssh_key_path ? String(p.ssh_key_path) : "",
      }));
    } catch {
      return DEFAULT_PROFILES;
    }
  });
  const [activeProfileId, setActiveProfileId] = useState<string>(() => profiles[0]?.id || "");
  const [host, setHost] = useState<string>(profiles[0]?.host || "");
  const [port, setPort] = useState<number>(profiles[0]?.port || 22);
  const [authMethod, setAuthMethod] = useState<SshAuthMethod>(
    profiles[0]?.auth_method || "auto"
  );
  const [sshKeyPath, setSshKeyPath] = useState<string>(profiles[0]?.ssh_key_path || "");
  const [sshKeyPassphrase, setSshKeyPassphrase] = useState<string>(""); // STRICTLY IN-MEMORY ONLY
  const [detectedSshKeys, setDetectedSshKeys] = useState<string[]>([]);
  const [username, setUsername] = useState<string>(""); // STRICTLY IN-MEMORY ONLY
  const [password, setPassword] = useState<string>(""); // STRICTLY IN-MEMORY ONLY

  // Risk Categories + User Custom Risk Checks
  const [selectedCategories, setSelectedCategories] = useState<string[]>(
    RISK_CATEGORIES.map((c) => c.id)
  );
  const [customChecks, setCustomChecks] = useState<CustomRiskCheck[]>(() => {
    try {
      const saved = localStorage.getItem("nas_custom_checks_v1");
      return saved ? JSON.parse(saved) : [];
    } catch {
      return [];
    }
  });
  const [newCheckInput, setNewCheckInput] = useState<string>("");
  const [settingsCheckInput, setSettingsCheckInput] = useState<string>("");

  // Execution & Results
  const [connInfo, setConnInfo] = useState<ConnectionInfo | null>(null);
  const [statusMsg, setStatusMsg] = useState<string>("");
  const [errorMsg, setErrorMsg] = useState<string>("");
  const [busy, setBusy] = useState<boolean>(false);
  const [aiBusy, setAiBusy] = useState<boolean>(false);
  const [aiProgress, setAiProgress] = useState<string>("");
  const auditCancelledRef = useRef<boolean>(false);
  const multiBatchAuditActiveRef = useRef<boolean>(false);
  const [elapsedSec, setElapsedSec] = useState<number>(0);
  const [activeTab, setActiveTab] = useState<"findings" | "assistant" | "logs">("findings");

  const [probes, setProbes] = useState<AuditProbeResult[]>([]);
  const [rawAiReport, setRawAiReport] = useState<string>("");
  const [findings, setFindings] = useState<SecurityFinding[]>([]);
  const [attackChains, setAttackChains] = useState<AttackChain[]>([]);
  const [offlineFiles, setOfflineFiles] = useState<string[]>([]);
  const [sevFilter, setSevFilter] = useState<string | null>(null);
  const [catFilter, setCatFilter] = useState<string | null>(null);
  const [findingsView, setFindingsView] = useState<"combined" | "by_category">("by_category");
  const [checkedFixes, setCheckedFixes] = useState<Record<string, boolean>>({});
  const [checkedAiFixes, setCheckedAiFixes] = useState<Record<string, boolean>>({});
  const [fixResults, setFixResults] = useState<Record<string, FixExecutionResult>>({});
  const [aiFixReports, setAiFixReports] = useState<Record<string, AiFixReport>>({});
  const [fixingFindingIds, setFixingFindingIds] = useState<Record<string, boolean>>({});
  const [recheckingFindingIds, setRecheckingFindingIds] = useState<Record<string, boolean>>({});
  const [manualRecheckResults, setManualRecheckResults] = useState<
    Record<string, { resolved: boolean; summary: string; checkedAt: string }>
  >({});
  const activeAiFixCount = useMemo(
    () => Object.values(fixingFindingIds).filter(Boolean).length,
    [fixingFindingIds]
  );

  // Export Encrypted PDF modal state
  const [showExportPdfModal, setShowExportPdfModal] = useState<boolean>(false);
  const [pdfPassword, setPdfPassword] = useState<string>("");
  const [pdfConfirmPassword, setPdfConfirmPassword] = useState<string>("");
  const [showPdfPassword, setShowPdfPassword] = useState<boolean>(false);
  const [exportPdfBusy, setExportPdfBusy] = useState<boolean>(false);
  const [exportPdfError, setExportPdfError] = useState<string>("");

  // App Settings (persisted in localStorage)
  const [settings, setSettings] = useState<AppSettings>(() => {
    try {
      const saved = localStorage.getItem("nas_guard_settings_v1");
      if (saved) {
        const parsed = JSON.parse(saved) as Partial<AppSettings>;
        return {
          nasBrand: parsed.nasBrand || "synology",
          reasoningMode:
            parsed.reasoningMode === "technical" || parsed.reasoningMode === "non_technical"
              ? parsed.reasoningMode
              : "non_technical",
          useAdminRights: typeof parsed.useAdminRights === "boolean" ? parsed.useAdminRights : true,
          fontSize:
            parsed.fontSize && ["small", "medium", "large", "xlarge"].includes(parsed.fontSize)
              ? parsed.fontSize
              : "medium",
          theme: parsed.theme === "light" || parsed.theme === "dark" ? parsed.theme : "dark",
        };
      }
    } catch {
      // ignore invalid storage
    }
    return {
      nasBrand: "synology",
      reasoningMode: "non_technical",
      useAdminRights: true,
      fontSize: "medium",
      theme: "dark",
    };
  });
  const [showSettings, setShowSettings] = useState<boolean>(false);
  const [showHelpModal, setShowHelpModal] = useState<boolean>(false);
  const [helpBrandId, setHelpBrandId] = useState<string>("synology");
  const [helpSection, setHelpSection] = useState<"ssh" | "offline">("ssh");
  const [helpOs, setHelpOs] = useState<"macos" | "linux" | "windows">(() => {
    const ua = typeof navigator !== "undefined" ? navigator.userAgent.toLowerCase() : "";
    if (ua.includes("win")) return "windows";
    if (ua.includes("mac")) return "macos";
    return "linux";
  });
  const [appVersion, setAppVersion] = useState<string>("0.1.0");

  useEffect(() => {
    getVersion()
      .then((v) => {
        if (v) setAppVersion(v);
      })
      .catch(() => {});
  }, []);
  const [pendingAiFixWarning, setPendingAiFixWarning] = useState<
    | { type: "single"; finding: SecurityFinding }
    | { type: "batch"; targets: SecurityFinding[] }
    | null
  >(null);

  const activeBrand = useMemo(() => getNasBrand(settings.nasBrand), [settings.nasBrand]);

  // AI Assistant Chat
  const [chatMessages, setChatMessages] = useState<ChatMessage[]>([]);
  const [chatInput, setChatInput] = useState<string>("");
  const [selectedIssueId, setSelectedIssueId] = useState<string>("");
  const [issueMenuOpen, setIssueMenuOpen] = useState<boolean>(false);
  const issuePickerRef = useRef<HTMLDivElement | null>(null);
  const [pendingScreenshots, setPendingScreenshots] = useState<
    { path: string; previewUrl: string }[]
  >([]);

  const activeBackendInfo = useMemo(
    () => backends.find((b) => b.id === selectedBackend),
    [backends, selectedBackend]
  );
  const activeFixBackendInfo = useMemo(
    () => backends.find((b) => b.id === fixBackend),
    [backends, fixBackend]
  );

  const riskSummary = useMemo(() => {
    const counts = { Critical: 0, High: 0, Medium: 0, Low: 0, Info: 0 };
    const sevWeight: Record<string, number> = {
      Critical: 5,
      High: 4,
      Medium: 3,
      Low: 2,
      Info: 1,
    };
    const catMap = new Map<
      string,
      { category: string; label: string; total: number; highestSeverity: SecurityFinding["severity"] }
    >();
    let resolvedCount = 0;
    let penalty = 0;

    for (const f of findings) {
      counts[f.severity] = (counts[f.severity] || 0) + 1;
      const isResolved =
        Boolean(fixResults[f.id]?.success) ||
        aiFixReports[f.id]?.status === "applied" ||
        Boolean(manualRecheckResults[f.id]?.resolved);
      if (isResolved) {
        resolvedCount += 1;
      } else {
        if (f.severity === "Critical") penalty += 25;
        else if (f.severity === "High") penalty += 14;
        else if (f.severity === "Medium") penalty += 6;
        else if (f.severity === "Low") penalty += 2;
      }

      const existing = catMap.get(f.category);
      if (!existing) {
        const meta = RISK_CATEGORIES.find((c) => c.id === f.category);
        catMap.set(f.category, {
          category: f.category,
          label: meta ? meta.label : f.category,
          total: 1,
          highestSeverity: f.severity,
        });
      } else {
        existing.total += 1;
        if (sevWeight[f.severity] > sevWeight[existing.highestSeverity]) {
          existing.highestSeverity = f.severity;
        }
      }
    }

    const score = Math.max(0, Math.min(100, 100 - penalty));
    const unresolvedCrit = findings.filter(
      (f) =>
        f.severity === "Critical" &&
        !fixResults[f.id]?.success &&
        aiFixReports[f.id]?.status !== "applied" &&
        !manualRecheckResults[f.id]?.resolved
    ).length;
    const unresolvedHigh = findings.filter(
      (f) =>
        f.severity === "High" &&
        !fixResults[f.id]?.success &&
        aiFixReports[f.id]?.status !== "applied" &&
        !manualRecheckResults[f.id]?.resolved
    ).length;

    let riskLevel: "Critical" | "High" | "Moderate" | "Low" | "Healthy" = "Healthy";
    if (unresolvedCrit > 0 || score < 40) riskLevel = "Critical";
    else if (unresolvedHigh > 0 || score < 65) riskLevel = "High";
    else if (score < 85) riskLevel = "Moderate";
    else if (findings.length > 0 && resolvedCount < findings.length) riskLevel = "Low";

    const byCategory = Array.from(catMap.values()).sort(
      (a, b) =>
        sevWeight[b.highestSeverity] - sevWeight[a.highestSeverity] ||
        b.total - a.total ||
        a.label.localeCompare(b.label)
    );

    return { counts, resolvedCount, score, riskLevel, byCategory };
  }, [findings, fixResults, aiFixReports, manualRecheckResults]);

  const filteredFindings = useMemo(
    () =>
      findings.filter((f) => {
        if (sevFilter && f.severity !== sevFilter) return false;
        if (catFilter && f.category !== catFilter) return false;
        return true;
      }),
    [findings, sevFilter, catFilter]
  );

  const hasSshCredentials = Boolean(
    username.trim() && (authMethod !== "password" || password)
  );

  const buildCreds = () => ({
    host,
    port: Number(port),
    username,
    password,
    auth_method: authMethod,
    ssh_key_path: sshKeyPath.trim() || null,
    ssh_key_passphrase: sshKeyPassphrase || null,
  });
  const sshVerified = connInfo !== null;
  const sudoVerified = Boolean(connInfo?.can_sudo);

  const isCategoryEnabled = (req: "none" | "ssh" | "sudo" | "ssh_or_offline"): boolean => {
    if (req === "none") return true;
    if (req === "ssh") return sshVerified;
    if (req === "ssh_or_offline") return sshVerified || offlineFiles.length > 0;
    return settings.useAdminRights && sudoVerified;
  };

  const availableCategories = useMemo(
    () => RISK_CATEGORIES.filter((c) => isCategoryEnabled(c.requirement)),
    [sshVerified, sudoVerified, settings.useAdminRights, offlineFiles.length]
  );
  const selectedAvailableCategories = useMemo(
    () =>
      selectedCategories.filter((id) =>
        availableCategories.some((c) => c.id === id)
      ),
    [selectedCategories, availableCategories]
  );

  const allSelected =
    availableCategories.length > 0 &&
    selectedAvailableCategories.length === availableCategories.length &&
    customChecks.every((c) => c.enabled);

  useEffect(() => {
    const sanitized = profiles.map(({ id, name, host: h, port: p, auth_method, ssh_key_path }) => ({
      id,
      name,
      host: h,
      port: p,
      auth_method: auth_method || "auto",
      ssh_key_path: ssh_key_path || "",
    }));
    localStorage.setItem("nas_profiles_v1", JSON.stringify(sanitized));
  }, [profiles]);

  useEffect(() => {
    localStorage.setItem("nas_custom_checks_v1", JSON.stringify(customChecks));
  }, [customChecks]);

  useEffect(() => {
    localStorage.setItem("nas_guard_settings_v1", JSON.stringify(settings));
    document.documentElement.setAttribute("data-theme", settings.theme);
    const fontMap: Record<FontSizeOption, string> = {
      small: "13px",
      medium: "15px",
      large: "17px",
      xlarge: "19px",
    };
    document.documentElement.style.setProperty("--base-font-size", fontMap[settings.fontSize]);
  }, [settings]);

  const refreshBackends = async () => {
    try {
      const list = await invoke<AiBackendInfo[]>("discover_ai_backends", {
        customBackend: selectedBackend || null,
        customProgram: customCliPath.trim() || null,
      });
      setBackends(list);
      const firstAvail = list.find((b) => b.available);
      const current = list.find((b) => b.id === selectedBackend);
      if (current && !current.available && firstAvail) {
        setSelectedBackend(firstAvail.id);
      }
      const currentFix = list.find((b) => b.id === fixBackend);
      if (currentFix && !currentFix.available && firstAvail) {
        setFixBackend(firstAvail.id);
      }
    } catch (e) {
      setErrorMsg(String(e));
    }
  };

  useEffect(() => {
    refreshBackends();
    invoke<string[]>("discover_ssh_keys")
      .then((keys) => setDetectedSshKeys(keys))
      .catch(() => {});
  }, [customCliPath]);

  useEffect(() => {
    let unlisten: (() => void) | undefined;
    listen<string>("ai-progress", (event) => {
      if (multiBatchAuditActiveRef.current) return;
      if (typeof event.payload === "string" && event.payload.trim()) {
        setAiProgress(event.payload);
      }
    }).then((fn) => {
      unlisten = fn;
    });
    return () => {
      if (unlisten) unlisten();
    };
  }, []);

  useEffect(() => {
    if (!busy && !aiBusy) {
      setElapsedSec(0);
      return;
    }
    const id = window.setInterval(() => {
      setElapsedSec((s) => s + 1);
    }, 1000);
    return () => window.clearInterval(id);
  }, [busy, aiBusy]);

  const handleStopAi = async () => {
    auditCancelledRef.current = true;
    try {
      await invoke<boolean>("cancel_ai_analysis");
      setAiProgress("Stopping AI process...");
    } catch (e) {
      setErrorMsg(String(e));
    }
  };

  useEffect(() => {
    let cancelled = false;
    setModelsLoading(true);
    (async () => {
      try {
        const list = await invoke<AiModelInfo[]>("list_ai_models", {
          backendId: selectedBackend,
          customProgram: customCliPath.trim() || null,
        });
        if (!cancelled) {
          setModels(list);
          if (list.length > 0) {
            setSelectedModel((prev) =>
              prev && list.some((m) => m.id === prev) ? prev : list[0].id
            );
          } else {
            setSelectedModel("");
          }
        }
      } catch (e) {
        if (!cancelled) setErrorMsg(String(e));
      } finally {
        if (!cancelled) setModelsLoading(false);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [selectedBackend, customCliPath]);

  useEffect(() => {
    let cancelled = false;
    setFixModelsLoading(true);
    (async () => {
      try {
        const list = await invoke<AiModelInfo[]>("list_ai_models", {
          backendId: fixBackend,
          customProgram: customCliPath.trim() || null,
        });
        if (!cancelled) {
          setFixModels(list);
          if (list.length > 0) {
            setFixModel((prev) =>
              prev && list.some((m) => m.id === prev) ? prev : list[0].id
            );
          } else {
            setFixModel("");
          }
        }
      } catch (e) {
        if (!cancelled) setErrorMsg(String(e));
      } finally {
        if (!cancelled) setFixModelsLoading(false);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [fixBackend, customCliPath]);

  const handleSelectProfile = (id: string) => {
    setActiveProfileId(id);
    const p = profiles.find((x) => x.id === id);
    if (p) {
      setHost(p.host);
      setPort(p.port);
      setAuthMethod(p.auth_method || "auto");
      setSshKeyPath(p.ssh_key_path || "");
      setSshKeyPassphrase("");
      setUsername(""); // Clear username when switching NAS
      setPassword(""); // Clear password when switching NAS
      setConnInfo(null);
    }
  };

  const handleAddProfile = () => {
    const id = `nas-${Date.now()}`;
    const next: NasProfile = {
      id,
      name: `NAS ${profiles.length + 1}`,
      host: "",
      port: 22,
      auth_method: "auto",
      ssh_key_path: "",
    };
    setProfiles((prev) => [...prev, next]);
    setActiveProfileId(id);
    setHost("");
    setPort(22);
    setAuthMethod("auto");
    setSshKeyPath("");
    setSshKeyPassphrase("");
    setUsername("");
    setPassword("");
    setConnInfo(null);
    setErrorMsg("");
    setStatusMsg("New NAS profile created. Enter Host / IP and click Save Host.");
  };

  const handleSaveCurrentProfile = () => {
    const trimmedHost = host.trim();
    setProfiles((prev) =>
      prev.map((p) =>
        p.id === activeProfileId
          ? {
              ...p,
              name:
                !p.name || p.name === "My NAS" || /^NAS \d+$/.test(p.name)
                  ? trimmedHost || p.name
                  : p.name,
              host: trimmedHost,
              port,
              auth_method: authMethod,
              ssh_key_path: sshKeyPath.trim(),
            }
          : p
      )
    );
    setStatusMsg("Saved NAS host, port & auth method (username, password & passphrase are never saved).");
  };

  const handleDeleteProfile = (id: string) => {
    if (profiles.length <= 1) return;
    const filtered = profiles.filter((p) => p.id !== id);
    setProfiles(filtered);
    handleSelectProfile(filtered[0].id);
  };

  const toggleCategory = (id: string) => {
    setSelectedCategories((prev) =>
      prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]
    );
  };

  const toggleAllCategories = () => {
    const nextState = !allSelected;
    setSelectedCategories(nextState ? availableCategories.map((c) => c.id) : []);
    setCustomChecks((prev) => prev.map((c) => ({ ...c, enabled: nextState })));
  };

  const addCustomCheckLabel = (rawLabel: string): boolean => {
    const label = rawLabel.trim();
    if (!label) return false;
    setCustomChecks((prev) => {
      if (prev.some((c) => c.label.toLowerCase() === label.toLowerCase())) {
        return prev.map((c) =>
          c.label.toLowerCase() === label.toLowerCase() ? { ...c, enabled: true } : c
        );
      }
      return [...prev, { id: `custom-${Date.now()}`, label, enabled: true }];
    });
    return true;
  };

  const handleAddCustomCheck = () => {
    if (addCustomCheckLabel(newCheckInput)) {
      setNewCheckInput("");
    }
  };

  const handleAddSettingsCheck = () => {
    if (addCustomCheckLabel(settingsCheckInput)) {
      setSettingsCheckInput("");
    }
  };

  const toggleCustomCheck = (id: string) => {
    setCustomChecks((prev) =>
      prev.map((c) => (c.id === id ? { ...c, enabled: !c.enabled } : c))
    );
  };

  const removeCustomCheck = (id: string) => {
    setCustomChecks((prev) => prev.filter((c) => c.id !== id));
  };

  const handleTestConnection = async () => {
    setErrorMsg("");
    setStatusMsg("Testing SSH + sudo connection...");
    auditCancelledRef.current = false;
    setBusy(true);
    try {
      const info = await invoke<ConnectionInfo>("test_nas_connection", {
        creds: buildCreds(),
      });
      setConnInfo(info);
      setStatusMsg(`Connected to ${info.hostname}`);
    } catch (e) {
      setConnInfo(null);
      setErrorMsg(String(e));
      setStatusMsg("");
    } finally {
      setBusy(false);
    }
  };

  const handlePickOfflineFiles = async () => {
    try {
      const picked = await invoke<string[]>("pick_offline_files");
      if (picked.length > 0) {
        setOfflineFiles((prev) => Array.from(new Set([...prev, ...picked])));
        setSelectedCategories((prev) =>
          prev.includes("dsm_logs_config") ? prev : [...prev, "dsm_logs_config"]
        );
      }
    } catch (e) {
      setErrorMsg(String(e));
    }
  };

  const handleRemoveOfflineFile = (pathToRemove: string) => {
    setOfflineFiles((prev) => prev.filter((p) => p !== pathToRemove));
  };

  const handleRunAudit = async () => {
    // If user typed a custom check in the text box without clicking Add, include it automatically
    let effectiveCustomChecks = customChecks;
    const pendingCustom = newCheckInput.trim();
    if (pendingCustom) {
      const added: CustomRiskCheck = {
        id: `custom-${Date.now()}`,
        label: pendingCustom,
        enabled: true,
      };
      effectiveCustomChecks = [...customChecks, added];
      setCustomChecks(effectiveCustomChecks);
      setNewCheckInput("");
    }

    const activeCustomLabels = effectiveCustomChecks
      .filter((c) => c.enabled)
      .map((c) => c.label);

    if (selectedAvailableCategories.length === 0 && activeCustomLabels.length === 0) {
      setErrorMsg("Select at least one available risk category or add a custom check.");
      return;
    }
    if (!host.trim() && offlineFiles.length === 0) {
      setErrorMsg("Enter NAS host / URL, or load an offline .dss / DSM log file.");
      return;
    }

    setErrorMsg("");
    auditCancelledRef.current = false;
    setBusy(true);
    setFixResults({});
    setCheckedFixes({});
    setCheckedAiFixes({});
    setAiFixReports({});
    setManualRecheckResults({});
    setRecheckingFindingIds({});
    setFindings([]);
    setAttackChains([]);
    setSevFilter(null);
    setCatFilter(null);
    setRawAiReport("");
    setStatusMsg(
      sshVerified
        ? connInfo?.can_sudo
          ? "1/2 Running read-only admin security probes on NAS via SSH..."
          : "1/2 Running non-sudo read-only security probes on NAS via SSH..."
        : offlineFiles.length > 0 && !host.trim()
          ? "1/2 Parsing offline .dss backup / DSM log files..."
          : "1/2 Running remote (no-SSH) security probes..."
    );

    try {
      let probeResults: AuditProbeResult[] = [];
      let allowedCategories: string[] = [];

      if (sshVerified && hasSshCredentials) {
        const probeCategories =
          selectedAvailableCategories.length === RISK_CATEGORIES.length
            ? ["all"]
            : [...selectedAvailableCategories];
        if (activeCustomLabels.length > 0) {
          probeCategories.push("custom");
        }
        probeResults = await invoke<AuditProbeResult[]>("run_nas_audit", {
          creds: buildCreds(),
          categories: probeCategories,
        });
        allowedCategories = [
          ...selectedAvailableCategories,
          ...(activeCustomLabels.length > 0 ? ["custom"] : []),
        ];
      } else {
        const remoteCats = selectedAvailableCategories.filter((c) => c !== "dsm_logs_config");
        if (activeCustomLabels.length > 0) {
          remoteCats.push("custom");
        }
        if (host.trim() && remoteCats.length > 0) {
          probeResults = await invoke<AuditProbeResult[]>("run_remote_audit", {
            host,
            categories: remoteCats,
          });
        }
        allowedCategories = [...selectedAvailableCategories];
        if (activeCustomLabels.length > 0) {
          allowedCategories.push("custom");
        }
      }

      if (offlineFiles.length > 0) {
        const offlineRes = await invoke<AuditProbeResult>("run_offline_file_audit", {
          paths: offlineFiles,
        });
        probeResults = [...probeResults, offlineRes];
        if (!allowedCategories.includes("dsm_logs_config")) {
          allowedCategories.push("dsm_logs_config");
        }
      }
      setProbes(probeResults);

      setStatusMsg(
        `2/2 Analyzing findings with ${selectedBackend}${selectedModel ? ` (${selectedModel})` : ""}...`
      );
      const customCheckSection =
        activeCustomLabels.length > 0
          ? `\nADDITIONAL CUSTOM CHECKS REQUESTED BY USER (evaluate each one explicitly and include findings or an "Info" status item for each):\n${activeCustomLabels
              .map((label) => `- ${label}`)
              .join("\n")}\n`
          : "";

      const modeNote =
        sshVerified && hasSshCredentials
          ? connInfo?.can_sudo
            ? `NAS "${host}" (SSH admin/sudo audit${offlineFiles.length > 0 ? " + offline .dss/logs" : ""})`
            : `NAS "${host}" (SSH non-sudo limited audit${offlineFiles.length > 0 ? " + offline .dss/logs" : ""})`
          : offlineFiles.length > 0 && !host.trim()
            ? `Offline ${activeBrand.osName} backup/log files (.dss / DSM logs only — no live network or SSH connection)`
            : `NAS "${host}" (REMOTE NO-SSH audit${offlineFiles.length > 0 ? " + offline .dss/logs" : ""}: only external ports, anonymous web access${offlineFiles.length > 0 ? ", and uploaded .dss/log files" : ""} were inspected; do NOT invent missing SSH-only findings)`;

      const reasoningPromptNote =
        settings.reasoningMode === "non_technical"
          ? `REASONING LEVEL: NON-TECHNICAL USER.
- Write "title", "recommendation", and "manual_ui_step" in plain, friendly, everyday language (explain any unavoidable technical term simply).
- You MUST include "simple_example": 2 to 3 sentences giving a simple, concrete real-world example/analogy of what could go wrong if this risk is left unfixed (or a 2-sentence plain reassurance if severity is "Info").`
          : `REASONING LEVEL: TECHNICAL USER.
- Be concise, precise, and technical in "evidence" and "recommendation".
- Omit "simple_example" or set it to null.`;

      const adminFixNote = settings.useAdminRights
        ? `- "fix_command": safe, non-destructive shell command (run as root via sudo) to fix it automatically, OR null if it requires manual DSM UI action, router change, or password/secret rotation (NEVER include file deletion commands like rm/unlink)`
        : `- "fix_command": null (Admin/sudo rights are disabled in user Settings; provide manual_ui_step instead)`;

      const buildAuditPrompt = (
        batchAllowedCategories: string[],
        batchChecklist: string,
        batchCustomSection: string,
        batchLogs: string
      ) => `You are a ${activeBrand.systemContext} security auditor.
Analyze the following read-only audit output from ${modeNote} and return a single JSON object inside a \`\`\`json ... \`\`\` code block with this exact shape:
{
  "findings": [ ... ],
  "attack_chains": [ ... ]
}

Each item in "findings" MUST have:
- "id": short unique string (e.g., "fix-1")
- "severity": "Critical" | "High" | "Medium" | "Low" | "Info"
- "category": one of ${batchAllowedCategories.join(", ")}
- "title": concise issue title
- "evidence": exact file path, port, or process observed
- "evidence_quote": REQUIRED exact verbatim line or snippet copied directly from AUDIT OUTPUT above (do NOT paraphrase or invent)
- "compliance_refs": array of 1 to 3 relevant standards/advisories when applicable (e.g., ["CIS Docker 5.1", "NIST AC-2", "Synology DSM Hardening"]), or []
${settings.reasoningMode === "non_technical" ? '- "simple_example": 2 to 3 sentences explaining the risk with a simple everyday example for a non-technical user\n' : ""}- "recommendation": clear step-by-step explanation of the risk and what to do, formatted as numbered lines separated by "\\n" (e.g. "1. Risk...\\n2. Action...")
${adminFixNote}
- "manual_ui_step": step-by-step ${activeBrand.osName} / Router instructions as numbered lines separated by "\\n" (e.g. "1. Open DSM Control Panel...\\n2. Go to..."), OR null

In "attack_chains", list 0 to 4 realistic multi-step attack paths ONLY if two or more findings combine to create a chained risk (e.g. exposed SSH/DSM port + weak password auth + brute-force logs = Account Takeover). Do NOT introduce any new package, vulnerability, or claim in "attack_chains" that is not already proven in the referenced "findings". Each item in "attack_chains" MUST have:
- "title": short attack path title
- "severity": "Critical" | "High" | "Medium" | "Low"
- "finding_ids": array of 2 or more "id" strings from "findings" above that combine to form this chain (e.g. ["fix-1", "fix-3"])
- "steps": array of 2 to 4 short step strings showing how the weaknesses chain together
- "impact": 1 sentence describing the final impact if exploited

${reasoningPromptNote}

SELECTED RISK CATEGORIES TO AUDIT (MANDATORY: emit at least one JSON item for EVERY category below so the user gets a status report for each area — if a category is healthy with no risks found, return a severity "Info" item summarizing what was checked and confirming it is healthy, with "fix_command": null and "manual_ui_step": null):
${batchChecklist}
${batchCustomSection}
ACCURACY & FALSE-POSITIVE RULES:
1. Do NOT report a container as "running as root" solely because "User=" is empty in "docker inspect":
   - Check "SecOpt=", "DOCKER RUNNING PROCESS UIDS (docker top)", and "DOCKER NON-ROOT UID/GID ENV VARS".
   - If "SecOpt" includes "no-new-privileges:true" AND either "docker top" shows the main app process running as a non-root UID (e.g. 1026, 1000, 999, 70, 100 via gosu/s6/entrypoint privilege drop) OR the container mounts "/var/run/docker.sock" (e.g. Portainer, which requires root on Synology for socket access), it is ALREADY properly hardened — do NOT flag it as a risk.
   - Only flag a container if its main application process actually runs as UID 0 unnecessarily, OR it lacks "no-new-privileges:true", OR it has "no-new-privileges:false".
2. Only report findings supported by concrete evidence in AUDIT OUTPUT; do not guess or invent missing details.
3. Never include destructive commands that could lock out SSH port ${port} or break running Docker containers.
4. For storage/capacity findings, NEVER suggest removing DSM core directories (/usr, /etc, /var/packages, /lib, /bin, /sbin) or user volume data (/volume*); only recommend removing verified safe caches, temp files, or rotated logs (e.g., /root/.npm/_cacache, /root/.cache).
5. DSM Packages & WebStation:
   - Do NOT assume a package (e.g. phpMyAdmin) is "unused" merely because it is absent from ReverseProxy.json; check "WEB STATION ALIASES & ACL INCLUDES (.w3conf)", "WEB STATION PORTAL ACLS (Portal.json)", and "LOCAL DB SOCKETS" (e.g. MariaDB on 127.0.0.1:3307).
   - Synology Web Station stores IP restrictions in separate .acl.<uuid>.conf files referenced via "include" in .w3conf and in Portal.json ("acl="). Do NOT flag a Web Station portal/alias (e.g. /phpMyAdmin) as missing IP restrictions if "WEB STATION PORTAL ACLS" shows an ACL (not NONE), its .w3conf includes .acl., or LOCAL_PHPMYADMIN_HTTPS_CODE=403.
   - Do NOT claim a third-party/demo SPK CGI script (e.g. DemoUiSpk7) is an unauthenticated remote foothold if "THIRD-PARTY PACKAGE CGI AUTH CHECKS" shows it enforces DSM admin checks (syno_cgi / usr_priv / app_priv / isAdmin).
6. Auto-Block vs. Email Notifications:
   - Check "AUTOBLOCK DB STATUS" before claiming Auto-Block is broken. "SLIBPluginSDKInit() failed" only affects the notification plugin hook, NOT IP blocking itself. If AutoBlockIP has blocked entries, state clearly that IP blocking is active while email/notification alerting is failing.
7. Immutable Snapshots (worm_lock=false):
   - State accurately that "worm_lock=false" allows an attacker who already has DSM admin/root access to delete local Btrfs snapshots; do NOT claim immutable snapshots prevent an admin-level attacker from encrypting live files (they only protect locked point-in-time snapshots for clean recovery).
8. Database Security:
   - Never assume a database password is weak if its status is "[OK len=...]" or "[ENV_VAR_REF]"; only flag "[EMPTY]", "[SHORT:<12]", "[DEFAULT/WEAK]", root/postgres app DB users, unauthenticated Redis ("REDIS_NO_AUTH"), exposed DB ports on 0.0.0.0, or exposed .sql/.sqlite files.
9. Synology DSM Firewall & Port Exposure (iptables / ip6tables):
   - Synology DSM sets "Chain INPUT (policy ACCEPT)" and delegates filtering to custom sub-chains ("DOS_PROTECT", "INPUT_FIREWALL", "VPN_SERVER_INPUT"). Do NOT report "IPTABLES INPUT (empty)" or claim the host firewall is disabled merely because "Chain INPUT" has only jump targets and no direct ACCEPT/DROP rules.
   - Always inspect "IPTABLES INPUT_FIREWALL (SYNOLOGY DSM)", "IP6TABLES INPUT & INPUT_FIREWALL", "SYNOFIREWALL", and "/usr/syno/etc/firewall.d/" (e.g. "status": true, default policy Deny / DROP).
   - When a service (e.g. rsync 873, slapd 636, smbd 139/445, iSCSI 3261-3264, nginx/DSM ports) binds to "0.0.0.0" or ":::", cross-check "INPUT_FIREWALL" and "ip6tables INPUT_FIREWALL": if external IPs are blocked by a trailing "DROP" rule (and only LAN/Docker CIDRs like 192.168.0.0/16, 172.16.0.0/12, or specific allowlisted peer IPs are permitted), do NOT report it as publicly/externally exposed. Report accurately which source ranges/IPs are allowed and confirm the firewall is actively filtering, or emit an "Info" finding if everything is properly restricted.
10. Synology DSM 2FA Enforcement (otp_enforce_option in /etc/synoinfo.conf):
   - In Synology DSM, "otp_enforce_option=\"user\"" means "All users" (2FA IS mandatory for every user including administrators), "otp_enforce_option=\"admin\"" means "Administrator group users" (2FA IS mandatory for all admins), "otp_enforce_option=\"custom\"" means specific users/groups, and "none"/unset means optional.
   - Do NOT report "2FA is not required for administrator accounts" or "optional per user" when otp_enforce_option="user" or otp_enforce_option="admin".
11. Mail Server Port Allowlist:
   - If the NAS has a mail server running (e.g., Synology MailPlus Server, Mail Server, Postfix, or Dovecot detected in listening ports, running processes, or installed packages), the following ports MUST be added to/kept in the allow list and must NOT be flagged as unnecessary exposure or recommended to be blocked:
     * Port 25 (SMTP): Open
     * Port 465 (SMTPS): Open
     * Port 587 (Submission): Open
     * Port 993 (IMAPS): Open
   - If a mail server is running and any of these ports (25, 465, 587, 993) are blocked or missing from the firewall allow list, report it and recommend adding them to the allow list.
12. Web Station Folder Permissions & Directory Browsing (/volume*/web):
   - Static web files should be 644 (read-only for web server/visitors, not world-writable, not executable) and directories 755, owned by the non-root site maintainer with group "users" (avoid leftover numeric UIDs/GIDs such as GID 20 or root:root on site subfolders).
   - If Apache "Options Indexes" or Nginx "autoindex on" exposes directory listings on subfolders lacking index.html/index.php (e.g., assets/), recommend adding "Options -Indexes" in .htaccess (chmod 644) or disabling autoindex.
   - If "FACT: WEB_ACCESS_PERMS_AND_INDEXING_OK" or "FACT: WEB_FOLDER_OWNERSHIP_AND_PERMISSIONS_OK" is present, do NOT invent web permission issues.
13. Loopback-Only Services (127.0.0.1 / ::1):
   - Services bound exclusively to 127.0.0.1 or ::1 (marked "LOOPBACK_ONLY") are NOT reachable from the LAN or internet (e.g., Docker containers fronted by Synology Reverse Proxy). Responding on 127.0.0.1 is expected and is NOT a security risk.
   - NEVER flag a port as an exposed, unauthenticated, or anonymous web service solely because 127.0.0.1:<port> responds with HTTP 200. Only flag web endpoints that are actually listening on a non-loopback interface ("NON_LOOPBACK_PORT") or exposed via a Reverse Proxy rule without authentication/ACL.

AUDIT OUTPUT:
${batchLogs}`;

      // Analyze 1 category per AI call so every category gets full context attention
      // and its own JSON output budget without cross-category compression.
      const CATEGORY_BATCH_SIZE = 1;
      const categoryBatches: string[][] = [];
      for (let i = 0; i < allowedCategories.length; i += CATEGORY_BATCH_SIZE) {
        categoryBatches.push(allowedCategories.slice(i, i + CATEGORY_BATCH_SIZE));
      }
      if (categoryBatches.length === 0) {
        categoryBatches.push(allowedCategories);
      }

      setAiBusy(true);
      const totalBatches = categoryBatches.length;
      multiBatchAuditActiveRef.current = totalBatches > 1;
      const batchOutputs: {
        rawText: string;
        findings: SecurityFinding[];
        chains: AttackChain[];
        conversationId: string | null;
      }[] = new Array(totalBatches);

      let completedBatches = 0;
      let nextBatchIndex = 0;
      const concurrency = Math.min(3, totalBatches);
      const activeLabels = new Set<string>();

      const getCategoryLabel = (catId: string) =>
        catId === "custom"
          ? "Custom Checks"
          : RISK_CATEGORIES.find((c) => c.id === catId)?.label ?? catId;

      const updateBatchProgress = () => {
        if (totalBatches === 1) {
          setAiProgress(`Analyzing ${getCategoryLabel(categoryBatches[0][0] ?? "")} with ${selectedBackend}...`);
          return;
        }
        const activeStr = Array.from(activeLabels).join(", ");
        setAiProgress(
          activeStr
            ? `Analyzing ${totalBatches} categories (${completedBatches}/${totalBatches} done) — processing: ${activeStr}`
            : `Analyzing ${totalBatches} categories (${completedBatches}/${totalBatches} done)...`
        );
      };

      updateBatchProgress();

      const runBatchWorker = async () => {
        while (true) {
          if (auditCancelledRef.current) return;
          const idx = nextBatchIndex++;
          if (idx >= totalBatches) return;

          const batchCats = categoryBatches[idx];
          const batchLabel = batchCats.map(getCategoryLabel).join(", ");
          activeLabels.add(batchLabel);
          updateBatchProgress();

          try {
            const batchSet = new Set(batchCats);
            const batchProbes = probeResults.filter((p) => batchSet.has(p.category));
            const effectiveProbes = batchProbes.length > 0 ? batchProbes : probeResults;
            const batchLogs = effectiveProbes
              .map((p) => `### CATEGORY: ${p.category}\n${p.output}`)
              .join("\n\n");
            const batchChecklist = batchCats
              .filter((catId) => catId !== "custom")
              .map((catId) => {
                const cat = RISK_CATEGORIES.find((c) => c.id === catId);
                return cat ? `- ${cat.id} (${cat.label}): ${cat.checkFocus}` : `- ${catId}`;
              })
              .join("\n");
            const batchCustomSection = batchCats.includes("custom") ? customCheckSection : "";
            const batchPrompt = buildAuditPrompt(
              batchCats,
              batchChecklist || (batchCustomSection ? "- custom: Evaluate requested custom checks below." : ""),
              batchCustomSection,
              batchLogs
            );

            const res = await invoke<{ text: string; conversation_id: string | null }>(
              "run_ai_analysis",
              {
                request: {
                  backend_id: selectedBackend,
                  custom_program: customCliPath || null,
                  model: selectedModel,
                  effort: activeBackendInfo?.supports_effort ? effort : null,
                  conversation_id: null,
                  prompt: batchPrompt,
                  screenshot_paths: [],
                },
              }
            );

            if (auditCancelledRef.current) return;
            const batchFindings = extractJsonFindings(res.text, batchLogs);
            const batchChains = extractAttackChains(res.text, batchFindings);
            batchOutputs[idx] = {
              rawText: res.text,
              findings: batchFindings,
              chains: batchChains,
              conversationId: res.conversation_id,
            };

            completedBatches += 1;
          } finally {
            activeLabels.delete(batchLabel);
            if (!auditCancelledRef.current) {
              updateBatchProgress();
            }
          }
        }
      };

      try {
        await Promise.all(Array.from({ length: concurrency }, () => runBatchWorker()));
      } finally {
        multiBatchAuditActiveRef.current = false;
      }
      if (auditCancelledRef.current) {
        throw new Error("Analysis cancelled by user.");
      }

      const parsed: SecurityFinding[] = [];
      const parsedChains: AttackChain[] = [];
      const rawSegments: string[] = [];
      let lastConvId: string | null = null;
      let globalFixCounter = 1;

      for (let i = 0; i < totalBatches; i++) {
        const out = batchOutputs[i];
        if (!out) continue;
        if (out.conversationId) lastConvId = out.conversationId;
        rawSegments.push(
          totalBatches > 1
            ? `=== BATCH ${i + 1}/${totalBatches}: ${categoryBatches[i].join(", ")} ===\n${out.rawText}`
            : out.rawText
        );
        const idMap = new Map<string, string>();
        for (const f of out.findings) {
          const newId = `fix-${globalFixCounter++}`;
          idMap.set(f.id, newId);
          parsed.push({ ...f, id: newId });
        }
        for (const c of out.chains) {
          const remappedIds = (c.finding_ids ?? [])
            .map((oldId) => idMap.get(oldId) ?? oldId)
            .filter((fid) => parsed.some((pf) => pf.id === fid));
          if (remappedIds.length >= 2) {
            parsedChains.push({ ...c, finding_ids: remappedIds });
          }
        }
      }

      if (lastConvId) setConversationId(lastConvId);
      setRawAiReport(rawSegments.join("\n\n"));
      setFindings(parsed);
      setAttackChains(parsedChains);
      const defaultChecked: Record<string, boolean> = {};
      const defaultAiChecked: Record<string, boolean> = {};
      for (const f of parsed) {
        if (f.fix_command && (f.severity === "Critical" || f.severity === "High")) {
          defaultChecked[f.id] = true;
        }
        if (f.severity !== "Low" && f.severity !== "Info") {
          defaultAiChecked[f.id] = true;
        }
      }
      setCheckedFixes(defaultChecked);
      setCheckedAiFixes(defaultAiChecked);
      setActiveTab("findings");
      const verifiedCount = parsed.filter((f) => f.verified === true).length;
      const reviewCount = parsed.filter((f) => f.verified === false).length;
      setStatusMsg(
        `Audit complete: ${parsed.length} findings (${verifiedCount} verified${reviewCount > 0 ? `, ${reviewCount} need review` : ""}).`
      );
    } catch (e) {
      setErrorMsg(String(e));
      setStatusMsg("");
    } finally {
      setAiBusy(false);
      setAiProgress("");
      setBusy(false);
    }
  };

  const hasDestructiveDeleteCommand = (script: string): boolean => {
    // Block file-deletion commands so AI auto-fix never deletes files on the NAS
    return /(?:^|[;&|\n`$(])\s*(?:sudo\s+)?(?:rm|unlink|rmdir|shred)\b|\bfind\b[^\n;|&]*\s-delete\b/m.test(
      script
    );
  };

  const runSingleFixWithAi = async (finding: SecurityFinding): Promise<void> => {
    if (!settings.useAdminRights) {
      setErrorMsg("Admin rights (sudo) are disabled in Settings. Enable 'Use Admin Rights' to allow AI auto-fix.");
      return;
    }
    setFixingFindingIds((prev) => ({ ...prev, [finding.id]: true }));
    setAiBusy(true);

    try {
      let info = connInfo;
      if (!info) {
        setAiProgress("Verifying SSH sudo (admin) privileges...");
        info = await invoke<ConnectionInfo>("test_nas_connection", {
          creds: buildCreds(),
        });
        setConnInfo(info);
      }
      if (!info.can_sudo) {
        setErrorMsg(
          "This SSH account does not have sudo (admin) privileges. Fix with AI requires admin access."
        );
        return;
      }

      // Iterative agentic SSH loop (up to 20 steps, preserving conversation_id)
      const MAX_STEPS = 20;
      let fixConvId: string | null = null;
      const transcript: string[] = [];
      let finalReport: AiFixReport | null = null;

      const playbook = activeBrand.getPlaybook(finding.category, finding.title);
      const nonTechSummaryRule =
        settings.reasoningMode === "non_technical"
          ? `\n6. NON-TECHNICAL SUMMARY: In your final "summary", explain what was done in plain everyday language AND include a 2–3 sentence simple real-world example of what the risk was.`
          : "";

      let nextPrompt = `You are an expert ${activeBrand.systemContext} security engineer fixing a NAS finding on "${host}" (SSH port ${port}) as root via sudo.

Finding:
- Title: ${finding.title}
- Category: ${finding.category}
- Evidence: ${finding.evidence}
- Recommendation: ${finding.recommendation}
- Manual Steps: ${finding.manual_ui_step || "None"}

${playbook}

Mandatory Safety Rules:
1. DO NOT BREAK ANY SERVICES: Inspect running services/containers/ports first. Never lock out SSH port ${port}, never stop unrelated services, and ensure dependent services remain healthy. "docker" is in /usr/local/bin.
2. BACKUP BEFORE ACTION: Always create a timestamped .bak backup before modifying ANY config file (e.g. cp -a file file.bak.$(date +%Y%m%d%H%M%S)) and record every backup path in "backup_files".
3. VERIFY & ROLLBACK ON FAILURE: After every change, run a live verification check (e.g. nginx -t, sshd -t, docker ps, curl health check, ss -tulnp). If verification fails or any service fails to start, IMMEDIATELY restore the .bak backup, reload/restart the service to restore healthy state, verify recovery, and return status "failed" explaining the rollback.
4. NEVER DELETE FILES: Do NOT run rm, unlink, rmdir, shred, or find -delete. If resolving this finding requires deleting files (e.g. exposed backups, archives, .git folders, or caches), do NOT delete them — return status "manual_only" with clear manual steps for the user to review and delete them.
5. Only mark status "applied" AFTER live verification succeeds.${nonTechSummaryRule}

You work interactively in steps (max ${MAX_STEPS} steps). On each turn, return ONLY a JSON object inside \`\`\`json ... \`\`\` using ONE of these two formats:

Option A — Run a bash script on the NAS via sudo and inspect the output:
{
  "action": "run_ssh",
  "purpose": "short description of what this step checks or changes",
  "script": "bash commands to run as root via sudo"
}

Option B — Finish and return the final Fix Report (only AFTER you have verified the live result, or determined it requires manual UI):
{
  "action": "done",
  "status": "applied" | "manual_only" | "failed",
  "summary": "concise summary of what was fixed, verified, or why manual action is required",
  "credentials_or_changes": ["exact file changed, new credentials, or services restarted"],
  "backup_files": ["/path/to/file.bak"]
}`;

      for (let step = 1; step <= MAX_STEPS; step++) {
        setAiProgress(`[${fixModel || fixBackend}] "${finding.title}" — AI step ${step}/${MAX_STEPS}...`);
        const res: { text: string; conversation_id?: string | null } =
          await invoke("run_ai_analysis", {
            request: {
              backend_id: fixBackend,
              custom_program: customCliPath || null,
              model: fixModel,
              effort: activeFixBackendInfo?.supports_effort ? fixEffort : null,
              conversation_id: fixConvId,
              prompt: nextPrompt,
              screenshot_paths: [],
            },
          }
        );
        if (res.conversation_id) {
          fixConvId = res.conversation_id;
        }

        const parsed = extractJsonObject<{
          action?: string;
          purpose?: string;
          script?: string | null;
          fix_script?: string | null;
          status?: "applied" | "manual_only" | "failed";
          summary?: string;
          credentials_or_changes?: string[];
          backup_files?: string[];
        }>(res.text);

        if (!parsed) {
          finalReport = {
            status: "failed",
            summary: res.text || "AI returned an unparseable response.",
            credentials_or_changes: [],
            backup_files: [],
            raw_output: transcript.join("\n\n"),
          };
          break;
        }

        const scriptToRun =
          parsed.action === "run_ssh"
            ? parsed.script
            : !parsed.action && parsed.fix_script
              ? parsed.fix_script
              : null;

        if (scriptToRun) {
          const purpose = parsed.purpose || `Step ${step}`;
          if (hasDestructiveDeleteCommand(scriptToRun)) {
            transcript.push(
              `=== Step ${step}: ${purpose} (BLOCKED BY SAFETY POLICY: file deletion is forbidden) ===`
            );
            nextPrompt = `BLOCKED BY SAFETY POLICY: Your proposed script in Step ${step} contains a file deletion command (rm / unlink / rmdir / shred / find -delete), which is strictly forbidden.
NEVER delete files automatically. Instead, return {"action":"done","status":"manual_only",...} with clear step-by-step manual instructions for the user to review and delete the file(s) themselves.`;
            continue;
          }
          setAiProgress(`"${finding.title}" — ${purpose}...`);
          const execRes = await invoke<FixExecutionResult>("run_ssh_sudo_script", {
            creds: buildCreds(),
            script: scriptToRun,
          });
          const clipped =
            execRes.output.length > 10000
              ? `${execRes.output.slice(0, 10000)}\n...[truncated]`
              : execRes.output;
          transcript.push(
            `=== Step ${step}: ${purpose} (exit ${execRes.exit_code}) ===\n${clipped || "(no output)"}`
          );

          const remaining = MAX_STEPS - step;
          const budgetNote =
            remaining <= 2
              ? `\nIMPORTANT: Only ${remaining} step(s) remaining before the limit. Finish verifying and return {"action":"done",...} as soon as possible.`
              : "";

          nextPrompt = `Step ${step} (${purpose}) finished with exit_code=${execRes.exit_code}.
Output:
\`\`\`
${clipped || "(no output)"}
\`\`\`${budgetNote}

Continue fixing/verifying "${finding.title}". Return ONLY \`\`\`json ... \`\`\` with either {"action":"run_ssh",...} for the next command (e.g. apply fix, check logs, verify health) or {"action":"done",...} once verified.`;
          continue;
        }

        finalReport = {
          status: parsed.status || "applied",
          summary: parsed.summary || "Completed.",
          credentials_or_changes: parsed.credentials_or_changes || [],
          backup_files: parsed.backup_files || [],
          raw_output: transcript.join("\n\n"),
        };
        break;
      }

      if (!finalReport) {
        setAiProgress(`"${finding.title}" — wrapping up Fix Report...`);
        try {
          const wrapRes: { text: string } = await invoke("run_ai_analysis", {
            request: {
              backend_id: selectedBackend,
              custom_program: customCliPath || null,
              model: selectedModel,
              effort: activeBackendInfo?.supports_effort ? effort : null,
              conversation_id: fixConvId,
              prompt: `You have reached the ${MAX_STEPS}-step SSH execution limit for "${finding.title}". Do NOT output "run_ssh". Return ONLY \`\`\`json ... \`\`\` with {"action":"done","status":"applied"|"manual_only"|"failed","summary":"...","credentials_or_changes":[...],"backup_files":[...]} summarizing everything you completed, verified, and any remaining steps.`,
              screenshot_paths: [],
            },
          });
          const wrapParsed = extractJsonObject<{
            status?: "applied" | "manual_only" | "failed";
            summary?: string;
            credentials_or_changes?: string[];
            backup_files?: string[];
          }>(wrapRes.text);
          if (wrapParsed) {
            finalReport = {
              status: wrapParsed.status || "failed",
              summary: wrapParsed.summary || wrapRes.text,
              credentials_or_changes: wrapParsed.credentials_or_changes || [],
              backup_files: wrapParsed.backup_files || [],
              raw_output: transcript.join("\n\n"),
            };
          }
        } catch {
          // Fall through to fallback report below
        }
      }

      if (!finalReport) {
        finalReport = {
          status: "failed",
          summary: `Reached max ${MAX_STEPS} AI steps without a final report. Review the step logs below.`,
          credentials_or_changes: [],
          backup_files: [],
          raw_output: transcript.join("\n\n"),
        };
      }

      setAiFixReports((prev) => ({
        ...prev,
        [finding.id]: finalReport!,
      }));
      if (finalReport.status === "applied") {
        setCheckedAiFixes((prev) => ({ ...prev, [finding.id]: false }));
      }
    } catch (e) {
      setAiFixReports((prev) => ({
        ...prev,
        [finding.id]: {
          status: "failed",
          summary: String(e),
          credentials_or_changes: [],
          backup_files: [],
        },
      }));
    } finally {
      setFixingFindingIds((prev) => {
        const next = { ...prev };
        delete next[finding.id];
        if (Object.keys(next).length === 0) {
          setAiBusy(false);
          setAiProgress("");
        }
        return next;
      });
    }
  };

  const handleFixWithAi = (finding: SecurityFinding) => {
    if (!settings.useAdminRights) {
      setErrorMsg("Admin rights (sudo) are disabled in Settings. Enable 'Use Admin Rights' to use AI auto-fix.");
      return;
    }
    if (!hasSshCredentials) {
      setErrorMsg("Fix with AI requires SSH username and password with sudo (admin) privileges.");
      return;
    }
    setErrorMsg("");
    setPendingAiFixWarning({ type: "single", finding });
  };

  const eligibleFilteredFindings = useMemo(
    () =>
      filteredFindings.filter(
        (f) =>
          !fixResults[f.id]?.success &&
          aiFixReports[f.id]?.status !== "applied" &&
          !manualRecheckResults[f.id]?.resolved
      ),
    [filteredFindings, fixResults, aiFixReports, manualRecheckResults]
  );

  const selectedAiTargets = useMemo(
    () =>
      eligibleFilteredFindings.filter(
        (f) => checkedAiFixes[f.id] && !fixingFindingIds[f.id]
      ),
    [eligibleFilteredFindings, checkedAiFixes, fixingFindingIds]
  );

  const allAiSelected =
    eligibleFilteredFindings.length > 0 &&
    eligibleFilteredFindings.every((f) => !!checkedAiFixes[f.id]);

  const toggleAllAiFixes = () => {
    const next = !allAiSelected;
    setCheckedAiFixes((prev) => {
      const map: Record<string, boolean> = { ...prev };
      for (const f of eligibleFilteredFindings) {
        map[f.id] = next;
      }
      return map;
    });
  };

  const handleFixSelectedWithAi = () => {
    if (!settings.useAdminRights) {
      setErrorMsg("Admin rights (sudo) are disabled in Settings. Enable 'Use Admin Rights' to use AI auto-fix.");
      return;
    }
    if (!hasSshCredentials) {
      setErrorMsg("Fix Selected with AI requires SSH username and password with sudo (admin) privileges.");
      return;
    }
    const targets = selectedAiTargets;
    if (targets.length === 0) {
      setErrorMsg("No findings selected for AI fix. Check at least one issue's 'AI Fix' box.");
      return;
    }
    setErrorMsg("");
    setPendingAiFixWarning({ type: "batch", targets });
  };

  const executeConfirmedAiFix = async () => {
    const pending = pendingAiFixWarning;
    if (!pending) return;
    setPendingAiFixWarning(null);

    if (pending.type === "single") {
      setStatusMsg(`Running AI fix for "${pending.finding.title}"...`);
      await runSingleFixWithAi(pending.finding);
      setStatusMsg(`Finished AI fix for "${pending.finding.title}". Save the Fix Report if needed.`);
      return;
    }

    const targets = pending.targets;
    setStatusMsg(`Running AI fixes in parallel for ${targets.length} finding(s)...`);

    // Verify sudo once before fanning out
    let info = connInfo;
    if (!info) {
      try {
        info = await invoke<ConnectionInfo>("test_nas_connection", {
          creds: buildCreds(),
        });
        setConnInfo(info);
      } catch (e) {
        setErrorMsg(String(e));
        return;
      }
    }
    if (!info.can_sudo) {
      setErrorMsg(
        "This SSH account does not have sudo (admin) privileges. Fix All with AI requires admin access."
      );
      return;
    }

    const CONCURRENCY = 4;
    let completed = 0;
    let cursor = 0;

    const worker = async () => {
      while (cursor < targets.length) {
        const idx = cursor++;
        const item = targets[idx];
        await runSingleFixWithAi(item);
        completed += 1;
        setStatusMsg(
          `AI fixing in parallel: ${completed}/${targets.length} completed...`
        );
      }
    };

    const workers = Array.from(
      { length: Math.min(CONCURRENCY, targets.length) },
      () => worker()
    );
    await Promise.allSettled(workers);
    setStatusMsg(
      `Parallel AI fix complete (${completed}/${targets.length}). Review and save each AI Fix Report below.`
    );
  };

  const handleApplySelectedFixes = async () => {
    if (!settings.useAdminRights) {
      setErrorMsg("Admin rights (sudo) are disabled in Settings. Enable 'Use Admin Rights' to apply automated fixes.");
      return;
    }
    const toRun = findings
      .filter((f) => checkedFixes[f.id] && f.fix_command)
      .map((f) => [f.id, f.fix_command!] as [string, string]);

    if (toRun.length === 0) {
      setErrorMsg("No automated fixes selected.");
      return;
    }

    setErrorMsg("");
    auditCancelledRef.current = false;
    setBusy(true);
    setStatusMsg(`Applying ${toRun.length} approved fix(es) via SSH...`);
    try {
      const results = await invoke<FixExecutionResult[]>("apply_nas_fixes", {
        creds: buildCreds(),
        fixes: toRun,
      });
      const map: Record<string, FixExecutionResult> = { ...fixResults };
      const nextChecked: Record<string, boolean> = { ...checkedFixes };
      let succeeded = 0;
      let failed = 0;
      for (const r of results) {
        map[r.id] = r;
        if (r.success) {
          succeeded += 1;
          delete nextChecked[r.id];
        } else {
          failed += 1;
        }
      }
      setFixResults(map);
      setCheckedFixes(nextChecked);

      if (succeeded > 0) {
        setStatusMsg(
          `Applied ${succeeded}/${results.length} fix(es). Re-scanning NAS to refresh risk items...`
        );
        await handleRunAudit();
        if (failed > 0) {
          setErrorMsg(`${failed} fix(es) failed before re-scan; check remaining items below.`);
        }
      } else {
        setStatusMsg("No fixes succeeded. Review error results below.");
      }
    } catch (e) {
      setErrorMsg(String(e));
      setStatusMsg("");
    } finally {
      setBusy(false);
    }
  };

  const handleRecheckFinding = async (finding: SecurityFinding) => {
    if (recheckingFindingIds[finding.id]) return;

    const canSsh = sshVerified && hasSshCredentials;
    const canRemote = Boolean(host.trim()) && finding.category !== "dsm_logs_config";
    const canOffline = offlineFiles.length > 0;

    if (!canSsh && !canRemote && !canOffline) {
      setErrorMsg("Connect via SSH (or provide a host / offline files) to re-check this issue.");
      return;
    }

    setErrorMsg("");
    setRecheckingFindingIds((prev) => ({ ...prev, [finding.id]: true }));
    setStatusMsg(`Re-checking "${finding.title}" (${finding.category})...`);

    try {
      let freshProbes: AuditProbeResult[] = [];
      if (canSsh) {
        const probeCategory = RISK_CATEGORIES.some((c) => c.id === finding.category)
          ? finding.category
          : finding.category === "custom"
            ? "custom"
            : "all";
        freshProbes = await invoke<AuditProbeResult[]>("run_nas_audit", {
          creds: buildCreds(),
          categories: [probeCategory],
        });
      } else if (canRemote) {
        const probeCategory = RISK_CATEGORIES.some((c) => c.id === finding.category)
          ? finding.category
          : "ports_firewall";
        freshProbes = await invoke<AuditProbeResult[]>("run_remote_audit", {
          host,
          categories: [probeCategory],
        });
      } else if (canOffline) {
        const offlineRes = await invoke<AuditProbeResult>("run_offline_file_audit", {
          paths: offlineFiles,
        });
        freshProbes = [offlineRes];
      }

      if (freshProbes.length > 0) {
        setProbes((prev) => {
          const byCat = new Map(prev.map((p) => [p.category, p]));
          for (const fp of freshProbes) {
            byCat.set(fp.category, fp);
          }
          return Array.from(byCat.values());
        });
      }

      const combinedLogs = freshProbes
        .map((p) => `### CATEGORY: ${p.category}\n${p.output}`)
        .join("\n\n");

      const reasoningNote =
        settings.reasoningMode === "non_technical"
          ? "Use plain, everyday language for a non-technical user."
          : "Be concise, precise, and technical.";

      const recheckPrompt = `You are a ${activeBrand.systemContext} security auditor.
Re-verify ONLY the following specific finding against the FRESH AUDIT OUTPUT below.

ORIGINAL FINDING:
- ID: ${finding.id}
- Category: ${finding.category}
- Severity: ${finding.severity}
- Title: ${finding.title}
- Previous Evidence: ${finding.evidence || "N/A"}
- Previous Manual Steps: ${finding.manual_ui_step || "N/A"}

ACCURACY RULES (apply strictly):
- In Synology DSM /etc/synoinfo.conf, "otp_enforce_option=\\"user\\"" means "All users" (2FA IS mandatory for all users including admins), "otp_enforce_option=\\"admin\\"" means "Administrator group users", "custom" means specific users/groups, and "none"/unset means optional. If otp_enforce_option is "user" or "admin", 2FA enforcement IS resolved/okay.
- For containers, "no-new-privileges:true" + non-root UID in docker top (or docker.sock mount like Portainer) is already hardened.
- For DSM firewall, check INPUT_FIREWALL / ip6tables INPUT_FIREWALL / SYNOFIREWALL trailing DROP rules before claiming external exposure.
- If the NAS has a mail server running (e.g., MailPlus Server, Mail Server, Postfix, Dovecot), ports 25 (SMTP), 465 (SMTPS), 587 (Submission), and 993 (IMAPS) must be on the allow list (Open) and must NOT be flagged as unnecessary exposure.
- ${reasoningNote}

Return ONLY a single JSON object inside a \`\`\`json ... \`\`\` code block:
{
  "resolved": true or false,
  "status_summary": "1-2 sentence summary of what the fresh probe shows",
  "evidence": "updated exact file path, port, or config line observed",
  "evidence_quote": "exact verbatim line copied from FRESH AUDIT OUTPUT",
  "severity": "Info" if resolved, otherwise "Critical" | "High" | "Medium" | "Low",
  "recommendation": "updated numbered steps separated by \\n if unresolved, or null if resolved",
  "manual_ui_step": "updated numbered manual UI/router steps separated by \\n reflecting what still needs to be done if unresolved, or null if resolved"
}

FRESH AUDIT OUTPUT:
${combinedLogs}`;

      const res = await invoke<{ text: string; conversation_id: string | null }>(
        "run_ai_analysis",
        {
          request: {
            backend_id: selectedBackend,
            custom_program: customCliPath || null,
            model: selectedModel,
            effort: activeBackendInfo?.supports_effort ? effort : null,
            conversation_id: null,
            prompt: recheckPrompt,
            screenshot_paths: [],
          },
        }
      );

      const fenceMatch = res.text.match(/```json\s*([\s\S]*?)```/i);
      const candidate = fenceMatch ? fenceMatch[1] : res.text;
      const objStart = candidate.indexOf("{");
      const objEnd = candidate.lastIndexOf("}");
      if (objStart === -1 || objEnd <= objStart) {
        throw new Error("AI re-check did not return valid JSON.");
      }
      const parsed = JSON.parse(candidate.slice(objStart, objEnd + 1)) as {
        resolved?: boolean;
        status_summary?: string;
        evidence?: string | null;
        evidence_quote?: string | null;
        severity?: string;
        recommendation?: string | null;
        manual_ui_step?: string | null;
      };

      const isResolved = Boolean(parsed.resolved);
      const checkedAt = new Date().toLocaleTimeString([], {
        hour: "2-digit",
        minute: "2-digit",
        second: "2-digit",
      });
      const summary =
        (parsed.status_summary && String(parsed.status_summary).trim()) ||
        (isResolved ? "Issue is now resolved." : "Issue still requires manual action.");
      const nextEvidence =
        parsed.evidence && String(parsed.evidence).trim()
          ? String(parsed.evidence).trim()
          : finding.evidence;
      const nextQuote = parsed.evidence_quote ? String(parsed.evidence_quote).trim() : "";
      const nextVerified = isEvidenceGrounded(nextQuote, nextEvidence, combinedLogs);

      if (isResolved) {
        setFindings((prev) =>
          prev.map((item) =>
            item.id === finding.id
              ? {
                  ...item,
                  severity: "Info",
                  evidence: nextEvidence,
                  verified: nextVerified ?? true,
                  recommendation: `1. Verified OK: ${summary}`,
                  fix_command: null,
                  manual_ui_step: null,
                }
              : item
          )
        );
        setCheckedFixes((prev) => {
          const next = { ...prev };
          delete next[finding.id];
          return next;
        });
        setCheckedAiFixes((prev) => {
          const next = { ...prev };
          delete next[finding.id];
          return next;
        });
        setAttackChains((prev) =>
          prev
            .map((chain) => ({
              ...chain,
              finding_ids: (chain.finding_ids || []).filter((id) => id !== finding.id),
            }))
            .filter((chain) => chain.finding_ids.length >= 2)
        );
        setManualRecheckResults((prev) => ({
          ...prev,
          [finding.id]: { resolved: true, summary, checkedAt },
        }));
        setStatusMsg(`Re-check passed: "${finding.title}" is now resolved.`);
      } else {
        const validSev = ["Critical", "High", "Medium", "Low"].includes(String(parsed.severity))
          ? (String(parsed.severity) as SecurityFinding["severity"])
          : finding.severity;
        const nextManualStep =
          parsed.manual_ui_step && String(parsed.manual_ui_step).trim()
            ? String(parsed.manual_ui_step).trim()
            : finding.manual_ui_step;
        const nextRec =
          parsed.recommendation && String(parsed.recommendation).trim()
            ? String(parsed.recommendation).trim()
            : finding.recommendation;

        setFindings((prev) =>
          prev.map((item) =>
            item.id === finding.id
              ? {
                  ...item,
                  severity: validSev,
                  evidence: nextEvidence,
                  verified: nextVerified ?? item.verified,
                  recommendation: nextRec,
                  manual_ui_step: nextManualStep,
                }
              : item
          )
        );
        setManualRecheckResults((prev) => ({
          ...prev,
          [finding.id]: { resolved: false, summary, checkedAt },
        }));
        setStatusMsg(`Re-check complete: "${finding.title}" still needs manual steps (updated).`);
      }
    } catch (e) {
      setErrorMsg(`Re-check failed for "${finding.title}": ${String(e)}`);
      setStatusMsg("");
    } finally {
      setRecheckingFindingIds((prev) => {
        const next = { ...prev };
        delete next[finding.id];
        return next;
      });
    }
  };

  const attachImageFile = (file: File) => {
    const reader = new FileReader();
    reader.onload = async () => {
      const dataUrl = String(reader.result || "");
      const ext = file.name.split(".").pop() || "png";
      try {
        const savedPath = await invoke<string>("save_screenshot", {
          base64Data: dataUrl,
          ext,
        });
        setPendingScreenshots((prev) => [...prev, { path: savedPath, previewUrl: dataUrl }]);
      } catch (e) {
        setErrorMsg(String(e));
      }
    };
    reader.readAsDataURL(file);
  };

  const handlePaste = (e: React.ClipboardEvent) => {
    const items = e.clipboardData?.items;
    if (!items) return;
    for (const item of items) {
      if (item.type.startsWith("image/")) {
        const file = item.getAsFile();
        if (file) {
          attachImageFile(file);
          setActiveTab("assistant");
        }
      }
    }
  };

  const effectiveSelectedIssueId = useMemo(
    () => (findings.some((f) => f.id === selectedIssueId) ? selectedIssueId : ""),
    [findings, selectedIssueId]
  );

  const selectedIssue = useMemo(
    () => findings.find((f) => f.id === effectiveSelectedIssueId) ?? null,
    [findings, effectiveSelectedIssueId]
  );

  useEffect(() => {
    if (!issueMenuOpen) return;
    const handlePointerDown = (e: MouseEvent) => {
      if (issuePickerRef.current && !issuePickerRef.current.contains(e.target as Node)) {
        setIssueMenuOpen(false);
      }
    };
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") setIssueMenuOpen(false);
    };
    document.addEventListener("mousedown", handlePointerDown);
    document.addEventListener("keydown", handleKeyDown);
    return () => {
      document.removeEventListener("mousedown", handlePointerDown);
      document.removeEventListener("keydown", handleKeyDown);
    };
  }, [issueMenuOpen]);

  const sendAssistantPrompt = async (
    rawText: string,
    screenshotsToSend: { path: string; previewUrl: string }[] = [],
    clearCompose = false
  ) => {
    if (!rawText.trim() && screenshotsToSend.length === 0) return;
    const userText =
      rawText.trim() || "Please inspect this DSM screenshot and guide me on the next step.";
    const screenshotPaths = screenshotsToSend.map((s) => s.path);
    const previews = screenshotsToSend.map((s) => s.previewUrl);

    setChatMessages((prev) => [...prev, { role: "user", text: userText, screenshots: previews }]);
    if (clearCompose) {
      setChatInput("");
      setPendingScreenshots([]);
    }
    auditCancelledRef.current = false;
    setBusy(true);
    setAiBusy(true);
    setAiProgress(`Starting ${selectedBackend}...`);
    setErrorMsg("");
    setStatusMsg(`Analyzing with ${selectedModel || selectedBackend}...`);

    try {
      const chatPrompt =
        settings.reasoningMode === "non_technical"
          ? `${userText}\n\n[User Preference: Non-Technical mode is ON. Explain in plain, everyday language without unexplained jargon, and ALWAYS include a 2–3 sentence simple real-world example of what the risk means.]`
          : userText;
      const res = await invoke<{ text: string; conversation_id: string | null }>(
        "run_ai_analysis",
        {
          request: {
            backend_id: selectedBackend,
            custom_program: customCliPath || null,
            model: selectedModel,
            effort: activeBackendInfo?.supports_effort ? effort : null,
            conversation_id: conversationId,
            prompt: chatPrompt,
            screenshot_paths: screenshotPaths,
          },
        }
      );
      if (res.conversation_id) setConversationId(res.conversation_id);
      setChatMessages((prev) => [...prev, { role: "assistant", text: res.text }]);
      setStatusMsg("Response received.");
    } catch (e) {
      setErrorMsg(String(e));
      setStatusMsg("");
    } finally {
      setAiBusy(false);
      setAiProgress("");
      setBusy(false);
    }
  };

  const handleSendAssistant = () => {
    void sendAssistantPrompt(chatInput, pendingScreenshots, true);
  };

  const handleNewChat = () => {
    setChatMessages([]);
    setConversationId(null);
    setPendingScreenshots([]);
    setErrorMsg("");
    setStatusMsg("Started a new AI chat.");
  };

  const handleSendSelectedIssue = () => {
    const finding = findings.find((f) => f.id === effectiveSelectedIssueId);
    if (!finding) return;
    const activeProfile = profiles.find((p) => p.id === activeProfileId);
    const nasLabel = connInfo?.hostname || activeProfile?.name || activeProfile?.host;
    const detailLines = [
      nasLabel
        ? `At ${nasLabel} — Please analyze this security risk item in detail and guide me on how to investigate or remediate it:`
        : "Please analyze this security risk item in detail and guide me on how to investigate or remediate it:",
      "",
      `- ID: ${finding.id}`,
      `- Title: ${finding.title}`,
      `- Severity: ${finding.severity}`,
      `- Category: ${finding.category}`,
      ...(finding.evidence ? ["", "Evidence:", finding.evidence] : []),
      ...(finding.recommendation ? ["", "Current Recommendation:", finding.recommendation] : []),
      ...(finding.fix_command ? ["", `Auto-Fix Command: ${finding.fix_command}`] : []),
      ...(finding.manual_ui_step ? ["", "Manual Steps:", finding.manual_ui_step] : []),
    ];
    void sendAssistantPrompt(detailLines.join("\n"), [], false);
  };

  return (
    <div className="app-shell" onPaste={handlePaste}>
      <header className="topbar">
        <div className="topbar-top-row">
          <div className="brand">
            <img src="/logo.png" alt="NAS Security Guard" className="brand-logo" />
            <div>
              <div className="brand-title-row">
                <h1>NAS Security Guard</h1>
                <button
                  type="button"
                  className="brand-site-link"
                  onClick={() => openExternalUrl(OFFICIAL_WEBSITE_URL)}
                  title="Visit Official Website (bigscene.uk/NASSecurityGuard)"
                >
                  <Globe size={12} /> bigscene.uk <ExternalLink size={10} />
                </button>
              </div>
              <span className="subtitle">Multi-NAS Audit &amp; Remediation powered by Antigravity CLI</span>
            </div>
          </div>

          <div className="topbar-right-controls">
            <div className="reasoning-toggle-wrap" title="Switch AI explanation style">
              <span className="reasoning-label">Reasoning:</span>
              <div className="view-switch" role="group" aria-label="Reasoning level">
                <button
                  type="button"
                  className={settings.reasoningMode === "non_technical" ? "view-btn active" : "view-btn"}
                  onClick={() =>
                    setSettings((prev) => ({ ...prev, reasoningMode: "non_technical" }))
                  }
                >
                  Non-Technical
                </button>
                <button
                  type="button"
                  className={settings.reasoningMode === "technical" ? "view-btn active" : "view-btn"}
                  onClick={() =>
                    setSettings((prev) => ({ ...prev, reasoningMode: "technical" }))
                  }
                >
                  Technical
                </button>
              </div>
            </div>

            <button
              type="button"
              className="secondary-btn settings-open-btn youtube-thumbs-btn"
              onClick={() => openExternalUrl(YOUTUBE_GUIDE_URL)}
              title="Watch our YouTube guide & give it a thumbs up!"
              aria-label="Watch YouTube support video"
            >
              <ThumbsUp size={15} />
            </button>

            <button
              type="button"
              className="secondary-btn settings-open-btn github-star-btn"
              onClick={() => openExternalUrl(GITHUB_REPO_URL)}
              title="Star NAS Security Guard on GitHub"
            >
              <Star size={15} /> Star
            </button>

            <button
              type="button"
              className="secondary-btn settings-open-btn coffee-support-btn"
              onClick={() => openExternalUrl(BUY_ME_A_COFFEE_URL)}
              title="Buy Me a Coffee"
              aria-label="Buy Me a Coffee"
            >
              <Coffee size={15} />
            </button>

            <button
              type="button"
              className="secondary-btn settings-open-btn"
              onClick={() => {
                setHelpBrandId(settings.nasBrand);
                setShowHelpModal(true);
              }}
              title="Help & Setup Guides"
            >
              <HelpCircle size={15} /> Help
            </button>

            <button
              type="button"
              className="secondary-btn settings-open-btn"
              onClick={() => setShowSettings(true)}
              title="Open Settings"
            >
              <Settings size={15} /> Settings
            </button>
          </div>
        </div>

        <div className="ai-controls">
          <div className="ai-role-group">
            <span className="ai-role-badge analysis">Analysis AI</span>
            <div className="control-group">
              <label>Backend</label>
              <select
                value={selectedBackend}
                onChange={(e) => setSelectedBackend(e.target.value)}
                disabled={busy}
              >
                {backends.map((b) => (
                  <option key={b.id} value={b.id}>
                    {b.label} {b.available ? "✓" : "(not found)"}
                  </option>
                ))}
              </select>
            </div>

            <div className="control-group">
              <label>Model</label>
              {models.length > 0 ? (
                <select
                  value={selectedModel}
                  onChange={(e) => setSelectedModel(e.target.value)}
                  disabled={busy || modelsLoading}
                >
                  {models.map((m) => (
                    <option key={m.id} value={m.id} title={m.name}>
                      {m.id}
                    </option>
                  ))}
                </select>
              ) : (
                <input
                  type="text"
                  value={selectedModel}
                  onChange={(e) => setSelectedModel(e.target.value)}
                  disabled={busy || modelsLoading}
                  placeholder={modelsLoading ? "Loading models..." : "CLI default (or type model)"}
                />
              )}
            </div>

            {activeBackendInfo?.supports_effort && (
              <div className="control-group">
                <label>Effort</label>
                <select value={effort} onChange={(e) => setEffort(e.target.value)} disabled={busy}>
                  <option value="low">Low</option>
                  <option value="medium">Medium</option>
                  <option value="high">High</option>
                  <option value="xhigh">XHigh</option>
                </select>
              </div>
            )}
          </div>

          <div className="ai-role-group">
            <span className="ai-role-badge fix">Fix AI</span>
            <div className="control-group">
              <label>Backend</label>
              <select
                value={fixBackend}
                onChange={(e) => setFixBackend(e.target.value)}
                disabled={busy || activeAiFixCount > 0}
              >
                {backends.map((b) => (
                  <option key={b.id} value={b.id}>
                    {b.label} {b.available ? "✓" : "(not found)"}
                  </option>
                ))}
              </select>
            </div>

            <div className="control-group">
              <label>Model</label>
              {fixModels.length > 0 ? (
                <select
                  value={fixModel}
                  onChange={(e) => setFixModel(e.target.value)}
                  disabled={busy || fixModelsLoading || activeAiFixCount > 0}
                >
                  {fixModels.map((m) => (
                    <option key={m.id} value={m.id} title={m.name}>
                      {m.id}
                    </option>
                  ))}
                </select>
              ) : (
                <input
                  type="text"
                  value={fixModel}
                  onChange={(e) => setFixModel(e.target.value)}
                  disabled={busy || fixModelsLoading || activeAiFixCount > 0}
                  placeholder={fixModelsLoading ? "Loading models..." : "CLI default (or type model)"}
                />
              )}
            </div>

            {activeFixBackendInfo?.supports_effort && (
              <div className="control-group">
                <label>Effort</label>
                <select
                  value={fixEffort}
                  onChange={(e) => setFixEffort(e.target.value)}
                  disabled={busy || activeAiFixCount > 0}
                >
                  <option value="low">Low</option>
                  <option value="medium">Medium</option>
                  <option value="high">High</option>
                  <option value="xhigh">XHigh</option>
                </select>
              </div>
            )}
          </div>

          <div className="control-group">
            <label>CLI Path (optional)</label>
            <input
              type="text"
              placeholder={activeBackendInfo?.program_path || "Auto-detect agy / agy.exe"}
              value={customCliPath}
              onChange={(e) => setCustomCliPath(e.target.value)}
            />
          </div>

          <button className="icon-btn" onClick={refreshBackends} title="Re-detect AI CLIs">
            <RefreshCw size={15} />
          </button>
        </div>
      </header>

      <div className="main-grid">
        <aside className="sidebar">
          <section className="card">
            <div className="card-header">
              <h2>
                <Server size={16} /> NAS Target
              </h2>
              <div className="btn-row">
                <span className="brand-pill" title={activeBrand.osName}>
                  {activeBrand.name}
                </span>
                <button className="mini-btn" onClick={handleAddProfile} title="Add NAS profile">
                  <Plus size={14} />
                </button>
                <button
                  className="mini-btn"
                  onClick={() => handleDeleteProfile(activeProfileId)}
                  disabled={profiles.length <= 1}
                  title="Delete profile"
                >
                  <Trash2 size={14} />
                </button>
              </div>
            </div>

            <select
              className="full-input"
              value={activeProfileId}
              onChange={(e) => handleSelectProfile(e.target.value)}
            >
              {profiles.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.host ? `${p.name} (${p.host}:${p.port})` : p.name}
                </option>
              ))}
            </select>

            <div className="field">
              <label>NAS Host / URL</label>
              <input
                type="text"
                value={host}
                onChange={(e) => {
                  setHost(e.target.value);
                  setConnInfo(null);
                }}
                placeholder="nas.local or 192.168.1.100"
              />
            </div>

            <div className="field-row">
              <div className="field">
                <label>SSH Port</label>
                <input
                  type="number"
                  value={port}
                  onChange={(e) => {
                    setPort(Number(e.target.value));
                    setConnInfo(null);
                  }}
                />
              </div>
              <div className="field">
                <label>
                  <span>SSH Username</span>
                  <span className="badge-safe">Never Saved</span>
                </label>
                <input
                  type="text"
                  value={username}
                  onChange={(e) => {
                    setUsername(e.target.value);
                    setConnInfo(null);
                  }}
                  placeholder="In-memory only"
                />
              </div>
            </div>

            <div className="field">
              <label>SSH Auth Method</label>
              <select
                value={authMethod}
                onChange={(e) => {
                  setAuthMethod(e.target.value as SshAuthMethod);
                  setConnInfo(null);
                }}
              >
                <option value="auto">Auto (SSH Key / Agent → Password)</option>
                <option value="password">Username + Password</option>
                <option value="ssh_key">SSH Private Key</option>
                <option value="ssh_agent">SSH Agent</option>
              </select>
            </div>

            {(authMethod === "ssh_key" || authMethod === "auto") && (
              <>
                <div className="field">
                  <label>
                    <span>
                      SSH Key Path{" "}
                      <span className="muted">
                        {authMethod === "auto" ? "(optional)" : ""}
                      </span>
                    </span>
                  </label>
                  <input
                    type="text"
                    list="detected-ssh-keys"
                    value={sshKeyPath}
                    onChange={(e) => {
                      setSshKeyPath(e.target.value);
                      setConnInfo(null);
                    }}
                    placeholder="~/.ssh/id_ed25519"
                  />
                  <datalist id="detected-ssh-keys">
                    {detectedSshKeys.map((k) => (
                      <option key={k} value={k} />
                    ))}
                  </datalist>
                </div>
                <div className="field">
                  <label>
                    <span>Key Passphrase</span>
                    <span className="badge-safe">Never Saved</span>
                  </label>
                  <input
                    type="password"
                    value={sshKeyPassphrase}
                    onChange={(e) => {
                      setSshKeyPassphrase(e.target.value);
                      setConnInfo(null);
                    }}
                    placeholder="If key is encrypted"
                  />
                </div>
              </>
            )}

            <div className="field">
              <label>
                <span className="label-with-icon">
                  <KeyRound size={12} />
                  {authMethod === "ssh_key" || authMethod === "ssh_agent"
                    ? "Sudo Password (for admin fixes)"
                    : "SSH / Sudo Password"}
                </span>
                <span className="badge-safe">Never Saved</span>
              </label>
              <input
                type="password"
                value={password}
                onChange={(e) => {
                  setPassword(e.target.value);
                  setConnInfo(null);
                }}
                placeholder={
                  authMethod === "ssh_key" || authMethod === "ssh_agent"
                    ? "Optional if passwordless sudo"
                    : "In-memory only"
                }
              />
            </div>

            <div className="btn-row">
              <button className="secondary-btn" onClick={handleSaveCurrentProfile}>
                Save Host
              </button>
              <button className="secondary-btn" onClick={handleTestConnection} disabled={busy}>
                Test SSH
              </button>
            </div>

            {connInfo && (
              <div className="conn-ok">
                <div className="conn-header-row">
                  <strong>{connInfo.hostname}</strong>
                  <span className={`sudo-pill ${connInfo.can_sudo ? "sudo-yes" : "sudo-no"}`}>
                    {connInfo.can_sudo ? "Admin (sudo ✓)" : "Non-admin (no sudo)"}
                  </span>
                </div>
                <div>{connInfo.dsm_version}</div>
                <div className="muted">{connInfo.uptime}</div>
              </div>
            )}
          </section>

          <section className="card">
            <div className="card-header">
              <h2>
                <FileUp size={16} /> Offline Audit (.dss / .dat / Logs)
              </h2>
              {offlineFiles.length > 0 && (
                <button
                  type="button"
                  className="mini-btn"
                  onClick={() => setOfflineFiles([])}
                  disabled={busy}
                >
                  Clear
                </button>
              )}
            </div>
            <div className="mode-hint">
              Prefer not to connect this app to your NAS? Export an <strong>unencrypted .dss</strong>{" "}
              backup (<em>Control Panel → Update &amp; Restore → Configuration Backup</em>), a{" "}
              <strong>debug.dat</strong> bundle (<em>Support Center → Support Services → Generate Logs</em>),
              or logs from <em>Log Center → Export</em> (.csv/.log), then load them here for local
              AI analysis.{" "}
              <button
                type="button"
                className="link-inline-btn"
                onClick={() => {
                  setHelpBrandId(settings.nasBrand);
                  setHelpSection("offline");
                  setShowHelpModal(true);
                }}
              >
                How to export debug.dat?
              </button>
            </div>
            <button
              type="button"
              className="secondary-btn"
              onClick={handlePickOfflineFiles}
              disabled={busy}
              style={{ width: "100%", justifyContent: "center" }}
            >
              <FileUp size={14} /> Load .dss / debug.dat / DSM Logs
            </button>
            {offlineFiles.length > 0 && (
              <div className="offline-file-list">
                {offlineFiles.map((filePath) => {
                  const base = filePath.split(/[\\/]/).pop() || filePath;
                  return (
                    <div key={filePath} className="offline-file-chip" title={filePath}>
                      <span className="offline-file-name">{base}</span>
                      <button
                        type="button"
                        className="remove-check-btn"
                        onClick={() => handleRemoveOfflineFile(filePath)}
                        title="Remove file"
                      >
                        <X size={12} />
                      </button>
                    </div>
                  );
                })}
              </div>
            )}
          </section>

          <section className="card">
            <div className="card-header">
              <h2>
                <ShieldAlert size={16} /> Risk Checks
              </h2>
              <button className="mini-btn" onClick={toggleAllCategories}>
                {allSelected ? "Uncheck All" : "Select All"}
              </button>
            </div>

            {!sshVerified && (
              <div className="mode-hint">
                {hasSshCredentials
                  ? "Click Test SSH to verify connection & sudo before enabling SSH/admin checks."
                  : "No SSH verified: limited to external checks (Ports & Web Access)."}
              </div>
            )}

            {!settings.useAdminRights && (
              <div className="mode-hint">
                Admin rights (sudo) are turned off in Settings: sudo-only checks and AI auto-fixes are disabled.
              </div>
            )}

            {sshVerified && !sudoVerified && settings.useAdminRights && (
              <div className="mode-hint">
                Connected without sudo: Docker &amp; Secrets and Password Leakage checks require sudo.
              </div>
            )}

            <div className="checkbox-list">
              {CHECK_TIERS.map((tier) => {
                const tierEnabled = isCategoryEnabled(tier.id);
                const tierCats = RISK_CATEGORIES.filter((c) => c.requirement === tier.id).sort((a, b) =>
                  a.label.localeCompare(b.label)
                );
                const statusLabel = tierEnabled
                  ? "Ready"
                  : tier.id === "ssh_or_offline"
                    ? "Load .dss / SSH"
                    : tier.id === "ssh"
                      ? "Needs SSH"
                      : settings.useAdminRights
                        ? "Needs Sudo"
                        : "Admin Off";
                return (
                  <div key={tier.id} className="risk-tier-group">
                    <div className="risk-tier-header" title={tier.subtitle}>
                      <span className="risk-tier-title">{tier.title}</span>
                      <span className={`risk-tier-pill ${tierEnabled ? "tier-ready" : "tier-locked"}`}>
                        {statusLabel}
                      </span>
                    </div>
                    {tierCats.map((cat) => {
                      const enabled = isCategoryEnabled(cat.requirement);
                      return (
                        <label
                          key={cat.id}
                          className={`check-item ${!enabled ? "check-disabled" : ""}`}
                          title={
                            !enabled
                              ? cat.requirement === "sudo"
                                ? settings.useAdminRights
                                  ? "Requires Test SSH with sudo (admin) permission"
                                  : "Enable 'Use Admin Rights' in Settings"
                                : cat.requirement === "ssh_or_offline"
                                  ? "Requires Test SSH connection OR loaded .dss / DSM log files"
                                  : "Requires Test SSH connection"
                              : cat.checkFocus
                          }
                        >
                          <input
                            type="checkbox"
                            disabled={!enabled}
                            checked={enabled && selectedCategories.includes(cat.id)}
                            onChange={() => toggleCategory(cat.id)}
                          />
                          <span>{cat.label}</span>
                        </label>
                      );
                    })}
                  </div>
                );
              })}
              {customChecks.map((item) => (
                <div key={item.id} className="custom-check-row">
                  <label className="check-item">
                    <input
                      type="checkbox"
                      checked={item.enabled}
                      onChange={() => toggleCustomCheck(item.id)}
                    />
                    <span>{item.label}</span>
                  </label>
                  <button
                    type="button"
                    className="remove-check-btn"
                    onClick={() => removeCustomCheck(item.id)}
                    title="Remove custom check"
                  >
                    <X size={13} />
                  </button>
                </div>
              ))}
            </div>

            <div className="custom-check-add">
              <input
                type="text"
                value={newCheckInput}
                onChange={(e) => setNewCheckInput(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Enter") {
                    e.preventDefault();
                    handleAddCustomCheck();
                  }
                }}
                placeholder="Add custom check item..."
                disabled={busy}
              />
              <button
                type="button"
                className="mini-btn"
                onClick={handleAddCustomCheck}
                disabled={busy || !newCheckInput.trim()}
                title="Add custom risk check"
              >
                <Plus size={14} /> Add
              </button>
            </div>

            {aiBusy ? (
              <button type="button" className="danger-btn" onClick={handleStopAi}>
                <Square size={15} /> Stop AI ({elapsedSec}s)
              </button>
            ) : (
              <button className="primary-btn" onClick={handleRunAudit} disabled={busy}>
                <Play size={16} /> {busy ? `Working (${elapsedSec}s)...` : "Run Security Audit"}
              </button>
            )}
          </section>
        </aside>

        <main className="content">
          {(statusMsg || errorMsg || aiProgress) && (
            <div className={`banner ${errorMsg ? "banner-err" : "banner-info"}`}>
              <div className="banner-text">
                {(busy || aiBusy) && !errorMsg && <Loader2 size={16} className="spin" />}
                <span>
                  {errorMsg || aiProgress || statusMsg}
                  {activeAiFixCount > 0 ? ` [${activeAiFixCount} running]` : ""}
                  {(busy || aiBusy) && !errorMsg && elapsedSec > 0 ? ` (${elapsedSec}s)` : ""}
                </span>
              </div>
              {aiBusy && (
                <button type="button" className="stop-inline-btn" onClick={handleStopAi}>
                  <Square size={13} /> Stop AI
                </button>
              )}
            </div>
          )}

          <div className="tabs">
            <button
              className={activeTab === "findings" ? "tab active" : "tab"}
              onClick={() => setActiveTab("findings")}
            >
              Findings &amp; Fixes ({findings.length})
            </button>
            <button
              className={activeTab === "assistant" ? "tab active" : "tab"}
              onClick={() => setActiveTab("assistant")}
            >
              AI Assistant
            </button>
            <button
              className={activeTab === "logs" ? "tab active" : "tab"}
              onClick={() => setActiveTab("logs")}
            >
              Raw Probe Logs ({probes.length})
            </button>
          </div>

          {activeTab === "findings" && (
            <div className="tab-panel">
              {findings.length > 0 && (
                <section className="risk-dashboard">
                  <div className="risk-dash-top">
                    <button
                      type="button"
                      className={`risk-score-card risk-${riskSummary.riskLevel.toLowerCase()}${sevFilter === null ? " active" : ""}`}
                      onClick={() => setSevFilter(null)}
                      title="Show all risk levels"
                    >
                      <div className="risk-score-label">
                        <Activity size={15} /> NAS Risk Posture ({host || "NAS"})
                      </div>
                      <div className="risk-score-row">
                        <span className="risk-score-num">{riskSummary.score}</span>
                        <span className="risk-score-max">/100</span>
                        <span className={`sev-pill sev-${riskSummary.riskLevel === "Moderate" ? "medium" : riskSummary.riskLevel === "Healthy" ? "low" : riskSummary.riskLevel.toLowerCase()}`}>
                          {riskSummary.riskLevel} Risk
                        </span>
                      </div>
                      <div className="risk-score-sub">
                        {riskSummary.resolvedCount}/{findings.length} finding(s) resolved
                      </div>
                    </button>

                    <div className="risk-sev-grid">
                      {(["Critical", "High", "Medium", "Low", "Info"] as const).map((sev) => {
                        const active = sevFilter === sev;
                        return (
                          <button
                            key={sev}
                            type="button"
                            className={`risk-sev-tile sev-${sev.toLowerCase()}${active ? " active" : ""}`}
                            onClick={() => setSevFilter(active ? null : sev)}
                            title={`Filter by ${sev} findings`}
                          >
                            <span className="risk-sev-count">{riskSummary.counts[sev]}</span>
                            <span className="risk-sev-name">{sev}</span>
                          </button>
                        );
                      })}
                    </div>
                  </div>

                  {riskSummary.byCategory.length > 0 && (
                    <div className="risk-cat-bar">
                      <span className="risk-cat-title">
                        <Filter size={13} /> By Category:
                      </span>
                      <div className="risk-cat-pills">
                        <button
                          type="button"
                          className={`risk-cat-chip${catFilter === null ? " active" : ""}`}
                          onClick={() => setCatFilter(null)}
                          title="Show all categories"
                        >
                          <span>All</span>
                          <strong>{findings.length}</strong>
                        </button>
                        {riskSummary.byCategory.map((c) => {
                          const active = catFilter === c.category;
                          return (
                            <button
                              key={c.category}
                              type="button"
                              className={`risk-cat-chip sev-${c.highestSeverity.toLowerCase()}${active ? " active" : ""}`}
                              onClick={() => setCatFilter(active ? null : c.category)}
                              title={`Filter by ${c.label}`}
                            >
                              <span>{c.label}</span>
                              <strong>{c.total}</strong>
                            </button>
                          );
                        })}
                      </div>
                    </div>
                  )}
                </section>
              )}

              {attackChains.length > 0 && sevFilter === null && catFilter === null && (
                <section className="attack-chains-card">
                  <div className="attack-chains-header">
                    <AlertTriangle size={16} />
                    <strong>Cross-Finding Attack Chains ({attackChains.length})</strong>
                  </div>
                  <div className="attack-chains-list">
                    {attackChains.map((chain, idx) => (
                      <div key={idx} className={`attack-chain-item sev-${chain.severity.toLowerCase()}`}>
                        <div className="attack-chain-title">
                          <span className={`sev-pill sev-${chain.severity.toLowerCase()}`}>
                            {chain.severity}
                          </span>
                          {chain.verified !== undefined && (
                            <span
                              className={`verify-pill ${chain.verified ? "ok" : "warn"}`}
                              title={
                                chain.verified
                                  ? "All linked findings were verified verbatim in the audit logs"
                                  : "One or more steps could not be matched to verified findings — double-check manually"
                              }
                            >
                              {chain.verified ? "Verified Chain" : "Needs Review"}
                            </span>
                          )}
                          {chain.finding_ids && chain.finding_ids.length > 0 && (
                            <span className="chain-ids-wrap" title="Click a finding ID to jump to that risk">
                              {chain.finding_ids.map((fid, fIdx) => {
                                const linked = findings.find((item) => item.id === fid);
                                return (
                                  <React.Fragment key={fid}>
                                    {fIdx > 0 && <span className="chain-id-sep">+</span>}
                                    <button
                                      type="button"
                                      className="chain-id-chip"
                                      title={linked ? `${fid}: ${linked.title}` : fid}
                                      onClick={() => {
                                        const el = document.getElementById(`finding-card-${fid}`);
                                        if (el) {
                                          el.scrollIntoView({ behavior: "smooth", block: "center" });
                                          el.classList.remove("finding-card-highlight");
                                          void el.offsetWidth;
                                          el.classList.add("finding-card-highlight");
                                        }
                                      }}
                                    >
                                      {fid}
                                    </button>
                                  </React.Fragment>
                                );
                              })}
                            </span>
                          )}
                          <strong>{chain.title}</strong>
                        </div>
                        {chain.steps.length > 0 && (
                          <ul className="attack-chain-steps">
                            {chain.steps.map((step, stepIdx) => (
                              <li key={stepIdx}>{step}</li>
                            ))}
                          </ul>
                        )}
                        {chain.impact && (
                          <div className="attack-chain-impact">
                            <strong>Impact:</strong> {chain.impact}
                          </div>
                        )}
                      </div>
                    ))}
                  </div>
                </section>
              )}

              {findings.length > 0 && (
                <div className="toolbar">
                  <div className="view-switch" role="group" aria-label="Findings view mode">
                    <button
                      type="button"
                      className={findingsView === "by_category" ? "view-btn active" : "view-btn"}
                      onClick={() => setFindingsView("by_category")}
                    >
                      By Category
                    </button>
                    <button
                      type="button"
                      className={findingsView === "combined" ? "view-btn active" : "view-btn"}
                      onClick={() => setFindingsView("combined")}
                    >
                      Combined ({filteredFindings.length})
                    </button>
                  </div>
                  <div className="btn-row">
                    <button className="secondary-btn" onClick={handleRunAudit} disabled={busy || aiBusy}>
                      <RefreshCw size={14} /> Re-scan
                    </button>
                    {hasSshCredentials && (
                      <>
                        <button
                          type="button"
                          className="secondary-btn"
                          onClick={toggleAllAiFixes}
                          disabled={busy || activeAiFixCount > 0}
                        >
                          {allAiSelected ? "Uncheck All AI" : "Select All AI"}
                        </button>
                        <button
                          className="ai-fix-btn"
                          onClick={handleFixSelectedWithAi}
                          disabled={
                            busy ||
                            !settings.useAdminRights ||
                            activeAiFixCount > 0 ||
                            selectedAiTargets.length === 0 ||
                            connInfo?.can_sudo === false
                          }
                          title={
                            !settings.useAdminRights
                              ? "Enable 'Use Admin Rights' in Settings to allow AI auto-fix"
                              : connInfo?.can_sudo === false
                                ? "Requires SSH sudo (admin) privileges"
                                : "Run AI fixes in parallel only for checked issues"
                          }
                        >
                          <Sparkles size={15} />
                          {activeAiFixCount > 0
                            ? `Fixing (${activeAiFixCount} active)...`
                            : `Fix Selected with AI (${selectedAiTargets.length})`}
                        </button>
                      </>
                    )}
                    <button
                      type="button"
                      className="secondary-btn"
                      onClick={() => {
                        setPdfPassword("");
                        setPdfConfirmPassword("");
                        setShowPdfPassword(false);
                        setExportPdfError("");
                        setShowExportPdfModal(true);
                      }}
                      disabled={busy || aiBusy}
                      title="Export an AES-256 password-protected PDF security report"
                    >
                      <FileDown size={14} /> Export PDF
                    </button>
                    <button
                      className="primary-btn"
                      onClick={handleApplySelectedFixes}
                      disabled={busy || aiBusy || !settings.useAdminRights}
                      title={
                        !settings.useAdminRights
                          ? "Enable 'Use Admin Rights' in Settings to apply automated fixes"
                          : "Apply selected auto-fix commands"
                      }
                    >
                      <Wrench size={15} /> Apply Selected Fixes
                    </button>
                  </div>
                </div>
              )}

              {(() => {
                const renderFindingCard = (f: SecurityFinding) => {
                  const res = fixResults[f.id];
                  return (
                    <div
                      key={f.id}
                      id={`finding-card-${f.id}`}
                      className={`finding-card sev-${f.severity.toLowerCase()}`}
                    >
                      <div className="finding-top">
                        <div className="finding-header-row">
                          <div className="finding-title-wrap">
                            <span className="finding-id-pill" title={`Finding ID: ${f.id}`}>
                              {f.id}
                            </span>
                            <h3>{f.title}</h3>
                          </div>
                          {(f.fix_command || hasSshCredentials) && (
                            <div className="finding-actions">
                              {f.fix_command && (
                                <label className="fix-toggle">
                                  <input
                                    type="checkbox"
                                    checked={!!checkedFixes[f.id]}
                                    onChange={() =>
                                      setCheckedFixes((prev) => ({ ...prev, [f.id]: !prev[f.id] }))
                                    }
                                  />
                                  <span>Auto-Fix</span>
                                </label>
                              )}
                              {hasSshCredentials && (
                                <>
                                  <label
                                    className="fix-toggle ai-batch-toggle"
                                    title="Include or exclude this issue from 'Fix Selected with AI' batch"
                                  >
                                    <input
                                      type="checkbox"
                                      checked={!!checkedAiFixes[f.id]}
                                      disabled={!!fixingFindingIds[f.id]}
                                      onChange={() =>
                                        setCheckedAiFixes((prev) => ({ ...prev, [f.id]: !prev[f.id] }))
                                      }
                                    />
                                    <span>AI Fix</span>
                                  </label>
                                  <button
                                    type="button"
                                    className="ai-fix-btn"
                                    onClick={() => handleFixWithAi(f)}
                                    disabled={
                                      busy ||
                                      !settings.useAdminRights ||
                                      !!fixingFindingIds[f.id] ||
                                      connInfo?.can_sudo === false
                                    }
                                    title={
                                      !settings.useAdminRights
                                        ? "Enable 'Use Admin Rights' in Settings to allow AI auto-fix"
                                        : connInfo?.can_sudo === false
                                          ? "Requires SSH sudo (admin) privileges"
                                          : "Let AI inspect and fix this finding via SSH sudo, then show a Fix Report"
                                    }
                                  >
                                    <Sparkles size={14} />
                                    {fixingFindingIds[f.id] ? "Fixing..." : "Fix with AI"}
                                  </button>
                                </>
                              )}
                            </div>
                          )}
                        </div>
                        <div className="finding-meta-row">
                          <span className={`sev-pill sev-${f.severity.toLowerCase()}`}>
                            {f.severity}
                          </span>
                          <span className="cat-pill">{f.category}</span>
                          {f.verified !== undefined && (
                            <span
                              className={`verify-pill ${f.verified ? "ok" : "warn"}`}
                              title={
                                f.verified
                                  ? "Evidence matched verbatim in collected audit logs"
                                  : "Evidence quote could not be matched verbatim in audit logs — verify manually"
                              }
                            >
                              {f.verified ? "Verified" : "Needs Review"}
                            </span>
                          )}
                          {f.compliance_refs &&
                            f.compliance_refs.map((refTag, rIdx) => (
                              <span key={rIdx} className="compliance-pill">
                                {refTag}
                              </span>
                            ))}
                        </div>
                      </div>

                      {f.evidence && <pre className="evidence">{f.evidence}</pre>}

                      {settings.reasoningMode === "non_technical" && f.simple_example && (
                        <div className="example-box">
                          <strong className="section-label">
                            <Info size={14} /> What is the Risk? (Simple Example)
                          </strong>
                          <p className="example-text">{f.simple_example}</p>
                        </div>
                      )}

                      {f.recommendation && (
                        <div className="rec-box">
                          <strong className="section-label">What to do:</strong>
                          <ol className="step-list">
                            {splitIntoSteps(f.recommendation).map((step, i) => (
                              <li key={i}>{step}</li>
                            ))}
                          </ol>
                        </div>
                      )}

                      {f.fix_command && (
                        <div className="cmd-box">
                          <strong>Auto-Fix Command:</strong> <code>{f.fix_command}</code>
                        </div>
                      )}

                      {f.manual_ui_step && (
                        <div className="manual-box">
                          <strong className="section-label">Manual Steps Required:</strong>
                          <ol className="step-list">
                            {splitIntoSteps(f.manual_ui_step).map((step, i) => (
                              <li key={i}>{step}</li>
                            ))}
                          </ol>
                          {manualRecheckResults[f.id] && !manualRecheckResults[f.id].resolved && (
                            <div className="manual-recheck-note">
                              <AlertTriangle size={14} />
                              <span>
                                Checked at {manualRecheckResults[f.id].checkedAt}:{" "}
                                {manualRecheckResults[f.id].summary}
                              </span>
                            </div>
                          )}
                          <div className="manual-box-footer">
                            <button
                              type="button"
                              className="mini-btn manual-recheck-btn"
                              onClick={() => handleRecheckFinding(f)}
                              disabled={busy || aiBusy || Boolean(recheckingFindingIds[f.id])}
                              title="Re-run the security probe for this category and verify if this issue is now resolved"
                            >
                              {recheckingFindingIds[f.id] ? (
                                <>
                                  <Loader2 size={13} className="spin" /> Re-checking...
                                </>
                              ) : (
                                <>
                                  <RefreshCw size={13} /> Re-check
                                </>
                              )}
                            </button>
                          </div>
                        </div>
                      )}

                      {manualRecheckResults[f.id]?.resolved && (
                        <div className="fix-res ok">
                          <CheckCircle2 size={15} />
                          <span>
                            Verified OK ({manualRecheckResults[f.id].checkedAt}):{" "}
                            {manualRecheckResults[f.id].summary}
                          </span>
                        </div>
                      )}

                      {res && (
                        <div className={`fix-res ${res.success ? "ok" : "fail"}`}>
                          {res.success ? <CheckCircle2 size={15} /> : <XCircle size={15} />}
                          <span>
                            Exit {res.exit_code}: {res.output || "Completed"}
                          </span>
                        </div>
                      )}

                      {aiFixReports[f.id] && (() => {
                        const rep = aiFixReports[f.id];
                        const copyText = [
                          `Finding: ${f.title}`,
                          `Status: ${rep.status}`,
                          `Summary: ${rep.summary}`,
                          ...(rep.credentials_or_changes.length > 0
                            ? ["Changes / New Credentials:", ...rep.credentials_or_changes.map((c) => `- ${c}`)]
                            : []),
                          ...(rep.backup_files.length > 0
                            ? ["Backup Files:", ...rep.backup_files.map((b) => `- ${b}`)]
                            : []),
                          ...(rep.raw_output ? ["Output:", rep.raw_output] : []),
                        ].join("\n");
                        return (
                          <div className={`ai-report-box status-${rep.status}`}>
                            <div className="ai-report-head">
                              <strong>
                                AI Fix Report ({rep.status === "applied" ? "Applied ✓ — Save for Reference" : rep.status === "manual_only" ? "Manual Action Required" : "Failed"})
                              </strong>
                              <button
                                type="button"
                                className="mini-btn"
                                onClick={() => {
                                  navigator.clipboard.writeText(copyText);
                                  setStatusMsg("AI Fix Report copied to clipboard.");
                                }}
                              >
                                <Copy size={13} /> Copy Report
                              </button>
                            </div>
                            <p className="ai-report-summary">{rep.summary}</p>
                            {rep.credentials_or_changes.length > 0 && (
                              <div>
                                <strong className="section-label">Changes &amp; Generated Credentials:</strong>
                                <ul className="step-list cred-list">
                                  {rep.credentials_or_changes.map((c, idx) => (
                                    <li key={idx}><code>{c}</code></li>
                                  ))}
                                </ul>
                              </div>
                            )}
                            {rep.backup_files.length > 0 && (
                              <div className="backup-line">
                                <strong>Backups:</strong> {rep.backup_files.map((b, idx) => <code key={idx}>{b} </code>)}
                              </div>
                            )}
                            {rep.raw_output && <pre className="evidence">{rep.raw_output}</pre>}
                          </div>
                        );
                      })()}
                    </div>
                  );
                };

                if (findingsView === "combined") {
                  return filteredFindings.map(renderFindingCard);
                }

                const grouped = riskSummary.byCategory
                  .map((cat) => ({
                    ...cat,
                    items: filteredFindings.filter((f) => f.category === cat.category),
                  }))
                  .filter((g) => g.items.length > 0);

                return grouped.map((group) => (
                  <div key={group.category} className="category-group">
                    <div className="category-group-header">
                      <div className="category-group-title">
                        <span className={`sev-pill sev-${group.highestSeverity.toLowerCase()}`}>
                          {group.highestSeverity === "Info" ? "Healthy" : `${group.highestSeverity} Risk`}
                        </span>
                        <strong>{group.label}</strong>
                        <span className="cat-pill">{group.category}</span>
                      </div>
                      <span className="muted">{group.items.length} item(s)</span>
                    </div>
                    <div className="category-group-list">
                      {group.items.map(renderFindingCard)}
                    </div>
                  </div>
                ));
              })()}

              {findings.length === 0 && rawAiReport && (
                <MarkdownPreview content={rawAiReport} />
              )}

              {findings.length === 0 && !rawAiReport && (
                <div className="empty-state">
                  Enter your NAS SSH credentials on the left, choose risk categories, and click{" "}
                  <strong>Run Security Audit</strong>.
                </div>
              )}
            </div>
          )}

          {activeTab === "assistant" && (
            <div className="tab-panel assistant-panel">
              <div className="assistant-toolbar">
                <button
                  type="button"
                  className="secondary-btn mini-btn new-chat-btn"
                  onClick={handleNewChat}
                  disabled={
                    busy ||
                    (chatMessages.length === 0 &&
                      !conversationId &&
                      pendingScreenshots.length === 0)
                  }
                  title="Start a new AI chat session"
                >
                  <Plus size={13} /> New Chat
                </button>
                <div className="assistant-issue-picker" ref={issuePickerRef}>
                  <button
                    type="button"
                    className="issue-dropdown-trigger"
                    onClick={() => setIssueMenuOpen((open) => !open)}
                    disabled={busy || findings.length === 0}
                    aria-haspopup="listbox"
                    aria-expanded={issueMenuOpen}
                    aria-label="Select a risk item to analyze"
                  >
                    {selectedIssue ? (
                      <>
                        <span
                          className={`sev-pill sev-${selectedIssue.severity.toLowerCase()}`}
                        >
                          {selectedIssue.severity}
                        </span>
                        <span className="issue-dropdown-label">
                          {selectedIssue.id}: {selectedIssue.title}
                        </span>
                      </>
                    ) : (
                      <span className="issue-dropdown-placeholder">
                        {findings.length > 0
                          ? "Select a risk item for further analysis..."
                          : "No risk items yet (run an audit first)"}
                      </span>
                    )}
                    <ChevronDown size={14} className="issue-dropdown-caret" />
                  </button>
                  {issueMenuOpen && findings.length > 0 && (
                    <div className="issue-dropdown-menu" role="listbox">
                      {findings.map((f) => (
                        <button
                          key={f.id}
                          type="button"
                          role="option"
                          aria-selected={f.id === effectiveSelectedIssueId}
                          className={
                            f.id === effectiveSelectedIssueId
                              ? "issue-dropdown-item selected"
                              : "issue-dropdown-item"
                          }
                          onClick={() => {
                            setSelectedIssueId(f.id);
                            setIssueMenuOpen(false);
                          }}
                        >
                          <span className={`sev-pill sev-${f.severity.toLowerCase()}`}>
                            {f.severity}
                          </span>
                          <span className="issue-dropdown-item-text">
                            <strong>{f.id}:</strong> {f.title}
                          </span>
                        </button>
                      ))}
                    </div>
                  )}
                  <button
                    type="button"
                    className="primary-btn"
                    onClick={handleSendSelectedIssue}
                    disabled={busy || !effectiveSelectedIssueId}
                    title="Send the selected risk item details to AI for further analysis"
                  >
                    <Send size={14} /> Send
                  </button>
                </div>
              </div>

              <div className="chat-history">
                {chatMessages.length === 0 && (
                  <div className="empty-state">
                    Select a risk item above, ask a follow-up question below, or paste a screenshot
                    (<code>Cmd+V</code> / <code>Ctrl+V</code>) for step-by-step guidance.
                  </div>
                )}
                {chatMessages.map((m, idx) => (
                  <div key={idx} className={`chat-msg ${m.role}`}>
                    <div className="chat-role">{m.role === "user" ? "You" : selectedModel}</div>
                    {m.screenshots?.map((src, i) => (
                      <img key={i} src={src} alt="screenshot" className="chat-img" />
                    ))}
                    {m.role === "user" ? (
                      <pre className="chat-text">{m.text}</pre>
                    ) : (
                      <MarkdownPreview content={m.text} />
                    )}
                  </div>
                ))}
              </div>

              {pendingScreenshots.length > 0 && (
                <div className="pending-imgs">
                  {pendingScreenshots.map((s, i) => (
                    <img key={i} src={s.previewUrl} alt="pending" className="thumb" />
                  ))}
                </div>
              )}

              <div className="chat-compose">
                <label className="upload-btn" title="Attach screenshot">
                  <ImageIcon size={16} />
                  <input
                    type="file"
                    accept="image/*"
                    hidden
                    onChange={(e) => {
                      const f = e.target.files?.[0];
                      if (f) attachImageFile(f);
                    }}
                  />
                </label>
                <textarea
                  rows={3}
                  value={chatInput}
                  onChange={(e) => setChatInput(e.target.value)}
                  placeholder="Ask about a DSM setting or paste a screenshot (Cmd+V / Ctrl+V)... Press Enter for a new line, and click Send to submit."
                />
                <button
                  type="button"
                  className="primary-btn"
                  onClick={handleSendAssistant}
                  disabled={busy}
                >
                  <Send size={15} /> Send
                </button>
              </div>
            </div>
          )}

          {activeTab === "logs" && (
            <div className="tab-panel">
              {probes.map((p) => (
                <div key={p.category} className="probe-block">
                  <h4>
                    <Terminal size={14} /> {p.category}
                  </h4>
                  <pre>{p.output}</pre>
                </div>
              ))}
              {probes.length === 0 && (
                <div className="empty-state">No probe logs yet. Run an audit first.</div>
              )}
            </div>
          )}
        </main>
      </div>

      {showHelpModal && (
        <div className="modal-backdrop" onClick={() => setShowHelpModal(false)}>
          <div
            className="modal-card help-modal-card"
            onClick={(e) => e.stopPropagation()}
            role="dialog"
            aria-label="Help & Guides"
          >
            <div className="modal-head">
              <h2>
                <HelpCircle size={18} /> Help &amp; Guides
              </h2>
              <button type="button" className="mini-btn" onClick={() => setShowHelpModal(false)}>
                <X size={15} />
              </button>
            </div>

            <div className="modal-body">
              <div className="help-video-banner">
                <div className="help-video-info">
                  <PlayCircle size={20} className="help-video-icon" />
                  <div>
                    <strong>Video Walkthrough &amp; Support</strong>
                    <span className="help-video-sub">
                      Watch our YouTube guide for setup &amp; security audit tips
                    </span>
                  </div>
                </div>
                <button
                  type="button"
                  className="secondary-btn help-video-btn"
                  onClick={() => openExternalUrl(YOUTUBE_GUIDE_URL)}
                >
                  <ThumbsUp size={14} /> Watch on YouTube <ExternalLink size={12} />
                </button>
              </div>

              <div className="help-toolbar">
                <div className="help-brand-picker">
                  <label htmlFor="help-nas-brand">NAS Brand</label>
                  <select
                    id="help-nas-brand"
                    value={helpBrandId}
                    onChange={(e) => setHelpBrandId(e.target.value)}
                  >
                    {NAS_BRANDS.map((brand) => (
                      <option key={brand.id} value={brand.id} disabled={!brand.supported}>
                        {brand.name} — {brand.osName}
                        {!brand.supported ? " (Coming Soon)" : ""}
                      </option>
                    ))}
                  </select>
                </div>

                <div className="help-brand-picker">
                  <label htmlFor="help-topic">Topic</label>
                  <select
                    id="help-topic"
                    value={helpSection}
                    onChange={(e) => setHelpSection(e.target.value as "ssh" | "offline")}
                  >
                    <option value="ssh">SSH Setup &amp; Passphrase</option>
                    <option value="offline">Export .dat / Offline Logs</option>
                  </select>
                </div>
              </div>

              {helpBrandId === "synology" ? (
                helpSection === "ssh" ? (
                  <div className="help-guide">
                    <p className="help-intro">
                      To run live security checks or AI-assisted investigation on your{" "}
                      <strong>Synology NAS</strong>, enable the SSH service in{" "}
                      <strong>DSM Control Panel</strong> first.
                    </p>

                    <div className="help-step">
                      <div className="help-step-num">1</div>
                      <div className="help-step-body">
                        <strong>Open Control Panel → Terminal &amp; SNMP</strong>
                        <p className="muted">
                          Log in to your Synology DSM web interface, open{" "}
                          <strong>Control Panel</strong>, and select{" "}
                          <strong>Terminal &amp; SNMP</strong> under <strong>Connectivity</strong>.
                          Under the <strong>Terminal</strong> tab, check{" "}
                          <strong>Enable SSH service</strong>, set your <strong>Port</strong>{" "}
                          (default <code>22</code> or a custom port), and click <strong>Apply</strong>.
                          Note that DSM only allows SSH logins from accounts in the{" "}
                          <code>administrators</code> group.
                        </p>
                        <img
                          src={dsmSshTerminal}
                          alt="Synology DSM Control Panel - Terminal & SNMP - Enable SSH service"
                          className="help-screenshot"
                        />
                      </div>
                    </div>

                    <div className="help-step">
                      <div className="help-step-num">2</div>
                      <div className="help-step-body">
                        <div className="help-step-header-row">
                          <strong>Generate an SSH Key &amp; Passphrase (Recommended)</strong>
                          <div className="view-switch" role="group" aria-label="Operating System">
                            <button
                              type="button"
                              className={helpOs === "macos" ? "view-btn active" : "view-btn"}
                              onClick={() => setHelpOs("macos")}
                            >
                              macOS
                            </button>
                            <button
                              type="button"
                              className={helpOs === "linux" ? "view-btn active" : "view-btn"}
                              onClick={() => setHelpOs("linux")}
                            >
                              Linux
                            </button>
                            <button
                              type="button"
                              className={helpOs === "windows" ? "view-btn active" : "view-btn"}
                              onClick={() => setHelpOs("windows")}
                            >
                              Windows
                            </button>
                          </div>
                        </div>

                        {helpOs === "macos" && (
                          <>
                            <p className="muted">
                              In <strong>Terminal</strong>, create an Ed25519 key (you will be
                              prompted to enter a passphrase), save the passphrase to macOS
                              Keychain, and copy the public key to your NAS:
                            </p>
                            <pre className="help-code">
{`# 1. Generate key & enter a strong passphrase when prompted
ssh-keygen -t ed25519 -C "nas-admin"

# 2. Load key & save passphrase into macOS Keychain
eval "$(ssh-agent -s)"
ssh-add --apple-use-keychain ~/.ssh/id_ed25519

# 3. Copy public key to your NAS (replace port & user/IP)
ssh-copy-id -p 22 your-user@your-nas-ip`}
                            </pre>
                          </>
                        )}

                        {helpOs === "linux" && (
                          <>
                            <p className="muted">
                              In your terminal, create an Ed25519 key with a passphrase, start{" "}
                              <code>ssh-agent</code> to cache the passphrase for your session, and
                              copy the public key to your NAS:
                            </p>
                            <pre className="help-code">
{`# 1. Generate key & enter a strong passphrase when prompted
ssh-keygen -t ed25519 -C "nas-admin"

# 2. Start ssh-agent and add your key (unlocks with passphrase)
eval "$(ssh-agent -s)"
ssh-add ~/.ssh/id_ed25519

# 3. Copy public key to your NAS (replace port & user/IP)
ssh-copy-id -p 22 your-user@your-nas-ip`}
                            </pre>
                          </>
                        )}

                        {helpOs === "windows" && (
                          <>
                            <p className="muted">
                              In <strong>PowerShell</strong> (run as Administrator once to enable{" "}
                              <code>ssh-agent</code>), create an Ed25519 key with a passphrase,
                              register it with the Windows OpenSSH Agent, and append the public key
                              to your NAS:
                            </p>
                            <pre className="help-code">
{`# 1. Generate key & enter a strong passphrase when prompted
ssh-keygen -t ed25519 -C "nas-admin"

# 2. Enable & start OpenSSH Agent, then add your key
Set-Service -Name ssh-agent -StartupType Automatic
Start-Service ssh-agent
ssh-add $env:USERPROFILE\\.ssh\\id_ed25519

# 3. Copy public key to your NAS (Windows has no ssh-copy-id)
type $env:USERPROFILE\\.ssh\\id_ed25519.pub | ssh -p 22 your-user@your-nas-ip "mkdir -p ~/.ssh && chmod 700 ~/.ssh && cat >> ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys"`}
                            </pre>
                          </>
                        )}
                      </div>
                    </div>

                    <div className="help-step">
                      <div className="help-step-num">3</div>
                      <div className="help-step-body">
                        <strong>Connect in NAS Security Guard</strong>
                        <p className="muted">
                          In the left sidebar under <strong>Target NAS</strong>, enter your NAS
                          host/IP, SSH port, and an administrator username, choose your
                          authentication method (<strong>SSH Key</strong>,{" "}
                          <strong>SSH Agent</strong>, or <strong>Password</strong>), and click{" "}
                          <strong>Test SSH</strong> before running{" "}
                          <strong>Run Security Audit</strong>.
                        </p>
                      </div>
                    </div>
                  </div>
                ) : (
                  <div className="help-guide">
                    <p className="help-intro">
                      If you prefer an <strong>offline security audit</strong> without connecting this
                      app to your NAS over SSH, you can export a Synology{" "}
                      <code>debug_&lt;serial&gt;.dat</code> diagnostic archive directly from DSM and
                      attach it under <strong>Offline Audit (.dss / .dat / Logs)</strong>.
                    </p>

                    <div className="help-step">
                      <div className="help-step-num">1</div>
                      <div className="help-step-body">
                        <strong>Open DSM Support Center → Support Services</strong>
                        <p className="muted">
                          Log in to your Synology DSM web interface, open{" "}
                          <strong>Support Center</strong> from the Main Menu, and select{" "}
                          <strong>Support Services</strong> in the left sidebar. Under{" "}
                          <strong>Log Generation</strong>, keep <strong>Enabled</strong> checked (or
                          select system/package logs such as <em>Log Center</em>,{" "}
                          <em>Container Manager</em>, <em>VPN Server</em>, and <em>Web Station</em>).
                        </p>
                        <img
                          src={dsmSupportCenter1}
                          alt="DSM Support Center - Support Services - Log Generation list"
                          className="help-screenshot"
                        />
                      </div>
                    </div>

                    <div className="help-step">
                      <div className="help-step-num">2</div>
                      <div className="help-step-body">
                        <strong>Scroll down and click &ldquo;Generate Logs&rdquo;</strong>
                        <p className="muted">
                          Scroll to the bottom of the <strong>Log Generation</strong> list and click{" "}
                          <strong>Generate Logs</strong>. DSM will package the diagnostic logs and
                          system snapshots into a <code>debug_&lt;serial&gt;.dat</code> file and
                          download it to your computer.
                        </p>
                        <img
                          src={dsmSupportCenter2}
                          alt="DSM Support Center - Generate Logs button at bottom"
                          className="help-screenshot"
                        />
                      </div>
                    </div>

                    <div className="help-step">
                      <div className="help-step-num">3</div>
                      <div className="help-step-body">
                        <strong>Attach the .dat file in NAS Security Guard</strong>
                        <p className="muted">
                          In the left sidebar under <strong>Offline Audit (.dss / .dat / Logs)</strong>,
                          click <strong>Load .dss / debug.dat / DSM Logs</strong>, select your{" "}
                          <code>debug_*.dat</code> file, and click <strong>Run Security Audit</strong>.
                          NAS Security Guard inspects <code>netstat</code>, <code>ps</code>,{" "}
                          <code>synoblock</code>, SMB/QuickConnect configs, and auth/system logs
                          locally while redacting sensitive secrets.
                        </p>
                      </div>
                    </div>
                  </div>
                )
              ) : (
                <div className="empty-state">
                  Setup guides and screenshots for <strong>{getNasBrand(helpBrandId).name}</strong>{" "}
                  ({getNasBrand(helpBrandId).osName}) are not available yet.
                </div>
              )}
            </div>

            <div className="modal-foot help-modal-foot">
              <div className="help-modal-links">
                <button
                  type="button"
                  className="mini-btn"
                  onClick={() => openExternalUrl(OFFICIAL_WEBSITE_URL)}
                  title="Visit Official Website"
                >
                  <Globe size={13} /> Official Website
                </button>
                <button
                  type="button"
                  className="mini-btn"
                  onClick={() => openExternalUrl(YOUTUBE_GUIDE_URL)}
                  title="Watch YouTube Guide"
                >
                  <PlayCircle size={13} /> YouTube Guide
                </button>
                <button
                  type="button"
                  className="mini-btn"
                  onClick={() => openExternalUrl(GITHUB_REPO_URL)}
                  title="Star on GitHub"
                >
                  <Star size={13} /> Star on GitHub
                </button>
              </div>
              <button type="button" className="primary-btn" onClick={() => setShowHelpModal(false)}>
                Done
              </button>
            </div>
          </div>
        </div>
      )}

      {showSettings && (
        <div className="modal-backdrop" onClick={() => setShowSettings(false)}>
          <div className="modal-card" onClick={(e) => e.stopPropagation()} role="dialog" aria-label="Settings">
            <div className="modal-head">
              <h2>
                <Settings size={18} /> Settings
              </h2>
              <button type="button" className="mini-btn" onClick={() => setShowSettings(false)}>
                <X size={15} />
              </button>
            </div>

            <div className="modal-body">
              <div className="setting-row">
                <div className="setting-info">
                  <strong>Target NAS Brand</strong>
                  <span className="muted">
                    Choose your NAS platform. More brands can be added by developers in{" "}
                    <code>src/nasBrands.ts</code>.
                  </span>
                </div>
                <select
                  value={settings.nasBrand}
                  onChange={(e) => setSettings((prev) => ({ ...prev, nasBrand: e.target.value }))}
                >
                  {NAS_BRANDS.map((brand) => (
                    <option key={brand.id} value={brand.id} disabled={!brand.supported}>
                      {brand.name} — {brand.osName}
                      {!brand.supported ? " (Coming Soon)" : ""}
                    </option>
                  ))}
                </select>
              </div>

              <div className="setting-row">
                <div className="setting-info">
                  <strong>Reasoning Level</strong>
                  <span className="muted">
                    Non-Technical adds a 2–3 sentence simple real-world example to every AI reply.
                  </span>
                </div>
                <div className="view-switch">
                  <button
                    type="button"
                    className={settings.reasoningMode === "non_technical" ? "view-btn active" : "view-btn"}
                    onClick={() =>
                      setSettings((prev) => ({ ...prev, reasoningMode: "non_technical" as ReasoningMode }))
                    }
                  >
                    Non-Technical
                  </button>
                  <button
                    type="button"
                    className={settings.reasoningMode === "technical" ? "view-btn active" : "view-btn"}
                    onClick={() =>
                      setSettings((prev) => ({ ...prev, reasoningMode: "technical" as ReasoningMode }))
                    }
                  >
                    Technical
                  </button>
                </div>
              </div>

              <div className="setting-row">
                <div className="setting-info">
                  <strong>Use Admin Rights (sudo)</strong>
                  <span className="muted">
                    Allow deep system checks (Docker, Secrets, Storage) and automated / AI fixes.
                  </span>
                </div>
                <div className="view-switch">
                  <button
                    type="button"
                    className={settings.useAdminRights ? "view-btn active" : "view-btn"}
                    onClick={() => setSettings((prev) => ({ ...prev, useAdminRights: true }))}
                  >
                    Yes
                  </button>
                  <button
                    type="button"
                    className={!settings.useAdminRights ? "view-btn active" : "view-btn"}
                    onClick={() => setSettings((prev) => ({ ...prev, useAdminRights: false }))}
                  >
                    No
                  </button>
                </div>
              </div>

              <div className="setting-row">
                <div className="setting-info">
                  <strong>Text Font Size</strong>
                  <span className="muted">Adjust text size across the interface for readability.</span>
                </div>
                <select
                  value={settings.fontSize}
                  onChange={(e) =>
                    setSettings((prev) => ({ ...prev, fontSize: e.target.value as FontSizeOption }))
                  }
                >
                  <option value="small">Small (13px)</option>
                  <option value="medium">Medium (15px)</option>
                  <option value="large">Large (17px)</option>
                  <option value="xlarge">Extra Large (19px)</option>
                </select>
              </div>

              <div className="setting-row">
                <div className="setting-info">
                  <strong>UI Theme</strong>
                  <span className="muted">Switch between Dark mode and Light mode.</span>
                </div>
                <div className="view-switch">
                  <button
                    type="button"
                    className={settings.theme === "dark" ? "view-btn active" : "view-btn"}
                    onClick={() => setSettings((prev) => ({ ...prev, theme: "dark" as ThemeMode }))}
                  >
                    <Moon size={13} /> Dark
                  </button>
                  <button
                    type="button"
                    className={settings.theme === "light" ? "view-btn active" : "view-btn"}
                    onClick={() => setSettings((prev) => ({ ...prev, theme: "light" as ThemeMode }))}
                  >
                    <Sun size={13} /> Light
                  </button>
                </div>
              </div>

              <div className="setting-row setting-row-stack">
                <div className="setting-info">
                  <strong>Custom Scan Categories</strong>
                  <span className="muted">
                    Add custom security areas to check on your NAS. Saved automatically for future scans and synced with the Risk Categories sidebar.
                  </span>
                </div>
                <div className="settings-custom-list">
                  {customChecks.length === 0 ? (
                    <span className="muted settings-empty-hint">
                      No custom scan categories added yet.
                    </span>
                  ) : (
                    customChecks.map((item) => (
                      <div key={item.id} className="custom-check-row">
                        <label className="check-item">
                          <input
                            type="checkbox"
                            checked={item.enabled}
                            onChange={() => toggleCustomCheck(item.id)}
                          />
                          <span>{item.label}</span>
                        </label>
                        <button
                          type="button"
                          className="remove-check-btn"
                          onClick={() => removeCustomCheck(item.id)}
                          title="Remove custom category"
                        >
                          <X size={13} />
                        </button>
                      </div>
                    ))
                  )}
                  <div className="custom-check-add">
                    <input
                      type="text"
                      value={settingsCheckInput}
                      onChange={(e) => setSettingsCheckInput(e.target.value)}
                      onKeyDown={(e) => {
                        if (e.key === "Enter") {
                          e.preventDefault();
                          handleAddSettingsCheck();
                        }
                      }}
                      placeholder="e.g. Check WireGuard VPN or Surveillance Station..."
                      disabled={busy}
                    />
                    <button
                      type="button"
                      className="mini-btn"
                      onClick={handleAddSettingsCheck}
                      disabled={busy || !settingsCheckInput.trim()}
                      title="Add custom scan category"
                    >
                      <Plus size={14} /> Add
                    </button>
                  </div>
                </div>
              </div>
            </div>

            <div className="modal-foot">
              <span className="muted settings-version">App Version: v{appVersion}</span>
              <button type="button" className="primary-btn" onClick={() => setShowSettings(false)}>
                Done
              </button>
            </div>
          </div>
        </div>
      )}

      {pendingAiFixWarning && (
        <div className="modal-backdrop" onClick={() => setPendingAiFixWarning(null)}>
          <div
            className="modal-card warning-modal"
            onClick={(e) => e.stopPropagation()}
            role="alertdialog"
            aria-label="AI Auto-Fix Safety Warning"
          >
            <div className="modal-head">
              <h2 className="warning-title">
                <AlertTriangle size={18} /> AI Auto-Fix Safety Warning
              </h2>
              <button type="button" className="mini-btn" onClick={() => setPendingAiFixWarning(null)}>
                <X size={15} />
              </button>
            </div>

            <div className="modal-body">
              <p className="warning-lead">
                You are about to run <strong>AI Auto-Fix</strong>{" "}
                {pendingAiFixWarning.type === "single"
                  ? `for "${pendingAiFixWarning.finding.title}"`
                  : `on ${pendingAiFixWarning.targets.length} selected finding(s)`}{" "}
                using admin (<code>sudo</code>) privileges on <strong>{host}</strong>.
              </p>

              <div className="warning-box">
                <strong>Potential Risks:</strong>
                <ul>
                  <li>Configuration changes or service restarts may briefly interrupt running apps.</li>
                  <li>Complex custom setups may still require manual review after the fix.</li>
                </ul>
              </div>

              <div className="safeguard-box">
                <strong>Built-in Safety Guardrails:</strong>
                <ul>
                  <li><strong>No service breakage:</strong> Checks running services &amp; keeps SSH access intact.</li>
                  <li><strong>Backup before action:</strong> Creates timestamped <code>.bak</code> backups before editing any file.</li>
                  <li><strong>Verify &amp; Rollback:</strong> Tests the live result after changes and automatically restores the backup if verification fails.</li>
                  <li><strong>Never deletes files:</strong> File removal commands are blocked; manual steps are provided instead.</li>
                </ul>
              </div>
            </div>

            <div className="modal-foot">
              <button
                type="button"
                className="secondary-btn"
                onClick={() => setPendingAiFixWarning(null)}
              >
                Cancel
              </button>
              <button type="button" className="ai-fix-btn" onClick={executeConfirmedAiFix}>
                <Sparkles size={15} /> I Understand, Proceed with AI Fix
              </button>
            </div>
          </div>
        </div>
      )}

      {showExportPdfModal && (
        <div
          className="modal-backdrop"
          onClick={() => {
            if (!exportPdfBusy) {
              setPdfPassword("");
              setPdfConfirmPassword("");
              setExportPdfError("");
              setShowExportPdfModal(false);
            }
          }}
        >
          <div
            className="modal-card"
            onClick={(e) => e.stopPropagation()}
            role="dialog"
            aria-label="Export Encrypted PDF Report"
          >
            <div className="modal-head">
              <h2>
                <Lock size={17} /> Export Encrypted PDF Report
              </h2>
              <button
                type="button"
                className="mini-btn"
                disabled={exportPdfBusy}
                onClick={() => {
                  setPdfPassword("");
                  setPdfConfirmPassword("");
                  setExportPdfError("");
                  setShowExportPdfModal(false);
                }}
              >
                <X size={15} />
              </button>
            </div>

            <form
              onSubmit={async (e) => {
                e.preventDefault();
                if (!pdfPassword.trim()) {
                  setExportPdfError("Please enter a password to encrypt the PDF.");
                  return;
                }
                if (pdfPassword !== pdfConfirmPassword) {
                  setExportPdfError("Passwords do not match.");
                  return;
                }
                setExportPdfError("");
                setExportPdfBusy(true);
                try {
                  const brandLabel = getNasBrand(settings.nasBrand).name;
                  const result = await invoke<{ saved: boolean; path: string | null }>(
                    "export_encrypted_pdf",
                    {
                      request: {
                        password: pdfPassword,
                        nas_host: host || "NAS",
                        nas_brand: brandLabel,
                        generated_at: new Date().toLocaleString(),
                        risk_score: riskSummary.score,
                        risk_level: riskSummary.riskLevel,
                        resolved_count: riskSummary.resolvedCount,
                        connection_info: connInfo
                          ? {
                              hostname: connInfo.hostname,
                              dsm_version: connInfo.dsm_version,
                              uptime: connInfo.uptime,
                              can_sudo: connInfo.can_sudo,
                            }
                          : null,
                        findings: findings.map((f) => ({
                          severity: f.severity,
                          category: f.category,
                          title: f.title,
                          evidence: f.evidence,
                          simple_example: f.simple_example ?? null,
                          recommendation: f.recommendation,
                          fix_command: f.fix_command,
                          manual_ui_step: f.manual_ui_step,
                          resolved:
                            Boolean(fixResults[f.id]?.success) ||
                            aiFixReports[f.id]?.status === "applied",
                          fix_summary: aiFixReports[f.id]?.summary ?? null,
                          compliance_refs: f.compliance_refs ?? null,
                        })),
                        attack_chains: attackChains,
                      },
                    }
                  );

                  setPdfPassword("");
                  setPdfConfirmPassword("");
                  setShowExportPdfModal(false);
                  if (result.saved && result.path) {
                    setStatusMsg(`Encrypted PDF report saved to: ${result.path}`);
                    setErrorMsg("");
                  }
                } catch (err) {
                  setExportPdfError(String(err));
                } finally {
                  setExportPdfBusy(false);
                }
              }}
            >
              <div className="modal-body">
                <p className="muted" style={{ marginTop: 0 }}>
                  Set a password to protect this PDF report with <strong>AES-256 encryption</strong>.
                  You will need this password every time you open the exported file.
                </p>

                <div className="pdf-field-group">
                  <label htmlFor="pdf-password-input">PDF Password</label>
                  <div className="password-input-row">
                    <input
                      id="pdf-password-input"
                      type={showPdfPassword ? "text" : "password"}
                      value={pdfPassword}
                      onChange={(e) => setPdfPassword(e.target.value)}
                      placeholder="Enter password for PDF..."
                      autoFocus
                      disabled={exportPdfBusy}
                    />
                    <button
                      type="button"
                      className="mini-btn"
                      onClick={() => setShowPdfPassword((v) => !v)}
                      title={showPdfPassword ? "Hide password" : "Show password"}
                      disabled={exportPdfBusy}
                    >
                      {showPdfPassword ? <EyeOff size={15} /> : <Eye size={15} />}
                    </button>
                  </div>
                </div>

                <div className="pdf-field-group" style={{ marginBottom: 4 }}>
                  <label htmlFor="pdf-confirm-password-input">Confirm Password</label>
                  <input
                    id="pdf-confirm-password-input"
                    type={showPdfPassword ? "text" : "password"}
                    value={pdfConfirmPassword}
                    onChange={(e) => setPdfConfirmPassword(e.target.value)}
                    placeholder="Re-enter password..."
                    disabled={exportPdfBusy}
                  />
                </div>

                {exportPdfError && (
                  <div className="pdf-error-banner">
                    {exportPdfError}
                  </div>
                )}
              </div>

              <div className="modal-foot">
                <button
                  type="button"
                  className="secondary-btn"
                  disabled={exportPdfBusy}
                  onClick={() => {
                    setPdfPassword("");
                    setPdfConfirmPassword("");
                    setExportPdfError("");
                    setShowExportPdfModal(false);
                  }}
                >
                  Cancel
                </button>
                <button type="submit" className="primary-btn" disabled={exportPdfBusy}>
                  {exportPdfBusy ? (
                    <>
                      <Loader2 size={15} className="spin" /> Exporting...
                    </>
                  ) : (
                    <>
                      <FileDown size={15} /> Export Encrypted PDF
                    </>
                  )}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}

export default App;
