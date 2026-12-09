export interface AiBackendInfo {
  id: string;
  label: string;
  program_path: string | null;
  available: boolean;
  supports_effort: boolean;
}

export interface AiModelInfo {
  id: string;
  name: string;
}

export interface CustomRiskCheck {
  id: string;
  label: string;
  enabled: boolean;
}

export type SshAuthMethod = "auto" | "password" | "ssh_key" | "ssh_agent";

export interface NasProfile {
  id: string;
  name: string;
  host: string;
  port: number;
  auth_method?: SshAuthMethod;
  ssh_key_path?: string;
}

export interface ConnectionInfo {
  hostname: string;
  uname: string;
  uptime: string;
  dsm_version: string;
  can_sudo: boolean;
}

export interface AiFixReport {
  summary: string;
  credentials_or_changes: string[];
  backup_files: string[];
  status: "applied" | "manual_only" | "failed";
  raw_output?: string;
}

export interface AuditProbeResult {
  category: string;
  output: string;
}

export type ReasoningMode = "technical" | "non_technical";
export type ThemeMode = "dark" | "light";
export type FontSizeOption = "small" | "medium" | "large" | "xlarge";

export interface AppSettings {
  nasBrand: string;
  reasoningMode: ReasoningMode;
  useAdminRights: boolean;
  fontSize: FontSizeOption;
  theme: ThemeMode;
}

export interface SecurityFinding {
  id: string;
  severity: "Critical" | "High" | "Medium" | "Low" | "Info";
  category: string;
  title: string;
  evidence: string;
  evidence_quote?: string;
  verified?: boolean;
  simple_example?: string | null;
  recommendation: string;
  fix_command: string | null;
  manual_ui_step: string | null;
  compliance_refs?: string[];
}

export interface AttackChain {
  title: string;
  severity: "Critical" | "High" | "Medium" | "Low";
  steps: string[];
  impact: string;
  finding_ids?: string[];
  verified?: boolean;
}

export interface FixExecutionResult {
  id: string;
  success: boolean;
  exit_code: number;
  output: string;
}

export interface ChatMessage {
  role: "user" | "assistant";
  text: string;
  screenshots?: string[];
}
