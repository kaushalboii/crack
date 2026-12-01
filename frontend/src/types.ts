export interface User {
  id: string;
  email: string;
  full_name: string;
  role: string;
}

export interface OverviewStats {
  total_projects: number;
  total_assets: number;
  total_assessments: number;
  confirmed_vulnerabilities: number;
  critical_findings: number;
  high_findings: number;
  average_security_score: number | null;
}

export interface Project {
  id: string;
  name: string;
  description: string;
  environment: string;
  created_at: string;
  asset_count: number;
  open_findings: number;
}

export interface AssetScope {
  id: string;
  allowed_domains: string[];
  allowed_paths: string[];
  excluded_paths: string[];
  max_requests: number;
  timeout_seconds: number;
  rate_limit_per_second: number;
}

export interface Asset {
  id: string;
  project_id: string;
  name: string;
  asset_type: "website" | "api" | "repository" | "mobile" | "infra";
  target: string;
  environment: string;
  authorization_confirmed: boolean;
  authorization_note: string;
  security_score: number | null;
  risk_level: string;
  last_assessed_at: string | null;
  scope: AssetScope | null;
}

export interface Assessment {
  id: string;
  project_id: string;
  asset_id: string;
  assessment_type: string;
  status: string;
  progress_pct: number;
  total_requests: number;
  summary: Record<string, unknown>;
  error_message: string | null;
  created_at: string;
}

export interface EvidenceItem {
  id: string;
  evidence_type: string;
  label: string;
  data: Record<string, unknown>;
}

export interface Finding {
  id: string;
  assessment_id: string;
  asset_id: string;
  title: string;
  category: string;
  severity: "critical" | "high" | "medium" | "low" | "info";
  confidence: string;
  validation_status: string;
  remediation_status: string;
  affected_component: string;
  cwe: string | null;
  technical_explanation: string;
  reproducible_observation: string;
  potential_impact: string;
  remediation_instructions: string;
  evidence_items: EvidenceItem[];
}

export interface ReportRecord {
  id: string;
  assessment_id: string;
  format: "html" | "json" | "csv";
  content: string;
  created_at: string;
}

export interface AuditLogRecord {
  id: string;
  action: string;
  resource_type: string;
  resource_id: string;
  details: Record<string, unknown>;
  created_at: string;
}
