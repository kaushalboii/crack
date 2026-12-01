import type {
  Assessment,
  Asset,
  AuditLogRecord,
  Finding,
  OverviewStats,
  Project,
  ReportRecord,
  User,
} from "./types";

const API_BASE = import.meta.env.VITE_API_BASE || "/api";

export function getStoredToken(): string | null {
  return localStorage.getItem("crack_token");
}

export function setStoredToken(token: string | null): void {
  if (token) {
    localStorage.setItem("crack_token", token);
  } else {
    localStorage.removeItem("crack_token");
  }
}

async function request<T>(path: string, options: RequestInit = {}): Promise<T> {
  const token = getStoredToken();
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    ...(options.headers as Record<string, string> | undefined),
  };
  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }

  const res = await fetch(`${API_BASE}${path}`, { ...options, headers });
  if (res.status === 401) {
    setStoredToken(null);
  }
  if (!res.ok) {
    const errBody = await res.json().catch(() => ({ detail: res.statusText }));
    throw new Error(errBody.detail || `Request failed (${res.status})`);
  }
  if (res.status === 204) {
    return undefined as T;
  }
  return res.json() as Promise<T>;
}

export const api = {
  register: (email: string, full_name: string, password: string) =>
    request<{ access_token: string; user: User }>("/auth/register", {
      method: "POST",
      body: JSON.stringify({ email, full_name, password }),
    }),
  login: (email: string, password: string) =>
    request<{ access_token: string; user: User }>("/auth/login", {
      method: "POST",
      body: JSON.stringify({ email, password }),
    }),
  me: () => request<User>("/auth/me"),
  overview: () => request<OverviewStats>("/dashboard/overview"),
  auditLogs: () => request<AuditLogRecord[]>("/dashboard/audit-logs"),
  listProjects: () => request<Project[]>("/projects"),
  createProject: (name: string, description: string, environment: string) =>
    request<Project>("/projects", {
      method: "POST",
      body: JSON.stringify({ name, description, environment }),
    }),
  listAssets: () => request<Asset[]>("/assets"),
  createAsset: (payload: {
    project_id: string;
    name: string;
    asset_type: Asset["asset_type"];
    target: string;
    environment: string;
    authorization_confirmed: boolean;
    authorization_note: string;
    scope: {
      allowed_domains: string[];
      excluded_paths: string[];
      max_requests: number;
      rate_limit_per_second: number;
    };
  }) =>
    request<Asset>("/assets", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  authorizeAsset: (assetId: string, authorization_confirmed: boolean, authorization_note: string) =>
    request<Asset>(`/assets/${assetId}/authorize`, {
      method: "POST",
      body: JSON.stringify({ authorization_confirmed, authorization_note }),
    }),
  listAssessments: () => request<Assessment[]>("/assessments"),
  startAssessment: (asset_id: string, assessment_type: "website" | "api" | "repository") =>
    request<Assessment>("/assessments", {
      method: "POST",
      body: JSON.stringify({ asset_id, assessment_type, run_async: true }),
    }),
  cancelAssessment: (assessmentId: string) =>
    request<Assessment>(`/assessments/${assessmentId}/cancel`, { method: "POST" }),
  listFindings: () => request<Finding[]>("/findings"),
  updateFinding: (
    findingId: string,
    payload: { validation_status?: string; remediation_status?: string }
  ) =>
    request<Finding>(`/findings/${findingId}`, {
      method: "PATCH",
      body: JSON.stringify(payload),
    }),
  listReports: () => request<ReportRecord[]>("/reports"),
  generateReport: (assessment_id: string, format: "html" | "json" | "csv") =>
    request<ReportRecord>("/reports", {
      method: "POST",
      body: JSON.stringify({ assessment_id, format }),
    }),
};
