import React, { useEffect, useState } from "react";
import { api, getStoredToken, setStoredToken } from "./api";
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

type Tab = "overview" | "projects" | "assessments" | "findings" | "reports" | "audit";

export function App() {
  const [user, setUser] = useState<User | null>(null);
  const [authMode, setAuthMode] = useState<"login" | "register">("login");
  const [email, setEmail] = useState("");
  const [fullName, setFullName] = useState("");
  const [password, setPassword] = useState("");

  const [tab, setTab] = useState<Tab>("overview");
  const [error, setError] = useState<string | null>(null);

  const [overview, setOverview] = useState<OverviewStats | null>(null);
  const [projects, setProjects] = useState<Project[]>([]);
  const [assets, setAssets] = useState<Asset[]>([]);
  const [assessments, setAssessments] = useState<Assessment[]>([]);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [reports, setReports] = useState<ReportRecord[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditLogRecord[]>([]);

  // Forms
  const [projName, setProjName] = useState("");
  const [projEnv, setProjEnv] = useState("staging");
  const [assetProjId, setAssetProjId] = useState("");
  const [assetName, setAssetName] = useState("");
  const [assetType, setAssetType] = useState<Asset["asset_type"]>("website");
  const [assetTarget, setAssetTarget] = useState("");
  const [assetAuthorized, setAssetAuthorized] = useState(true);
  const [assetAuthNote, setAssetAuthNote] = useState("Owned local/staging environment");
  const [maxRequests, setMaxRequests] = useState(25);
  const [expandedFinding, setExpandedFinding] = useState<string | null>(null);

  const loadAll = async () => {
    try {
      const [ov, pr, as, ax, fn, rp, al] = await Promise.all([
        api.overview(),
        api.listProjects(),
        api.listAssets(),
        api.listAssessments(),
        api.listFindings(),
        api.listReports(),
        api.auditLogs(),
      ]);
      setOverview(ov);
      setProjects(pr);
      setAssets(as);
      setAssessments(ax);
      setFindings(fn);
      setReports(rp);
      setAuditLogs(al);
      if (!assetProjId && pr.length > 0) {
        setAssetProjId(pr[0].id);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load data");
    }
  };

  useEffect(() => {
    if (!getStoredToken()) return;
    api
      .me()
      .then((u) => {
        setUser(u);
        return loadAll();
      })
      .catch(() => setStoredToken(null));
  }, []);

  const handleAuth = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    try {
      const res =
        authMode === "register"
          ? await api.register(email, fullName, password)
          : await api.login(email, password);
      setStoredToken(res.access_token);
      setUser(res.user);
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Authentication failed");
    }
  };

  const handleCreateProject = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    try {
      const created = await api.createProject(projName, "", projEnv);
      setProjName("");
      setAssetProjId(created.id);
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not create project");
    }
  };

  const handleCreateAsset = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    try {
      await api.createAsset({
        project_id: assetProjId,
        name: assetName,
        asset_type: assetType,
        target: assetTarget,
        environment: "staging",
        authorization_confirmed: assetAuthorized,
        authorization_note: assetAuthNote,
        scope: {
          allowed_domains: [],
          excluded_paths: [],
          max_requests: Number(maxRequests),
          rate_limit_per_second: 5,
        },
      });
      setAssetName("");
      setAssetTarget("");
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not register asset");
    }
  };

  const handleRunAssessment = async (asset: Asset) => {
    setError(null);
    const kind =
      asset.asset_type === "repository"
        ? "repository"
        : asset.asset_type === "api"
          ? "api"
          : "website";
    try {
      await api.startAssessment(asset.id, kind);
      setTab("assessments");
      await loadAll();
      setTimeout(() => void loadAll(), 1500);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to start assessment");
    }
  };

  if (!user) {
    return (
      <div style={{ maxWidth: 420, margin: "80px auto", padding: 20 }}>
        <div className="panel">
          <h2 style={{ marginTop: 0, color: "#38bdf8" }}>CRACK Security Lab</h2>
          <p style={{ color: "#94a3b8", fontSize: 13 }}>
            Private, scope-enforced application security assessment platform.
          </p>
          {error && <div className="error-box">{error}</div>}
          <form onSubmit={handleAuth} style={{ display: "flex", flexDirection: "column", gap: 10 }}>
            {authMode === "register" && (
              <input
                placeholder="Full name"
                value={fullName}
                onChange={(e) => setFullName(e.target.value)}
                required
              />
            )}
            <input
              type="email"
              placeholder="Email"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              required
            />
            <input
              type="password"
              placeholder="Password (min 8 chars)"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              required
            />
            <button className="primary" type="submit">
              {authMode === "register" ? "Create Owner Account" : "Sign In"}
            </button>
          </form>
          <button
            className="secondary"
            style={{ marginTop: 12, width: "100%" }}
            onClick={() => setAuthMode(authMode === "login" ? "register" : "login")}
          >
            {authMode === "login" ? "Need an account? Register" : "Already registered? Sign In"}
          </button>
        </div>
      </div>
    );
  }

  return (
    <div className="layout">
      <aside className="sidebar">
        <div className="brand">CRACK SECURITY LAB</div>
        {(
          [
            ["overview", "Overview"],
            ["projects", "Projects & Assets"],
            ["assessments", "Assessments"],
            ["findings", "Findings & Evidence"],
            ["reports", "Reports"],
            ["audit", "Audit Logs"],
          ] as [Tab, string][]
        ).map(([key, label]) => (
          <button
            key={key}
            className={`nav-btn ${tab === key ? "active" : ""}`}
            onClick={() => setTab(key)}
          >
            {label}
          </button>
        ))}
        <div style={{ marginTop: "auto", paddingTop: 12, borderTop: "1px solid #1e293b", fontSize: 12 }}>
          <div style={{ color: "#94a3b8", marginBottom: 8 }}>{user.email}</div>
          <button
            className="secondary"
            style={{ width: "100%" }}
            onClick={() => {
              setStoredToken(null);
              setUser(null);
            }}
          >
            Sign Out
          </button>
        </div>
      </aside>

      <main className="main">
        <div className="row" style={{ justifyContent: "space-between", marginBottom: 18 }}>
          <h1 style={{ margin: 0, fontSize: 20 }}>
            {tab === "overview" && "Security Operations Overview"}
            {tab === "projects" && "Projects, Authorized Assets & Scope"}
            {tab === "assessments" && "Assessment Jobs & History"}
            {tab === "findings" && "Evidence-Backed Findings"}
            {tab === "reports" && "Assessment Reports"}
            {tab === "audit" && "Immutable Audit Trail"}
          </h1>
          <button className="secondary" onClick={() => void loadAll()}>
            Refresh
          </button>
        </div>

        {error && <div className="error-box">{error}</div>}

        {tab === "overview" && overview && (
          <>
            <div className="grid-cards">
              <div className="card">
                <div className="card-label">Projects</div>
                <div className="card-value">{overview.total_projects}</div>
              </div>
              <div className="card">
                <div className="card-label">Registered Assets</div>
                <div className="card-value">{overview.total_assets}</div>
              </div>
              <div className="card">
                <div className="card-label">Total Assessments</div>
                <div className="card-value">{overview.total_assessments}</div>
              </div>
              <div className="card">
                <div className="card-label">Confirmed Findings</div>
                <div className="card-value">{overview.confirmed_vulnerabilities}</div>
              </div>
              <div className="card">
                <div className="card-label">Open Critical / High</div>
                <div className="card-value">
                  {overview.critical_findings} / {overview.high_findings}
                </div>
              </div>
              <div className="card">
                <div className="card-label">Avg Security Score</div>
                <div className="card-value">
                  {overview.average_security_score !== null ? `${overview.average_security_score}/100` : "—"}
                </div>
              </div>
            </div>
          </>
        )}

        {tab === "projects" && (
          <>
            <div className="panel">
              <h3 style={{ marginTop: 0 }}>Create Project</h3>
              <form className="row" onSubmit={handleCreateProject}>
                <input
                  placeholder="Project name (e.g., Zonr)"
                  value={projName}
                  onChange={(e) => setProjName(e.target.value)}
                  required
                />
                <select value={projEnv} onChange={(e) => setProjEnv(e.target.value)}>
                  <option value="development">development</option>
                  <option value="staging">staging</option>
                  <option value="production">production</option>
                </select>
                <button className="primary" type="submit">
                  Create Project
                </button>
              </form>
            </div>

            <div className="panel">
              <h3 style={{ marginTop: 0 }}>Register Authorized Asset</h3>
              <form className="row" onSubmit={handleCreateAsset}>
                <select value={assetProjId} onChange={(e) => setAssetProjId(e.target.value)} required>
                  <option value="">Select project...</option>
                  {projects.map((p) => (
                    <option key={p.id} value={p.id}>
                      {p.name}
                    </option>
                  ))}
                </select>
                <input
                  placeholder="Asset name"
                  value={assetName}
                  onChange={(e) => setAssetName(e.target.value)}
                  required
                />
                <select
                  value={assetType}
                  onChange={(e) => setAssetType(e.target.value as Asset["asset_type"])}
                >
                  <option value="website">website</option>
                  <option value="api">api</option>
                  <option value="repository">repository</option>
                </select>
                <input
                  style={{ minWidth: 260 }}
                  placeholder="Target URL or local repo path"
                  value={assetTarget}
                  onChange={(e) => setAssetTarget(e.target.value)}
                  required
                />
                <input
                  type="number"
                  min={1}
                  max={200}
                  value={maxRequests}
                  onChange={(e) => setMaxRequests(Number(e.target.value))}
                  title="Max requests"
                />
                <label style={{ fontSize: 12, display: "flex", alignItems: "center", gap: 6 }}>
                  <input
                    type="checkbox"
                    checked={assetAuthorized}
                    onChange={(e) => setAssetAuthorized(e.target.checked)}
                  />
                  Authorized Owner
                </label>
                <input
                  placeholder="Authorization note"
                  value={assetAuthNote}
                  onChange={(e) => setAssetAuthNote(e.target.value)}
                />
                <button className="primary" type="submit">
                  Register Asset
                </button>
              </form>
            </div>

            <div className="panel">
              <h3 style={{ marginTop: 0 }}>Asset Inventory</h3>
              <table>
                <thead>
                  <tr>
                    <th>Name</th>
                    <th>Type</th>
                    <th>Target</th>
                    <th>Authorized</th>
                    <th>Score / Risk</th>
                    <th>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {assets.map((a) => (
                    <tr key={a.id}>
                      <td>{a.name}</td>
                      <td>{a.asset_type}</td>
                      <td>
                        <code>{a.target}</code>
                      </td>
                      <td>{a.authorization_confirmed ? "Confirmed" : "Unconfirmed"}</td>
                      <td>
                        {a.security_score !== null ? `${a.security_score}/100` : "—"} ({a.risk_level})
                      </td>
                      <td className="row">
                        {!a.authorization_confirmed && (
                          <button
                            className="secondary"
                            onClick={async () => {
                              await api.authorizeAsset(a.id, true, "Confirmed by owner");
                              await loadAll();
                            }}
                          >
                            Confirm Ownership
                          </button>
                        )}
                        <button
                          className="primary"
                          disabled={!a.authorization_confirmed}
                          onClick={() => void handleRunAssessment(a)}
                        >
                          Run Assessment
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </>
        )}

        {tab === "assessments" && (
          <div className="panel">
            <table>
              <thead>
                <tr>
                  <th>ID</th>
                  <th>Type</th>
                  <th>Status</th>
                  <th>Progress</th>
                  <th>Requests</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {assessments.map((ax) => (
                  <tr key={ax.id}>
                    <td>
                      <code>{ax.id.slice(0, 8)}</code>
                    </td>
                    <td>{ax.assessment_type}</td>
                    <td>
                      {ax.status}
                      {ax.error_message && (
                        <div style={{ color: "#fca5a5", fontSize: 12 }}>{ax.error_message}</div>
                      )}
                    </td>
                    <td>{ax.progress_pct}%</td>
                    <td>{ax.total_requests}</td>
                    <td className="row">
                      {ax.status === "running" || ax.status === "pending" ? (
                        <button
                          className="secondary"
                          onClick={async () => {
                            await api.cancelAssessment(ax.id);
                            await loadAll();
                          }}
                        >
                          Cancel
                        </button>
                      ) : (
                        <>
                          <button
                            className="secondary"
                            onClick={async () => {
                              await api.generateReport(ax.id, "html");
                              setTab("reports");
                              await loadAll();
                            }}
                          >
                            HTML Report
                          </button>
                          <button
                            className="secondary"
                            onClick={async () => {
                              await api.generateReport(ax.id, "json");
                              setTab("reports");
                              await loadAll();
                            }}
                          >
                            JSON
                          </button>
                        </>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {tab === "findings" && (
          <div className="panel">
            <table>
              <thead>
                <tr>
                  <th>Severity</th>
                  <th>Title &amp; Component</th>
                  <th>Validation</th>
                  <th>Remediation</th>
                  <th>Evidence</th>
                </tr>
              </thead>
              <tbody>
                {findings.map((f) => (
                  <React.Fragment key={f.id}>
                    <tr>
                      <td>
                        <span className={`badge sev-${f.severity}`}>{f.severity}</span>
                      </td>
                      <td>
                        <strong>{f.title}</strong>
                        <div style={{ fontSize: 12, color: "#94a3b8" }}>{f.affected_component}</div>
                        <div style={{ fontSize: 12, marginTop: 4 }}>{f.reproducible_observation}</div>
                      </td>
                      <td>
                        <select
                          value={f.validation_status}
                          onChange={async (e) => {
                            await api.updateFinding(f.id, { validation_status: e.target.value });
                            await loadAll();
                          }}
                        >
                          {[
                            "Confirmed",
                            "High confidence",
                            "Potential",
                            "Informational",
                            "False positive",
                            "Not validated",
                          ].map((v) => (
                            <option key={v} value={v}>
                              {v}
                            </option>
                          ))}
                        </select>
                      </td>
                      <td>
                        <select
                          value={f.remediation_status}
                          onChange={async (e) => {
                            await api.updateFinding(f.id, { remediation_status: e.target.value });
                            await loadAll();
                          }}
                        >
                          {["Open", "In progress", "Fixed", "Verified", "Accepted risk", "False positive"].map(
                            (r) => (
                              <option key={r} value={r}>
                                {r}
                              </option>
                            )
                          )}
                        </select>
                      </td>
                      <td>
                        <button
                          className="secondary"
                          onClick={() => setExpandedFinding(expandedFinding === f.id ? null : f.id)}
                        >
                          {expandedFinding === f.id ? "Hide" : `View (${f.evidence_items.length})`}
                        </button>
                      </td>
                    </tr>
                    {expandedFinding === f.id && (
                      <tr>
                        <td colSpan={5}>
                          <div style={{ fontSize: 13, marginBottom: 8 }}>
                            <strong>Remediation:</strong> {f.remediation_instructions}
                          </div>
                          {f.evidence_items.map((ev) => (
                            <div key={ev.id}>
                              <div style={{ fontSize: 12, color: "#94a3b8" }}>{ev.label}</div>
                              <pre className="evidence">{JSON.stringify(ev.data, null, 2)}</pre>
                            </div>
                          ))}
                        </td>
                      </tr>
                    )}
                  </React.Fragment>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {tab === "reports" && (
          <div className="panel">
            <table>
              <thead>
                <tr>
                  <th>Report ID</th>
                  <th>Format</th>
                  <th>Created</th>
                  <th>Preview</th>
                </tr>
              </thead>
              <tbody>
                {reports.map((r) => (
                  <tr key={r.id}>
                    <td>
                      <code>{r.id.slice(0, 8)}</code>
                    </td>
                    <td>{r.format.toUpperCase()}</td>
                    <td>{new Date(r.created_at).toLocaleString()}</td>
                    <td>
                      <details>
                        <summary style={{ cursor: "pointer" }}>Inspect Report Content</summary>
                        <pre className="evidence">{r.content.slice(0, 3000)}</pre>
                      </details>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {tab === "audit" && (
          <div className="panel">
            <table>
              <thead>
                <tr>
                  <th>Timestamp</th>
                  <th>Action</th>
                  <th>Resource</th>
                  <th>Details</th>
                </tr>
              </thead>
              <tbody>
                {auditLogs.map((log) => (
                  <tr key={log.id}>
                    <td>{new Date(log.created_at).toLocaleString()}</td>
                    <td>
                      <code>{log.action}</code>
                    </td>
                    <td>
                      {log.resource_type} ({log.resource_id.slice(0, 8)})
                    </td>
                    <td>
                      <code>{JSON.stringify(log.details)}</code>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </main>
    </div>
  );
}
