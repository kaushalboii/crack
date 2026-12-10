# Scheduled Assessments, Scan Policies & Asset Discovery API

This document describes the new API endpoints for scheduled assessments, scan policies, and asset auto-discovery.

## Scan Policies (`/api/scan-policies`)

Reusable scan configuration templates that can be applied to scheduled assessments.

### Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/scan-policies` | List all scan policies (filterable by project, type, default) |
| POST | `/api/scan-policies` | Create a new scan policy |
| GET | `/api/scan-policies/{policy_id}` | Get a specific scan policy |
| PUT | `/api/scan-policies/{policy_id}` | Update a scan policy |
| DELETE | `/api/scan-policies/{policy_id}` | Delete a scan policy |
| POST | `/api/scan-policies/{policy_id}/set-default` | Set as default for project/type |
| GET | `/api/scan-policies/{policy_id}/validate` | Validate policy configuration |

### Scan Policy Schema

```json
{
  "name": "string",
  "description": "string",
  "assessment_type": "website|api|repository",
  "engine_config": {},
  "scope_overrides": {},
  "max_requests": 30,
  "timeout_seconds": 10.0,
  "rate_limit_per_second": 5.0,
  "min_severity": "info",
  "fail_on_severity": "high",
  "notify_on_completion": false,
  "notify_on_findings": true,
  "notification_channels": ["email", "webhook", "slack"],
  "is_default": false
}
```

---

## Scheduled Assessments (`/api/scheduled-assessments`)

Cron-like scheduled assessment configurations with automatic execution.

### Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/scheduled-assessments` | List all scheduled assessments |
| POST | `/api/scheduled-assessments` | Create a new scheduled assessment |
| GET | `/api/scheduled-assessments/{scheduled_id}` | Get a specific scheduled assessment |
| PUT | `/api/scheduled-assessments/{scheduled_id}` | Update a scheduled assessment |
| DELETE | `/api/scheduled-assessments/{scheduled_id}` | Delete a scheduled assessment |
| POST | `/api/scheduled-assessments/{scheduled_id}/enable` | Enable a scheduled assessment |
| POST | `/api/scheduled-assessments/{scheduled_id}/disable` | Disable a scheduled assessment |
| POST | `/api/scheduled-assessments/{scheduled_id}/run` | Manually trigger a run |
| GET | `/api/scheduled-assessments/{scheduled_id}/runs` | List execution runs |
| GET | `/api/scheduled-assessments/{scheduled_id}/runs/{run_id}` | Get a specific run |
| POST | `/api/scheduled-assessments/{scheduled_id}/runs/{run_id}/retry` | Retry a failed run |
| GET | `/api/scheduled-assessments/upcoming` | List upcoming runs (next 24h default) |

### Scheduled Assessment Schema

```json
{
  "project_id": "string",
  "name": "string",
  "description": "string",
  "cron_expression": "0 2 * * *",
  "timezone": "UTC",
  "asset_id": "string (optional)",
  "scan_policy_id": "string (optional)",
  "assessment_type": "website|api|repository",
  "engine_config": {},
  "scope_overrides": {},
  "openapi_spec": {},
  "enabled": true,
  "max_concurrent_runs": 1,
  "timeout_minutes": 60,
  "retry_on_failure": false,
  "max_retries": 3,
  "retry_delay_minutes": 15,
  "notify_on_success": false,
  "notify_on_failure": true,
  "notification_channels": ["email", "webhook"]
}
```

### Cron Expression Format

Standard 5-field cron expression: `minute hour day month weekday`

Examples:
- `0 2 * * *` - Daily at 2:00 AM UTC
- `0 */6 * * *` - Every 6 hours
- `0 0 * * 0` - Weekly on Sunday at midnight
- `0 0 1 * *` - Monthly on the 1st at midnight

---

## Asset Discovery (`/api/discovery`)

Automated asset discovery from multiple sources.

### Discovery Sources

| Source ID | Description |
|-----------|-------------|
| `dns` | DNS subdomain enumeration |
| `subdomain_enum` | Subdomain enumeration (alias) |
| `cloud_aws` | AWS resource discovery |
| `cloud_gcp` | GCP resource discovery |
| `cloud_azure` | Azure resource discovery |
| `github` | GitHub repository discovery |
| `gitlab` | GitLab repository discovery |
| `shodan` | Shodan internet scanner |
| `censys` | Censys internet scanner |
| `manual` | Manual entry |

### Discovery Jobs Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/discovery/sources` | List available discovery sources |
| GET | `/api/discovery/jobs` | List all discovery jobs |
| POST | `/api/discovery/jobs` | Create a new discovery job |
| GET | `/api/discovery/jobs/{job_id}` | Get a specific job |
| PUT | `/api/discovery/jobs/{job_id}` | Update a job |
| DELETE | `/api/discovery/jobs/{job_id}` | Delete a job |
| POST | `/api/discovery/jobs/{job_id}/run` | Trigger a job run |

### Discovered Assets Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/discovery/assets` | List all discovered assets (with filters) |
| GET | `/api/discovery/jobs/{job_id}/assets` | List assets from a specific job |
| GET | `/api/discovery/assets/{asset_id}` | Get a specific discovered asset |
| POST | `/api/discovery/assets/{asset_id}/verify` | Mark as verified |
| POST | `/api/discovery/assets/{asset_id}/ignore` | Mark as ignored |
| POST | `/api/discovery/assets/{asset_id}/import` | Import as managed asset |
| POST | `/api/discovery/bulk-import` | Bulk import multiple assets |
| GET | `/api/discovery/stats` | Get discovery statistics |

### Discovery Job Schema

```json
{
  "project_id": "string",
  "name": "string",
  "description": "string",
  "discovery_sources": ["dns", "cloud_aws"],
  "source_config": {
    "domains": ["example.com"],
    "wordlist": "subdomains-top1000.txt",
    "record_types": ["A", "AAAA", "CNAME"],
    "regions": ["us-east-1"],
    "services": ["ec2", "lambda", "apigateway"],
    "organizations": ["myorg"],
    "include_forks": false,
    "token": "ghp_..."
  },
  "cron_expression": "0 3 * * *",
  "timezone": "UTC",
  "enabled": true,
  "max_assets_per_run": 1000,
  "timeout_minutes": 30,
  "min_confidence": 0.3,
  "asset_types_filter": ["website", "api"]
}
```

### Import Discovered Asset

```json
{
  "name": "string (optional)",
  "asset_type": "website|api|repository|mobile|infra (optional)",
  "target": "string (optional)",
  "environment": "staging",
  "authorization_confirmed": false,
  "authorization_note": "string",
  "scope": {
    "allowed_domains": [],
    "allowed_paths": ["/"],
    "excluded_paths": [],
    "max_requests": 30,
    "timeout_seconds": 10.0,
    "rate_limit_per_second": 5.0,
    "allow_redirects_within_scope": true
  }
}
```

---

## Background Scheduler

The system includes a background scheduler that runs automatically:

1. **Scheduled Assessments**: Checks every minute for assessments due to run based on cron expressions
2. **Discovery Jobs**: Checks every minute for discovery jobs due to run

The scheduler starts automatically with the FastAPI application lifecycle.

### Configuration

The scheduler can be configured via environment variables:
- `CRACK_SCHEDULER_INTERVAL`: Check interval in seconds (default: 60)

---

## Database Models

### ScanPolicy
- Reusable scan configurations
- Linked to projects and users
- Can be set as default per project/assessment type

### ScheduledAssessment
- Cron-based scheduling
- Links to assets and scan policies
- Tracks execution history and statistics
- Supports retry logic and notifications

### ScheduledAssessmentRun
- Individual execution records
- Links to actual Assessment records
- Tracks status, duration, findings summary

### DiscoveredAsset
- Assets found through auto-discovery
- Tracks source, confidence, verification status
- Can be imported as managed Assets

### DiscoveryJob
- Configurable discovery job definitions
- Supports multiple sources per job
- Cron-based scheduling
- Tracks execution statistics

---

## Example Usage

### Create a Scan Policy

```bash
curl -X POST "http://localhost:8000/api/scan-policies" \
  -H "Authorization: Bearer <token>" \
  -H "Content-Type: application/json" \
  -d '{
    "project_id": "proj-123",
    "name": "Daily API Scan",
    "assessment_type": "api",
    "max_requests": 50,
    "timeout_seconds": 15.0,
    "rate_limit_per_second": 10.0,
    "min_severity": "medium",
    "fail_on_severity": "high",
    "is_default": true
  }'
```

### Create a Scheduled Assessment

```bash
curl -X POST "http://localhost:8000/api/scheduled-assessments" \
  -H "Authorization: Bearer <token>" \
  -H "Content-Type: application/json" \
  -d '{
    "project_id": "proj-123",
    "asset_id": "asset-456",
    "scan_policy_id": "policy-789",
    "name": "Daily Production Scan",
    "cron_expression": "0 2 * * *",
    "timezone": "America/New_York",
    "enabled": true
  }'
```

### Create a DNS Discovery Job

```bash
curl -X POST "http://localhost:8000/api/discovery/jobs" \
  -H "Authorization: Bearer <token>" \
  -H "Content-Type: application/json" \
  -d '{
    "project_id": "proj-123",
    "name": "Daily Subdomain Enum",
    "discovery_sources": ["dns"],
    "source_config": {
      "domains": ["example.com", "api.example.com"],
      "wordlist": "subdomains-top1000.txt",
      "record_types": ["A", "AAAA", "CNAME"]
    },
    "cron_expression": "0 3 * * *",
    "min_confidence": 0.5
  }'
```

### Trigger Discovery Manually

```bash
curl -X POST "http://localhost:8000/api/discovery/jobs/job-123/run" \
  -H "Authorization: Bearer <token>" \
  -H "Content-Type: application/json" \
  -d '{"force": true}'
```

### Import Discovered Assets

```bash
curl -X POST "http://localhost:8000/api/discovery/assets/asset-456/import" \
  -H "Authorization: Bearer <token>" \
  -H "Content-Type: application/json" \
  -d '{
    "environment": "staging",
    "authorization_confirmed": true,
    "authorization_note": "Authorized for scanning"
  }'
```