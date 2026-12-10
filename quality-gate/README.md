# CRACK Quality Gate

> **Reusable, comprehensive security & quality gate for any project** — runs as GitHub Action, locally via CLI, or embedded in your CI.

## 🎯 What It Does

| Category | Tools | Checks |
|----------|-------|--------|
| **SAST** | Semgrep, Bandit, ESLint | Code vulnerabilities, OWASP Top 10, security anti-patterns |
| **SCA** | Safety, npm audit, Snyk | Vulnerable dependencies, license issues, outdated packages |
| **Secrets** | TruffleHog, Detect-Secrets | API keys, passwords, tokens, private keys in code/history |
| **Container** | Trivy, Hadolint, Dockle | Base image CVEs, Dockerfile best practices, runtime config |
| **CRACK Assessment** | CRACK Engine | Web/API/TLS/OpenAPI/code assessment (dogfood mode) |

## 🚀 Quick Start

### Option 1: GitHub Action (Recommended)

Add to your repo at `.github/workflows/crack-quality-gate.yml`:

```yaml
name: CRACK Quality Gate
on: [push, pull_request, schedule, workflow_dispatch]

permissions:
  contents: read
  security-events: write
  pull-requests: write
  checks: write

jobs:
  quality-gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: kaushalboii/crack/.github/actions/crack-quality-gate@main
        with:
          project_path: '.'
          severity_threshold: 'high'
          scan_mode: 'full'
          enable_crack_assessment: 'true'
        env:
          SNYK_TOKEN: ${{ secrets.SNYK_TOKEN }}
```

### Option 2: Local CLI

```bash
# From your project root
curl -fsSL https://raw.githubusercontent.com/kaushalboii/crack/main/quality-gate/crack-gate -o crack-gate
chmod +x crack-gate

# Run full scan
./crack-gate .

# Quick security-only scan
./crack-gate . --mode security-only --threshold critical

# With custom config
./crack-gate . -c .crack-config.yml
```

### Option 3: Embedded in Your CI

```yaml
# Any CI that supports composite actions
steps:
  - uses: actions/checkout@v4
  - uses: kaushalboii/crack/.github/actions/crack-quality-gate@main
    with:
      project_path: './my-project'
```

## ⚙️ Configuration

Copy `quality-gate/crack-config.example.yml` to `.crack-config.yml` in your project root:

```yaml
version: "1.0"
project:
  name: "my-project"
  type: "mixed"
  paths:
    backend: "backend"
    frontend: "frontend"

scanners:
  sast:
    enabled: true
    tools: ["semgrep", "bandit", "eslint"]
    semgrep_configs: ["auto", "p/secrets", "p/owasp-top-ten"]
  sca:
    enabled: true
    tools: ["safety", "npm-audit", "snyk"]
    fail_on: "high"
  secrets:
    enabled: true
    tools: ["trufflehog", "detect-secrets"]
  container:
    enabled: true
    tools: ["trivy", "hadolint", "dockle"]
  crack_assessment:
    enabled: true
    assess_types: ["code", "web", "api"]

thresholds:
  severity: "high"
  max_by_severity:
    critical: 0
    high: 3
    medium: 15

reporting:
  formats: ["json", "md", "sarif", "html"]
  upload_sarif: true
  comment_pr: true
```

Validate your config:
```bash
pip install jsonschema pyyaml
python -m jsonschema -i .crack-config.yml quality-gate/schemas/crack-config.schema.json
```

## 📊 Reports

| Format | Location | Use Case |
|--------|----------|----------|
| **Markdown** | `crack-reports/consolidated-report.md` | Human-readable summary, PR comments |
| **JSON** | `crack-reports/consolidated-report.json` | Programmatic processing, dashboards |
| **SARIF** | `crack-reports/*.sarif` | GitHub Security tab, IDE integration |
| **HTML** | `crack-reports/consolidated-report.html` | Standalone report sharing |

### GitHub Integration

- **Security Tab**: SARIF uploads appear automatically
- **PR Comments**: Summary posted on every PR
- **Check Runs**: Each scanner appears as a check
- **Artifacts**: Full reports retained for 30 days

## 🔧 Advanced Usage

### CRACK Self-Assessment (Dogfood)

Enable `enable_crack_assessment: true` to run CRACK's own engines on your project:

```yaml
crack_assessment:
  enabled: true
  assess_types: ["code", "web", "api", "openapi", "tls"]
  scope_config: ".crack-scope.json"
```

Create `.crack-scope.json`:
```json
{
  "assets": [
    {
      "name": "my-api",
      "type": "api",
      "url": "https://api.example.com",
      "scope": {
        "allowed_paths": ["/api/**"],
        "max_requests": 200,
        "rate_limit": 10
      }
    },
    {
      "name": "my-frontend",
      "type": "web",
      "url": "https://app.example.com",
      "scope": {
        "allowed_paths": ["/**"],
        "max_requests": 100
      }
    }
  ]
}
```

### Monorepo Support

```yaml
# In each sub-project's .crack-config.yml
project:
  paths:
    backend: "services/auth/backend"
    frontend: "services/auth/frontend"
```

Run from root:
```bash
./crack-gate services/auth --config services/auth/.crack-config.yml
```

### Custom Semgrep Rules

```yaml
scanners:
  sast:
    semgrep_configs:
      - "auto"
      - "p/secrets"
      - "p/ci"
      - ".github/semgrep-rules/"  # Your custom rules
```

### Ignore Specific Findings

```yaml
scanners:
  sca:
    ignore_ids:
      - "GHSA-xxxx-xxxx-xxxx"  # Known false positive
  secrets:
    exclude_patterns:
      - "test/fixtures/**"
      - "*.lock"
```

## 🏗️ Architecture

```
quality-gate/
├── .github/
│   ├── workflows/quality-gate.yml      # Main CI workflow (dogfood)
│   └── actions/crack-quality-gate/
│       └── action.yml                   # Reusable composite action
├── schemas/
│   └── crack-config.schema.json        # JSON Schema for config validation
├── crack-config.example.yml            # Example configuration
├── crack-gate                          # Local CLI runner (Python)
├── tests/
│   └── test_crack_gate.py              # Unit tests
└── README.md                           # This file
```

## 🧪 Testing Locally

```bash
# Run unit tests
cd quality-gate
python -m pytest tests/ -v

# Test the CLI on itself
./crack-gate .
```

## 📦 Requirements

### GitHub Action
- `ubuntu-latest` runner
- `actions/checkout@v4`
- Optional: `SNYK_TOKEN` secret for Snyk scans

### Local CLI
- Python 3.11+
- Tools (auto-installed via pip): `semgrep`, `bandit`, `safety`, `trufflehog`, `detect-secrets`
- Node.js 20+ (for npm audit, ESLint)
- Docker (for Trivy, Hadolint, Dockle)

Install all:
```bash
pip install semgrep bandit safety trufflehog detect-secrets
npm install -g eslint
# Docker: Trivy, Hadolint, Dockle run in containers
```

## 🔐 Permissions

The GitHub Action requires:
```yaml
permissions:
  contents: read
  security-events: write   # SARIF upload
  pull-requests: write     # PR comments
  checks: write            # Check runs
```

## 🤝 Contributing

1. Fork the repo
2. Add tests in `quality-gate/tests/`
3. Run `./crack-gate quality-gate` to self-test
4. Submit PR

## 📄 License

Part of CRACK Security Lab — see root LICENSE.

---

**Built with ❤️ by the CRACK team** — *Security that doesn't slow you down.*