# CRACK BugHunter - Real Assessment Demo

This guide shows how to use your enhanced CRACK BugHunter for **authorized, real-world security assessments**.

---

## ⚠️ IMPORTANT: Authorization Required

**Never test targets without explicit written authorization.** This tool is for:
- ✅ Your own applications
- ✅ Client engagements with signed scope documents
- ✅ Bug bounty programs where you're registered
- ✅ CTF / educational environments
- ❌ Any unauthorized targets

---

## Quick Start: Local Repository Assessment

```bash
# 1. Initialize engagement workspace
cd /path/to/target/repo
PYTHONPATH=/Users/kaushal/Downloads/crack/src python3 -m appguard.bughunter.cli init . \
  --program "MyApp Security Audit" \
  --scope "https://api.myapp.com" \
  --exclude "tests docs examples" \
  --note "Internal security review - authorized by CTO"

# 2. Run full 6-phase assessment
PYTHONPATH=/Users/kaushal/Downloads/crack/src python3 -m appguard.bughunter.cli hunt . \
  --phase all \
  --format markdown \
  --out ./bughunter_report.md

# 3. Review validated findings (7-Question Gate passed)
cat ./bughunter_report.md
```

---

## Real Web Application Assessment (Live Target)

### Prerequisites
```bash
# Install security tools (macOS)
brew install nmap nuclei httpx subfinder ffuf sqlmap dalfox kiterunner

# Or use Docker isolation (recommended)
cd /Users/kaushal/Downloads/crack
docker build -f Dockerfile.assessment -t crack-assessment .
```

### Run Live Assessment
```bash
# Using the engagement runner (requires authorization!)
python3 scripts/run_engagement.py https://staging.yourapp.com \
  --template web_app_basic \
  --output ./engagement_staging

# Or use Docker for isolation
docker run --rm -v $(pwd)/engagement_output:/home/assessor/output \
  crack-assessment hunt /target --phase all --format markdown --out /output/report.md
```

### Assessment Templates Available
| Template | Use Case | Tools |
|----------|----------|-------|
| `web_app_basic` | Standard web app (OWASP Top 10) | nuclei, httpx, ffuf, dalfox |
| `api_security` | REST/GraphQL APIs | kiterunner, httpx, nuclei |
| `mobile_app` | Android/iOS static analysis | mobsf, apktool, jadx, frida |
| `cloud_infra` | AWS/Azure/GCP config review | prowler, scoutsuite, cloudsplaining |

---

## CI/CD Integration: GitHub Actions

Your repo now includes `.github/workflows/crack-bughunter.yml` for automated assessments:

1. **Push to GitHub** (or any Git remote)
2. **Go to Actions tab** → "CRACK BugHunter Automated Assessment"
3. **Click "Run workflow"**
4. **Enter target URL and template**
5. **Results uploaded as artifacts + SARIF for GitHub Security tab**

```yaml
# Trigger manually with:
gh workflow run crack-bughunter.yml \
  -f target=https://staging.yourapp.com \
  -f template=api_security
```

---

## VS Code Integration

Open the project in VS Code and use **Ctrl+Shift+P → Tasks: Run Task**:

| Task | Purpose |
|------|---------|
| `CRACK: Init Engagement` | Create .appguard/ workspace |
| `CRACK: Run Full Hunt` | Complete 6-phase assessment |
| `CRACK: Run Recon Phase` | Quick tech stack fingerprinting |
| `CRACK: Run Triage Only` | Validate findings from JSON |
| `CRACK: Search Patterns` | Find relevant vulnerability playbooks |
| `CRACK: Generate Report` | Produce final deliverable |
| `CRACK: Run Live Web Assessment` | Live target assessment |

---

## 7-Question Validation Gate (Noise Filter)

Every finding passes through this gate before reporting:

| # | Question | Purpose |
|---|----------|---------|
| 1 | Concrete file/line or HTTP trace? | Reproducible proof |
| 2 | CWE/VRT aligned impact? | Real vulnerability class |
| 3 | Explicitly in scope? | Authorization boundary |
| 4 | Verified trust boundaries? | No false privilege assumptions |
| 5 | Non-duplicate, unmitigated? | Deduplication |
| 6 | Practical consequence shown? | Blast radius evidence |
| 7 | Clear of Never-Submit blacklist? | Noise rejection |

**Never-Submit Blacklist** (auto-rejected):
- Missing security headers without exploitability
- Theoretical rate limits on non-sensitive endpoints
- Self-XSS requiring victim DevTools paste
- Test fixture / example code vulnerabilities
- Version banner disclosure alone
- Login/logout CSRF without account impact
- Public client-side keys (Stripe pk_live, etc.)

---

## 24 Vulnerability Pattern Playbooks

Each pattern includes real-world signals, audit checks, and verification tests:

| Category | Patterns |
|----------|----------|
| **Access Control** | IDOR/BOLA, BFLA/Privilege Escalation |
| **Injection** | SQLi, Command Injection, SSTI, XXE, Deserialization |
| **Auth/OAuth** | OAuth/OIDC flaws, JWT/Session weaknesses |
| **Web/Browser** | XSS, CORS/CSRF, Open Redirect |
| **Files/Paths** | Path Traversal/Zip Slip, Unrestricted Upload |
| **API** | GraphQL abuse, Webhook signature bypass |
| **Secrets/Crypto** | Config exposure, Weak crypto/TLS |
| **Business Logic** | Race conditions, Workflow bypass, Price manipulation |
| **Cloud/Container** | Docker privileges, CI injection, IAM wildcards |
| **Perimeter** | SSO/SAML exposure, TLS posture |

```bash
# Search patterns
PYTHONPATH=src python3 -m appguard.bughunter.cli patterns --search "idor"
PYTHONPATH=src python3 -m appguard.bughunter.cli patterns --cwe CWE-639
PYTHONPATH=src python3 -m appguard.bughunter.cli patterns --category "Injection"
```

---

## Evidence Hygiene (Auto-Applied)

All findings automatically sanitize:
- **Secrets/tokens** → `***REDACTED***`
- **Private keys** → `***REDACTED***`
- **Session cookies** → `***REDACTED***`
- **PII in snippets** → masked

---

## Report Formats

```bash
# Markdown (human-readable)
PYTHONPATH=src python3 -m appguard.bughunter.cli report . --format markdown --out report.md

# JSON (machine-readable)
PYTHONPATH=src python3 -m appguard.bughunter.cli report . --format json --out report.json

# SARIF (GitHub Security tab, DefectDojo, etc.)
# Use the JSON output and convert, or use GitHub Actions workflow
```

---

## Docker Isolation for Untrusted Targets

```bash
# Build once
docker build -f Dockerfile.assessment -t crack-assessment .

# Run assessment in isolated container
docker run --rm \
  --network host \                    # or --network none for air-gapped
  -v $(pwd)/target:/target:ro \       # read-only target mount
  -v $(pwd)/output:/output \          # write results here
  -v $(pwd)/.appguard:/home/assessor/.appguard \
  crack-assessment hunt /target --phase all --format markdown --out /output/report.md
```

**Security features:**
- Non-root `assessor` user
- No access to host filesystem except mounted volumes
- All tools pre-installed (nuclei, httpx, subfinder, etc.)
- Playwright Chromium for browser-based tests

---

## Example: Full Bug Bounty Workflow

```bash
# 1. Program registration & scope confirmation
mkdir -p ~/bugbounty/target-program
cd ~/bugbounty/target-program

# 2. Initialize with program scope
PYTHONPATH=/Users/kaushal/Downloads/crack/src python3 -m appguard.bughunter.cli init . \
  --program "TargetCorp Bug Bounty" \
  --scope "https://api.targetcorp.com https://app.targetcorp.com" \
  --exclude "/admin /internal /.git /.env" \
  --note "Registered on HackerOne - Program ID: 12345"

# 3. Run automated recon (passive only)
PYTHONPATH=src python3 -m appguard.bughunter.cli hunt . --phase recon

# 4. Run surface mapping (authorized endpoints only)
PYTHONPATH=src python3 -m appguard.bughunter.cli hunt . --phase surface

# 5. Classify against 24 patterns
PYTHONPATH=src python3 -m appguard.bughunter.cli hunt . --phase classify

# 6. Triaging with 7Q gate
PYTHONPATH=src python3 -m appguard.bughunter.cli hunt . --phase triage

# 7. Generate submission-ready report
PYTHONPATH=src python3 -m appguard.bughunter.cli report . \
  --format markdown \
  --out ~/bugbounty/target-program/submission_report.md

# 8. Submit via platform (HackerOne, Bugcrowd, etc.)
# Copy findings from submission_report.md
```

---

## Architecture Overview

```
┌─────────────────────────────────────────────────────────────┐
│                    CRACK BugHunter                          │
├─────────────────────────────────────────────────────────────┤
│  CLI (cbh)          │  Plugin Skills (15)  │  24 Patterns   │
├─────────────────────────────────────────────────────────────┤
│  6-Phase Engine: Scope → Recon → Surface → Classify        │
│                   → Triage(7Q Gate) → Report               │
├─────────────────────────────────────────────────────────────┤
│  Local Repo:  appguard analyzers (static, secrets, SAST)   │
│  Live Web:    Backend engines (TLS, headers, CORS, API)    │
│  Mobile:      APK/IPA analyzers (planned)                  │
│  Cloud:       IaC/Cloud posture scanners (planned)         │
├─────────────────────────────────────────────────────────────┤
│  Output: Markdown, JSON, SARIF, HTML Reports               │
│  Integration: GitHub Actions, VS Code, Docker, CI/CD       │
└─────────────────────────────────────────────────────────────┘
```

---

## Next Steps for Production Use

1. **Configure backend** for live assessments:
   ```bash
   cd /Users/kaushal/Downloads/crack/backend
   .venv/bin/uvicorn app.main:app --app-dir . --reload --port 8000
   ```

2. **Start frontend dashboard**:
   ```bash
   cd /Users/kaushal/Downloads/crack/frontend
   npm install && npm run dev
   ```

3. **Register targets in dashboard** at `http://localhost:5173`
   - Create project → Add asset (web/API/repo) → Define scope → Run assessment

4. **Use Docker Compose for full stack**:
   ```bash
   cd /Users/kaushal/Downloads/crack
   docker compose up --build
   ```

---

## Resources

- **Full CLI docs**: `docs/cbh-cli.md`
- **Architecture**: `docs/architecture.md`
- **Usage guide**: `USAGE.md`
- **Plugin skills**: `.agents/plugins/crack-bughunter/skills/`
- **Slash commands**: `.agents/plugins/crack-bughunter/commands/`

---

*Remember: With great power comes great responsibility. Only assess what you're authorized to test.*