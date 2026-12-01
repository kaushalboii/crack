# `cbh` — CRACK BugHunter CLI Reference

The `cbh` (CRACK BugHunter) CLI orchestrates scoped 6-phase engagements, queries the 24 curated vulnerability patterns, runs the 7-Question Validation Gate, and renders Markdown/JSON reports.

## Running the CLI

Without global install:
```bash
PYTHONPATH=src python3 -m appguard.bughunter.cli --help
```

After editable install (`bash scripts/install.sh --cli`):
```bash
cbh --help
```

## Subcommands

### `cbh init <path>`
Initialize `.appguard/scope.json` and `.appguard/engagement.json`:
```bash
cbh init . --program "CRACK Staging" --exclude docs examples tests
```

### `cbh phases [<path>]`
Print the 6-phase methodology and current engagement completion checklist:
```bash
cbh phases .
```

### `cbh patterns`
Search the 24 vulnerability patterns and optionally inspect the Never-Submit noise blacklist:
```bash
cbh patterns --category "Access Control"
cbh patterns --cwe CWE-918
cbh patterns --search webhook --blacklist
```

### `cbh hunt <path>`
Run a scoped scan with 7-Question Validation Gate filtering:
```bash
cbh hunt . --phase recon
cbh hunt . --phase surface
cbh hunt . --format markdown --include-rejected
```

### `cbh triage <findings.json>`
Validate a JSON list of findings (or an AppGuard `ScanReport` JSON file) through the 7-Question Gate:
```bash
cbh triage findings.json --format markdown
```

### `cbh report <path>`
Generate a full BugHunter report:
```bash
cbh report . --format markdown --out .appguard/reports/bughunter-report.md
```

### `cbh skills`
List bundled skills and slash-command runbooks in `.agents/plugins/crack-bughunter/`.
