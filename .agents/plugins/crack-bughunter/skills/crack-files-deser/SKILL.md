---
name: crack-files-deser
description: >-
  Audit playbook for path traversal, Zip Slip, unrestricted file uploads, and unsafe YAML/pickle deserialization.
  Use when reviewing upload endpoints, file downloaders, archive extractors, or object parsers.
---

# File Handling & Deserialization Audit Playbook

Patterns: `deserialization-unsafe`, `path-traversal-zipslip`, `file-upload-polyglot`.

## White-Box Checklist

1. **Path Traversal & Zip Slip (CWE-22):** Canonicalize target paths with `Path.resolve()` and assert `.relative_to(base_dir.resolve())` before opening files or extracting `zipfile`/`tarfile` entries.
2. **File Uploads (CWE-434):** Validate magic bytes (not just `Content-Type` or extension), store under UUID names outside webroot, and serve from an isolated domain or with `Content-Disposition: attachment` + `X-Content-Type-Options: nosniff` (especially for SVG/HTML).
3. **Deserialization (CWE-502):** Replace `yaml.load()`, `pickle.loads()`, and `jsonpickle` with `yaml.safe_load()` or strict JSON schemas.
4. **Verification Test:** Test `../../etc/passwd`, Zip Slip archives, SVG-as-PNG uploads, and `!!python/object` YAML payloads and assert rejection.
