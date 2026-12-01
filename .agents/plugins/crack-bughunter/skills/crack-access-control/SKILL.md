---
name: crack-access-control
description: >-
  Audit playbook for IDOR, BOLA, BFLA, multi-tenant isolation, and mass assignment vulnerabilities.
  Use when inspecting API routes, ORM queries, role guards, or object ownership checks.
---

# Access Control Audit Playbook (IDOR / BOLA / BFLA / Mass Assignment)

Patterns: `idor-bola`, `bfla-privilege-escalation` (`cbh patterns --category "Access Control"`).

## White-Box Checklist

1. **Object Ownership (CWE-639):** Trace every `id`, `account_id`, `org_id`, or `file_key` from route path, query, and JSON body into the database query. Confirm `owner_id == current_user.id` (or tenant membership) is enforced on **GET, POST, PUT, PATCH, DELETE**, and async export/webhook jobs.
2. **Function-Level Auth (CWE-862):** Verify every admin/staff/internal route explicitly requires a role/scope dependency rather than relying on UI hiding or router conventions.
3. **Mass Assignment (CWE-915):** Reject `**payload` or ORM attribute spreading without strict allowlisted DTO fields (`role`, `is_admin`, `plan`, `balance` must never be user-writable).
4. **Verification Test:** Write cross-tenant tests (User A vs User B, standard user vs admin) asserting 403/404 and unchanged privileged attributes.
