---
name: crack-api-logic
description: >-
  Audit playbook for OpenAPI/GraphQL security, TOCTOU race conditions, and business-logic workflow flaws.
  Use when auditing API schemas, GraphQL resolvers, quotas, coupons, balances, or multi-step workflows.
---

# API Security, Race Conditions & Business Logic Playbook

Patterns: `graphql-api-abuse`, `race-condition-toctou`, `business-logic-workflow`, `prototype-pollution-re-dos`.

## White-Box Checklist

1. **OpenAPI & GraphQL:** Verify every endpoint in OpenAPI specs has explicit auth security requirements unless intentionally public; check GraphQL for disabled prod introspection, depth/complexity caps, and per-resolver auth.
2. **Race Conditions (CWE-362):** Inspect balance transfers, coupon redemptions, and quota checks for read-then-write gaps. Require DB row locks (`SELECT FOR UPDATE`), atomic conditional `UPDATE ... WHERE`, or idempotency keys.
3. **Business Logic (CWE-840):** Verify prices/discounts are computed server-side, negative quantities are rejected, and multi-step flows validate prior server state.
4. **JS Prototype Pollution & ReDoS:** Block `__proto__`/`constructor`/`prototype` in deep merges and avoid catastrophic nested quantifiers on unbounded input.
5. **Verification Test:** Run concurrent threads against redemption/quota endpoints and submit negative quantities/step-skipping calls.
