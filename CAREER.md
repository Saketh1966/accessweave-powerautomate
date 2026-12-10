# Career & Interview Preparation — AccessWeave

## ATS-Friendly Resume Bullet Points

- Designed **AccessWeave**, an automated HR Joiner/Mover/Leaver (JML) IAM governance platform built with **Microsoft Power Automate** workflow definitions, Python 3.12, FastAPI, and SQLite WAL, achieving **100.0% governance compliance** across 90 JML transitions vs. **20.0%** in an additive IT-ticket baseline.
- Built a fail-closed **Segregation-of-Duties (SoD)** engine and least-privilege Mover entitlement diffing pipeline blocking **30/30** toxic role combinations (`PO_CREATOR` + `VENDOR_PAYOUT_APPROVER`) while eliminating **42** inherited SoD leaks and **30** orphaned leaver accounts.
- Implemented idempotent HR webhook handling, transient Graph HTTP retry recovery, manager approval gates, and tamper-evident SHA-256 audit chains with automated Pytest coverage (`87%`).

## 20 Technical Interview Questions & Answers

1. **Why do traditional Mover IT tickets create SoD risks?** IT admins typically *add* new department groups without *removing* legacy groups, leaving Procurement + Finance AP combinations co-existing on one identity.
2. **How does AccessWeave fix privilege creep?** On every `MOVER` event, it computes exact set differences against `BIRTHRIGHT_ROLES[target_department]` and revokes obsolete permissions automatically.
3. **Why choose Microsoft Power Automate for enterprise JML?** Enterprise HRIS -> Entra ID -> Teams Approvals workflows live predominantly inside the Microsoft 365 ecosystem.
4. **How do you disclose M365 cloud execution limitations honestly?** Live Power Automate Cloud execution requires paid M365 tenant credentials, so cloud deployment is explicitly marked unverified while JSON schema definitions and Mock Microsoft Graph run locally.
5. **What happens during a `LEAVER` event?** Account is disabled (`account_enabled=False`), `employment_status` moves to `TERMINATED`, active sessions drop to `0`, and all groups are stripped cleanly.
6. **How is SoD conflict enforcement fail-closed?** `detect_sod_conflicts(target_groups)` runs *before* `store.upsert_user`; any match returns `BLOCKED_SOD_CONFLICT` without touching directory memberships.
7. **How does manager approval work?** If `manager_approved=False`, JML transitions halt with `PENDING_MANAGER_APPROVAL` and log an audit record mirroring Power Automate `shared_approvals`.
8. **How are duplicate Workday/HRIS webhooks prevented?** `jml_receipts` keys each request by `event_id`, returning `DUPLICATE_SKIPPED` on replay.
9. **How does AccessWeave handle transient Microsoft Graph throttling (`HTTP 429`)?** Bounded exponential retries record `GRAPH_API_TRANSIENT_RETRY` audit rows before succeeding or cleanly returning `FAILED`.
10. **What validates Power Automate export schemas locally?** `validate_powerautomate_flow` verifies `$schema` (`workflowdefinition.json#`), `triggers`, `actions`, `Switch`/`If` conditional branches, and `runAfter` dependency chaining.
11. **Why monitor `active_sessions` separately from `account_enabled`?** Disabling a user in Entra ID alone does not always expire issued OAuth refresh tokens instantaneously unless `/revokeSignInSessions` runs too.
12. **What prevents audit trail tampering?** Each row links `prev_hash` + `event_hash = sha256(...)`, validated via `verify_audit_chain()`.
13. **Why separate Joiner, Mover, and Leaver enums cleanly?** Audits and SLA alerts treat instant Leaver session revocation differently from Joiner onboarding approvals.
14. **How could AccessWeave integrate with Workday or BambooHR?** Replace `/seed` synthetic intake with Workday RaaS or Power Automate HTTP webhooks mapped to `JmlWebhookEvent`.
15. **What role does the nightly `offboarding_revocation_sweep.json` flow play?** Defense-in-depth reconciliation scanning `/directory/users` for any `TERMINATED` record still holding active groups or sessions.
16. **How is API access restricted?** Mutating routes enforce constant-time `hmac.compare_digest` verification on `X-API-Key`.
17. **What are trade-offs vs commercial IGA tools (SailPoint / Saviynt)?** Enterprise IGAs provide deep ERP entitlement catalogs at six-figure licensing cost, whereas AccessWeave + Power Automate offers transparent Python SoD rules and M365 orchestration for SMB/mid-market teams.
18. **Why store group lists sorted deterministically in SQLite?** Sorted JSON arrays ensure diffs and idempotency checks remain order-independent.
19. **What happened when testing SQL tampering?** Directly updating `actor='tamper'` in SQLite caused `verify_audit_chain()` to fail immediately (`False`).
20. **Could SoD rules be loaded dynamically from YAML?** Yes—moving `TOXIC_SOD_MATRIX` from Python constants to versioned YAML policy files enables GitOps SoD review by security/audit teams.
