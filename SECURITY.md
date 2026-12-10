# Security & Governance Controls — AccessWeave

| Control | Implementation | Status |
| :--- | :--- | :--- |
| API Authentication | `X-API-Key` verified with constant-time `hmac.compare_digest` | Verified (`401` on `/seed` without key) |
| Segregation-of-Duties Guard | Toxic role pairs fail-closed before directory mutation | Verified (`30/30` toxic requests blocked in benchmark) |
| Immediate Session Kill | Leaver events set `account_enabled=False`, strip groups, zero `active_sessions` | Verified (`0` orphaned leavers) |
| Webhook Idempotency | Duplicate `event_id` returns `DUPLICATE_SKIPPED` without re-applying mutations | Verified in unit tests |
| Audit Integrity | Hash-chained SQLite log catches post-hoc SQL row alteration | Verified (`verify_audit_chain()` flips `False` on tamper) |
