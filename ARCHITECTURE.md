# Architecture — AccessWeave

```mermaid
flowchart TB
    PA["Power Automate Definitions\n(jml_lifecycle_flow.json + offboarding_revocation_sweep.json)"]
    API["FastAPI Gateway (X-API-Key)"]
    ENG["IAM & SoD Governance Engine"]
    DB[("SQLite WAL Mock Microsoft Graph Directory\n& SHA-256 Audit Chain")]

    PA --> API --> ENG --> DB
```

- **Least-Privilege Set Arithmetic:** Target groups equal `BIRTHRIGHT_ROLES[target_department] | requested_extra_groups`. For Movers, `revoked = current - target` strips legacy permissions deterministically.
- **Fail-Closed SoD Matrix:** If any pair in `TOXIC_SOD_MATRIX` appears in `target_groups`, no directory writes occur (`status="BLOCKED_SOD_CONFLICT"`).
