"""RBAC entitlement resolver, Segregation-of-Duties (SoD) engine & JML lifecycle processor."""

from __future__ import annotations

import random
import time

from accessweave.models import (
    Department,
    DirectoryUser,
    EmploymentStatus,
    JmlEventType,
    JmlExecutionResult,
    JmlWebhookEvent,
    SodConflictFinding,
    utc_now_iso,
)
from accessweave.store import AccessWeaveStore

BIRTHRIGHT_ROLES: dict[Department, list[str]] = {
    Department.ENGINEERING: ["M365_DEV_USERS", "GITHUB_ENTERPRISE", "STAGING_K8S_VIEW"],
    Department.FINANCE_AP: ["M365_FINANCE_USERS", "ERP_INVOICE_READ", "VENDOR_PAYOUT_APPROVER"],
    Department.PROCUREMENT: ["M365_PROCUREMENT", "PO_CREATOR", "VENDOR_PORTAL_ADMIN"],
    Department.SECURITY_OPS: ["M365_SEC_ANALYSTS", "SIEM_READ_ONLY", "AUDIT_ADMIN"],
    Department.SALES_CRM: ["M365_SALES", "CRM_OPPORTUNITY_EDIT", "CPQ_STANDARD"],
}

# Toxic Segregation-of-Duties (SoD) pairs that MUST NEVER coexist on one identity
TOXIC_SOD_MATRIX: list[tuple[str, tuple[str, str], str]] = [
    (
        "SOD-FIN-001",
        ("PO_CREATOR", "VENDOR_PAYOUT_APPROVER"),
        "CRITICAL",
    ),
    (
        "SOD-ENG-002",
        ("GITHUB_ENTERPRISE", "AUDIT_ADMIN"),
        "HIGH",
    ),
    (
        "SOD-FIN-003",
        ("VENDOR_PORTAL_ADMIN", "ERP_INVOICE_READ"),
        "HIGH",
    ),
]


def detect_sod_conflicts(candidate_groups: set[str]) -> list[SodConflictFinding]:
    """Check whether proposed group memberships violate any Segregation-of-Duties policy."""
    findings: list[SodConflictFinding] = []
    for rule_id, (g_a, g_b), risk in TOXIC_SOD_MATRIX:
        if g_a in candidate_groups and g_b in candidate_groups:
            findings.append(
                SodConflictFinding(
                    rule_id=rule_id,
                    conflicting_groups=(g_a, g_b),
                    risk_level=risk,  # type: ignore[arg-type]
                    remediation=f"Block assignment combining {g_a} + {g_b}; escalate to IAM Review",
                )
            )
    return findings


def generate_synthetic_directory(seed: int = 42, count: int = 60) -> list[DirectoryUser]:
    """Generate synthetic Microsoft Entra ID users across departments with healthy baselines."""
    rng = random.Random(seed)
    depts = list(Department)
    users: list[DirectoryUser] = []
    for idx in range(count):
        dept = depts[idx % len(depts)]
        emp_id = f"EMP-{seed}-{idx:04d}"
        users.append(
            DirectoryUser(
                employee_id=emp_id,
                upn=f"user{idx:04d}@synthetic-corp.example",
                display_name=f"Synthetic Employee {idx:04d}",
                department=dept,
                job_title=f"{dept.value.title()} Specialist",
                employment_status=EmploymentStatus.ACTIVE,
                account_enabled=True,
                active_sessions=rng.randint(1, 3),
                assigned_groups=list(BIRTHRIGHT_ROLES[dept]),
            )
        )
    return users


def process_jml_event(
    store: AccessWeaveStore,
    event: JmlWebhookEvent,
    max_retries: int = 3,
    retry_backoff_seconds: float = 0.01,
) -> JmlExecutionResult:
    """Execute Joiner / Mover / Leaver transition via least-privilege diff & SoD checks."""
    prior = store.get_jml_receipt(event.event_id)
    if prior is not None:
        store.append_audit_event(
            employee_id=event.employee_id,
            event_type="JML_DUPLICATE_BLOCKED",
            actor="powerautomate-jml",
            payload={"event_id": event.event_id},
        )
        prior["status"] = "DUPLICATE_SKIPPED"
        return JmlExecutionResult.model_validate(prior)

    existing = store.get_user(event.employee_id)
    current_groups = set(existing.assigned_groups) if existing else set()

    # Transient Graph API fault retry loop
    attempts = 0
    remaining_faults = event.inject_graph_faults
    connected = False
    while attempts < max_retries:
        attempts += 1
        if remaining_faults > 0:
            remaining_faults -= 1
            store.append_audit_event(
                employee_id=event.employee_id,
                event_type="GRAPH_API_TRANSIENT_RETRY",
                actor="powerautomate-http",
                payload={"attempt": attempts},
            )
            if attempts < max_retries:
                time.sleep(retry_backoff_seconds * attempts)
            continue
        connected = True
        break

    if not connected:
        return JmlExecutionResult(
            event_id=event.event_id,
            employee_id=event.employee_id,
            event_type=event.event_type,
            status="FAILED",
            groups_granted=[],
            groups_revoked=[],
            resulting_groups=sorted(current_groups),
            sod_conflicts=[],
            sessions_revoked=0,
            attempts=attempts,
            audit_chain_valid=store.verify_audit_chain(),
        )

    # LEAVER: disable account, revoke all refresh tokens/sessions & strip all groups
    if event.event_type == JmlEventType.LEAVER:
        revoked_groups = sorted(current_groups)
        revoked_sessions = existing.active_sessions if existing else 0
        updated_user = DirectoryUser(
            employee_id=event.employee_id,
            upn=event.upn,
            display_name=event.display_name,
            department=event.target_department,
            job_title=event.target_job_title,
            employment_status=EmploymentStatus.TERMINATED,
            account_enabled=False,
            active_sessions=0,
            assigned_groups=[],
            updated_at=utc_now_iso(),
        )
        store.upsert_user(updated_user)
        store.append_audit_event(
            employee_id=event.employee_id,
            event_type="LEAVER_OFFBOARDED",
            actor="powerautomate-graph",
            payload={
                "revoked_groups": revoked_groups,
                "sessions_revoked": revoked_sessions,
            },
        )
        res = JmlExecutionResult(
            event_id=event.event_id,
            employee_id=event.employee_id,
            event_type=event.event_type,
            status="COMPLETED",
            groups_granted=[],
            groups_revoked=revoked_groups,
            resulting_groups=[],
            sod_conflicts=[],
            sessions_revoked=revoked_sessions,
            attempts=attempts,
            audit_chain_valid=store.verify_audit_chain(),
        )
        store.save_jml_receipt(
            event.event_id, event.employee_id, event.event_type.value, res.status, res.model_dump()
        )
        return res

    # JOINER / MOVER: compute target least-privilege group set & check Manager Approval + SoD
    if not event.manager_approved:
        store.append_audit_event(
            employee_id=event.employee_id,
            event_type="JML_AWAITING_MANAGER_APPROVAL",
            actor="powerautomate-approvals",
            payload={"event_id": event.event_id},
        )
        return JmlExecutionResult(
            event_id=event.event_id,
            employee_id=event.employee_id,
            event_type=event.event_type,
            status="PENDING_MANAGER_APPROVAL",
            groups_granted=[],
            groups_revoked=[],
            resulting_groups=sorted(current_groups),
            sod_conflicts=[],
            sessions_revoked=0,
            attempts=attempts,
            audit_chain_valid=store.verify_audit_chain(),
        )

    target_groups = set(BIRTHRIGHT_ROLES[event.target_department]) | set(
        event.requested_extra_groups
    )
    sod_findings = detect_sod_conflicts(target_groups)
    if sod_findings:
        store.append_audit_event(
            employee_id=event.employee_id,
            event_type="SOD_POLICY_BLOCKED",
            actor="powerautomate-sod-gate",
            payload={"rules": [s.rule_id for s in sod_findings]},
        )
        res = JmlExecutionResult(
            event_id=event.event_id,
            employee_id=event.employee_id,
            event_type=event.event_type,
            status="BLOCKED_SOD_CONFLICT",
            groups_granted=[],
            groups_revoked=[],
            resulting_groups=sorted(current_groups),
            sod_conflicts=sod_findings,
            sessions_revoked=0,
            attempts=attempts,
            audit_chain_valid=store.verify_audit_chain(),
        )
        store.save_jml_receipt(
            event.event_id, event.employee_id, event.event_type.value, res.status, res.model_dump()
        )
        return res

    granted = sorted(target_groups - current_groups)
    revoked = sorted(current_groups - target_groups)
    updated_user = DirectoryUser(
        employee_id=event.employee_id,
        upn=event.upn,
        display_name=event.display_name,
        department=event.target_department,
        job_title=event.target_job_title,
        employment_status=EmploymentStatus.ACTIVE,
        account_enabled=True,
        active_sessions=existing.active_sessions if existing else 1,
        assigned_groups=sorted(target_groups),
        updated_at=utc_now_iso(),
    )
    store.upsert_user(updated_user)
    store.append_audit_event(
        employee_id=event.employee_id,
        event_type=f"{event.event_type.value}_PROVISIONED",
        actor="powerautomate-graph",
        payload={"granted": granted, "revoked": revoked},
    )
    res = JmlExecutionResult(
        event_id=event.event_id,
        employee_id=event.employee_id,
        event_type=event.event_type,
        status="COMPLETED",
        groups_granted=granted,
        groups_revoked=revoked,
        resulting_groups=sorted(target_groups),
        sod_conflicts=[],
        sessions_revoked=0,
        attempts=attempts,
        audit_chain_valid=store.verify_audit_chain(),
    )
    store.save_jml_receipt(
        event.event_id, event.employee_id, event.event_type.value, res.status, res.model_dump()
    )
    return res


def naive_additive_ticket_iam(
    store: AccessWeaveStore, event: JmlWebhookEvent
) -> tuple[list[str], list[SodConflictFinding]]:
    """Baseline ad-hoc IT ticket provisioning: grants new groups without revoking old roles/SoD."""
    existing = store.get_user(event.employee_id)
    current = set(existing.assigned_groups) if existing else set()
    if event.event_type == JmlEventType.LEAVER:
        # Simulates delayed/incomplete manual deprovisioning leaving groups intact on ticket backlog
        return sorted(current), detect_sod_conflicts(current)
    merged = current | set(BIRTHRIGHT_ROLES[event.target_department]) | set(
        event.requested_extra_groups
    )
    if existing is not None:
        store.upsert_user(
            existing.model_copy(
                update={
                    "department": event.target_department,
                    "assigned_groups": sorted(merged),
                }
            )
        )
    return sorted(merged), detect_sod_conflicts(merged)
