"""Tests for AccessWeave JML IAM lifecycle, SoD policies, Power Automate flows & security."""

from __future__ import annotations

import sqlite3
from pathlib import Path

from fastapi.testclient import TestClient
from typer.testing import CliRunner

from accessweave.api import create_app
from accessweave.cli import app as cli_app
from accessweave.config import Settings
from accessweave.iam_engine import (
    BIRTHRIGHT_ROLES,
    generate_synthetic_directory,
    naive_additive_ticket_iam,
)
from accessweave.models import (
    Department,
    EmploymentStatus,
    JmlEventType,
    JmlWebhookEvent,
)
from accessweave.powerautomate_runner import (
    execute_powerautomate_jml_flow,
    validate_powerautomate_flow,
)
from accessweave.store import AccessWeaveStore


def test_powerautomate_definitions_valid() -> None:
    root = Path(__file__).resolve().parent.parent
    jml = validate_powerautomate_flow(
        root / "automation/powerautomate/flows/jml_lifecycle_flow.json"
    )
    sweep = validate_powerautomate_flow(
        root / "automation/powerautomate/flows/offboarding_revocation_sweep.json"
    )
    assert jml.is_valid_powerautomate_definition is True
    assert jml.has_conditional_gate is True
    assert jml.has_run_after_chaining is True
    assert sweep.is_valid_powerautomate_definition is True


def test_mover_least_privilege_diff_and_sod_block() -> None:
    store = AccessWeaveStore(":memory:")
    for u in generate_synthetic_directory(seed=42, count=10):
        store.upsert_user(u)

    # EMP-42-0002 starts in PROCUREMENT (PO_CREATOR, VENDOR_PORTAL_ADMIN)
    mover_evt = JmlWebhookEvent(
        event_id="EVT-MOVER-01",
        employee_id="EMP-42-0002",
        upn="user0002@synthetic-corp.example",
        display_name="Mover User",
        event_type=JmlEventType.MOVER,
        target_department=Department.FINANCE_AP,
        target_job_title="AP Lead",
        inject_graph_faults=2,
    )
    res = execute_powerautomate_jml_flow(
        store, mover_evt, max_retries=3, retry_backoff_seconds=0.001
    )
    assert res.status == "COMPLETED"
    assert res.attempts == 3
    assert set(res.groups_revoked) == set(BIRTHRIGHT_ROLES[Department.PROCUREMENT])
    assert set(res.resulting_groups) == set(BIRTHRIGHT_ROLES[Department.FINANCE_AP])

    # Requesting extra conflicting role triggers SoD block
    sod_evt = JmlWebhookEvent(
        event_id="EVT-SOD-BLOCK",
        employee_id="EMP-42-0002",
        upn="user0002@synthetic-corp.example",
        display_name="Mover User",
        event_type=JmlEventType.MOVER,
        target_department=Department.FINANCE_AP,
        target_job_title="AP Lead",
        requested_extra_groups=["PO_CREATOR"],
    )
    blocked = execute_powerautomate_jml_flow(store, sod_evt)
    assert blocked.status == "BLOCKED_SOD_CONFLICT"
    assert any(c.rule_id == "SOD-FIN-001" for c in blocked.sod_conflicts)

    # Compare naive additive IAM on EMP-42-0007: moving Procurement -> Finance leaves toxic pair!
    naive_groups, naive_sod = naive_additive_ticket_iam(
        store,
        JmlWebhookEvent(
            event_id="EVT-NAIVE",
            employee_id="EMP-42-0007",
            upn="u7@synthetic-corp.example",
            display_name="Naive User",
            event_type=JmlEventType.MOVER,
            target_department=Department.FINANCE_AP,
            target_job_title="AP Analyst",
        ),
    )
    assert len(naive_sod) >= 1 and "PO_CREATOR" in naive_groups


def test_leaver_session_kill_manager_gate_and_idempotency() -> None:
    store = AccessWeaveStore(":memory:")
    for u in generate_synthetic_directory(seed=42, count=5):
        store.upsert_user(u)

    pending = execute_powerautomate_jml_flow(
        store,
        JmlWebhookEvent(
            event_id="EVT-MGR-WAIT",
            employee_id="EMP-42-0000",
            upn="u0@synthetic-corp.example",
            display_name="Emp 0",
            event_type=JmlEventType.JOINER,
            target_department=Department.ENGINEERING,
            target_job_title="Dev",
            manager_approved=False,
        ),
    )
    assert pending.status == "PENDING_MANAGER_APPROVAL"

    leaver_req = JmlWebhookEvent(
        event_id="EVT-LEAVE-01",
        employee_id="EMP-42-0000",
        upn="u0@synthetic-corp.example",
        display_name="Emp 0",
        event_type=JmlEventType.LEAVER,
        target_department=Department.ENGINEERING,
        target_job_title="Former Dev",
    )
    off = execute_powerautomate_jml_flow(store, leaver_req)
    assert off.status == "COMPLETED"
    assert off.sessions_revoked >= 1
    user = store.get_user("EMP-42-0000")
    assert user is not None and user.employment_status == EmploymentStatus.TERMINATED
    assert user.account_enabled is False and user.assigned_groups == []

    dup = execute_powerautomate_jml_flow(store, leaver_req)
    assert dup.status == "DUPLICATE_SKIPPED"


def test_api_auth_cli_and_tamper_detection(tmp_path: Path) -> None:
    db_file = tmp_path / "aw_api.db"
    cfg = Settings(db_path=str(db_file), api_key="aw-secret-key")
    client = TestClient(create_app(cfg))

    assert client.get("/health").status_code == 200
    assert len(client.get("/flows/validate").json()) == 2
    assert client.post("/seed").status_code == 401
    assert (
        client.post("/seed?seed=42&count=20", headers={"X-API-Key": "aw-secret-key"}).status_code
        == 200
    )

    resp = client.post(
        "/jml/process",
        json={
            "event_id": "API-JOIN-99",
            "employee_id": "EMP-42-0099",
            "upn": "u99@synthetic-corp.example",
            "display_name": "New Hire 99",
            "event_type": "JOINER",
            "target_department": "SECURITY_OPS",
            "target_job_title": "SOC Analyst",
        },
        headers={"X-API-Key": "aw-secret-key"},
    )
    assert resp.status_code == 200
    assert resp.json()["status"] == "COMPLETED"
    assert client.get("/directory/users").json()["orphaned_accounts"] == []
    assert client.get("/audit").json()["chain_valid"] is True

    runner = CliRunner()
    assert runner.invoke(cli_app, ["validate-flows"]).exit_code == 0

    with sqlite3.connect(db_file) as conn:
        conn.execute("UPDATE audit_events SET actor = 'tamper' WHERE seq = 1")
        conn.commit()
    assert AccessWeaveStore(str(db_file)).verify_audit_chain() is False
