"""FastAPI gateway for AccessWeave JML IAM governance & Power Automate webhooks."""

from __future__ import annotations

import hmac
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, status

from accessweave.config import Settings, get_settings
from accessweave.iam_engine import detect_sod_conflicts, generate_synthetic_directory
from accessweave.models import EmploymentStatus, JmlExecutionResult, JmlWebhookEvent
from accessweave.powerautomate_runner import (
    PowerAutomateFlowValidation,
    execute_powerautomate_jml_flow,
    validate_powerautomate_flow,
)
from accessweave.store import AccessWeaveStore


def create_app(settings: Settings | None = None) -> FastAPI:
    cfg = settings or get_settings()
    store = AccessWeaveStore(cfg.db_path)

    app = FastAPI(
        title="AccessWeave — HR JML IAM Governance & Power Automate API",
        version="0.1.0",
        description="Automated RBAC JML provisioning, SoD conflict checks & Graph mock API.",
    )
    app.state.settings = cfg
    app.state.store = store

    def verify_api_key(x_api_key: str | None = Header(default=None)) -> None:
        if x_api_key is None or not hmac.compare_digest(x_api_key, cfg.api_key):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or missing X-API-Key header",
            )

    @app.get("/health")
    def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "version": "0.1.0",
            "directory_users": len(store.list_users()),
            "audit_chain_valid": store.verify_audit_chain(),
        }

    @app.post("/seed", dependencies=[Depends(verify_api_key)])
    def seed_directory(seed: int = 42, count: int = 60) -> dict[str, Any]:
        users = generate_synthetic_directory(seed=seed, count=count)
        store.reset()
        for u in users:
            store.upsert_user(u)
        store.append_audit_event(
            employee_id="SYSTEM",
            event_type="SYNTHETIC_DIRECTORY_SEEDED",
            actor="api",
            payload={"count": len(users), "seed": seed},
        )
        return {"users_seeded": len(users)}

    @app.get("/directory/users")
    def list_directory_users() -> dict[str, Any]:
        users = store.list_users()
        orphaned = [
            u.employee_id
            for u in users
            if u.employment_status == EmploymentStatus.TERMINATED
            and (u.account_enabled or u.active_sessions > 0 or len(u.assigned_groups) > 0)
        ]
        sod_violations = sum(len(detect_sod_conflicts(set(u.assigned_groups))) for u in users)
        return {
            "count": len(users),
            "orphaned_accounts": orphaned,
            "active_sod_violations": sod_violations,
            "users": [u.model_dump() for u in users[:100]],
        }

    @app.post(
        "/jml/process",
        response_model=JmlExecutionResult,
        dependencies=[Depends(verify_api_key)],
    )
    def process_jml_webhook(event: JmlWebhookEvent) -> JmlExecutionResult:
        return execute_powerautomate_jml_flow(
            store=store,
            event=event,
            max_retries=cfg.max_graph_retries,
            retry_backoff_seconds=cfg.retry_backoff_seconds,
        )

    @app.get("/flows/validate", response_model=list[PowerAutomateFlowValidation])
    def validate_flows() -> list[PowerAutomateFlowValidation]:
        flow_dir = Path(__file__).resolve().parents[2] / "automation/powerautomate/flows"
        return [validate_powerautomate_flow(p) for p in sorted(flow_dir.glob("*.json"))]

    @app.get("/audit")
    def get_audit(limit: int = 50) -> dict[str, Any]:
        return {
            "chain_valid": store.verify_audit_chain(),
            "events": store.list_audit_events(limit=limit),
        }

    return app


app = create_app()
