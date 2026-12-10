"""Typer CLI for AccessWeave JML IAM lifecycle & Power Automate JSON validation."""

from __future__ import annotations

import json
from pathlib import Path

import typer
import uvicorn

from accessweave.config import get_settings
from accessweave.iam_engine import generate_synthetic_directory
from accessweave.models import Department, JmlEventType, JmlWebhookEvent
from accessweave.powerautomate_runner import (
    execute_powerautomate_jml_flow,
    validate_powerautomate_flow,
)
from accessweave.store import AccessWeaveStore

app = typer.Typer(help="AccessWeave — HR JML IAM Governance & Power Automate CLI")


@app.command()
def seed(seed_value: int = 42, count: int = 60) -> None:
    """Seed Mock Entra ID directory with synthetic employee accounts."""
    store = AccessWeaveStore(get_settings().db_path)
    users = generate_synthetic_directory(seed=seed_value, count=count)
    store.reset()
    for u in users:
        store.upsert_user(u)
    typer.echo(json.dumps({"directory_users": len(users)}, indent=2))


@app.command("validate-flows")
def validate_flows(flow_dir: Path = Path("automation/powerautomate/flows")) -> None:
    """Validate Microsoft Power Automate Workflow Definition schemas."""
    reports = [validate_powerautomate_flow(p).model_dump() for p in sorted(flow_dir.glob("*.json"))]
    typer.echo(json.dumps(reports, indent=2))
    if not all(r["is_valid_powerautomate_definition"] for r in reports):
        raise typer.Exit(code=1)


@app.command("process-jml")
def process_jml(
    event_id: str,
    employee_id: str,
    event_type: JmlEventType,
    department: Department = Department.ENGINEERING,
) -> None:
    """Execute one JML workflow transition via local Power Automate simulator."""
    store = AccessWeaveStore(get_settings().db_path)
    evt = JmlWebhookEvent(
        event_id=event_id,
        employee_id=employee_id,
        upn=f"{employee_id.lower()}@synthetic-corp.example",
        display_name=employee_id,
        event_type=event_type,
        target_department=department,
        target_job_title=f"{department.value.title()} Lead",
    )
    res = execute_powerautomate_jml_flow(store, evt)
    typer.echo(res.model_dump_json(indent=2))


@app.command()
def serve(host: str = "127.0.0.1", port: int = 8000) -> None:
    """Start AccessWeave FastAPI gateway."""
    uvicorn.run("accessweave.api:app", host=host, port=port, reload=False)
