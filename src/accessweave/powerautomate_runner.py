"""Microsoft Power Automate Cloud Flow Definition JSON schema validator & local runner."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from pydantic import BaseModel

from accessweave.iam_engine import process_jml_event
from accessweave.models import JmlExecutionResult, JmlWebhookEvent
from accessweave.store import AccessWeaveStore


class PowerAutomateFlowValidation(BaseModel):
    """Verification report for Power Automate Workflow Definition JSON files."""

    file_path: str
    schema_version: str
    trigger_names: list[str]
    action_names: list[str]
    has_conditional_gate: bool
    has_run_after_chaining: bool
    is_valid_powerautomate_definition: bool


def validate_powerautomate_flow(flow_path: str | Path) -> PowerAutomateFlowValidation:
    """Validate Microsoft Workflow Definition Language structure ($schema, triggers, actions)."""
    data: dict[str, Any] = json.loads(Path(flow_path).read_text(encoding="utf-8"))
    defn = data.get("properties", {}).get("definition", data)
    schema = str(defn.get("$schema", ""))
    triggers = defn.get("triggers", {})
    actions = defn.get("actions", {})

    has_cond = any(
        isinstance(act, dict) and act.get("type") in ("If", "Switch") for act in actions.values()
    )
    has_run_after = any(
        isinstance(act, dict) and bool(act.get("runAfter")) for act in actions.values()
    )
    valid = (
        "workflowdefinition" in schema.lower()
        and isinstance(triggers, dict)
        and len(triggers) >= 1
        and isinstance(actions, dict)
        and len(actions) >= 1
    )
    return PowerAutomateFlowValidation(
        file_path=str(flow_path),
        schema_version=str(defn.get("contentVersion", "1.0.0.0")),
        trigger_names=sorted(triggers.keys()),
        action_names=sorted(actions.keys()),
        has_conditional_gate=has_cond,
        has_run_after_chaining=has_run_after,
        is_valid_powerautomate_definition=valid,
    )


def execute_powerautomate_jml_flow(
    store: AccessWeaveStore,
    event: JmlWebhookEvent,
    max_retries: int = 3,
    retry_backoff_seconds: float = 0.01,
) -> JmlExecutionResult:
    """Simulate Power Automate JML orchestration locally against Mock Microsoft Graph."""
    store.append_audit_event(
        employee_id=event.employee_id,
        event_type="POWERAUTOMATE_FLOW_TRIGGERED",
        actor="powerautomate-http-trigger",
        payload={"event_id": event.event_id, "event_type": event.event_type.value},
    )
    return process_jml_event(
        store=store,
        event=event,
        max_retries=max_retries,
        retry_backoff_seconds=retry_backoff_seconds,
    )
