"""Pydantic v2 models for HR JML events, RBAC entitlements, SoD policies & Graph directory."""

from datetime import UTC, datetime
from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, Field


def utc_now_iso() -> str:
    """Return UTC timestamp in ISO-8601 format."""
    return datetime.now(tz=UTC).isoformat()


class Department(StrEnum):
    """Enterprise department buckets mapped to RBAC birthright roles."""

    ENGINEERING = "ENGINEERING"
    FINANCE_AP = "FINANCE_AP"
    PROCUREMENT = "PROCUREMENT"
    SECURITY_OPS = "SECURITY_OPS"
    SALES_CRM = "SALES_CRM"


class EmploymentStatus(StrEnum):
    """HR directory employment state."""

    ACTIVE = "ACTIVE"
    TERMINATED = "TERMINATED"


class JmlEventType(StrEnum):
    """HR Joiner/Mover/Leaver trigger type."""

    JOINER = "JOINER"
    MOVER = "MOVER"
    LEAVER = "LEAVER"


class DirectoryUser(BaseModel):
    """Synthetic Microsoft Entra ID / Graph Directory user profile."""

    employee_id: str = Field(..., min_length=3)
    upn: str
    display_name: str
    department: Department
    job_title: str
    employment_status: EmploymentStatus = EmploymentStatus.ACTIVE
    account_enabled: bool = True
    active_sessions: int = Field(default=1, ge=0)
    assigned_groups: list[str] = Field(default_factory=list)
    updated_at: str = Field(default_factory=utc_now_iso)


class JmlWebhookEvent(BaseModel):
    """Inbound HR event payload processed by Power Automate JML flow."""

    event_id: str = Field(..., min_length=3)
    employee_id: str = Field(..., min_length=3)
    upn: str
    display_name: str
    event_type: JmlEventType
    target_department: Department
    target_job_title: str
    requested_extra_groups: list[str] = Field(default_factory=list)
    manager_approved: bool = True
    inject_graph_faults: int = Field(default=0, ge=0, le=5)


class SodConflictFinding(BaseModel):
    """Detected Segregation-of-Duties toxic role combination."""

    rule_id: str
    conflicting_groups: tuple[str, str]
    risk_level: Literal["CRITICAL", "HIGH"]
    remediation: str


class JmlExecutionResult(BaseModel):
    """Outcome of processing a JML workflow via Power Automate orchestration."""

    event_id: str
    employee_id: str
    event_type: JmlEventType
    status: Literal[
        "COMPLETED",
        "BLOCKED_SOD_CONFLICT",
        "PENDING_MANAGER_APPROVAL",
        "DUPLICATE_SKIPPED",
        "FAILED",
    ]
    groups_granted: list[str]
    groups_revoked: list[str]
    resulting_groups: list[str]
    sod_conflicts: list[SodConflictFinding]
    sessions_revoked: int
    attempts: int
    audit_chain_valid: bool
