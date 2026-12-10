"""Benchmarks comparing AccessWeave least-privilege JML + SoD vs Naive IT ticket IAM."""

from __future__ import annotations

import json
import time
from pathlib import Path

import matplotlib.pyplot as plt

from accessweave.iam_engine import (
    detect_sod_conflicts,
    generate_synthetic_directory,
    naive_additive_ticket_iam,
)
from accessweave.models import (
    Department,
    JmlEventType,
    JmlWebhookEvent,
)
from accessweave.powerautomate_runner import (
    execute_powerautomate_jml_flow,
    validate_powerautomate_flow,
)
from accessweave.store import AccessWeaveStore


def run_benchmarks() -> dict[str, object]:
    root = Path(__file__).resolve().parent.parent
    img_dir = root / "docs" / "images"
    img_dir.mkdir(parents=True, exist_ok=True)
    out_json = root / "benchmarks" / "benchmark_results.json"

    n_trials = 90
    aw_store = AccessWeaveStore(":memory:")
    naive_store = AccessWeaveStore(":memory:")
    users = generate_synthetic_directory(seed=42, count=n_trials)
    for u in users:
        aw_store.upsert_user(u)
        naive_store.upsert_user(u)

    depts = list(Department)
    aw_sod_leaks = 0
    aw_orphan_leaks = 0
    naive_sod_leaks = 0
    naive_orphan_leaks = 0
    blocked_sod_attempts = 0

    t0 = time.perf_counter()
    for idx, u in enumerate(users):
        if idx % 3 == 0:
            # Transfer from Procurement -> Finance or Engineering -> Security (SoD trap!)
            target = (
                Department.FINANCE_AP
                if u.department == Department.PROCUREMENT
                else Department.SECURITY_OPS
            )
            evt = JmlWebhookEvent(
                event_id=f"BM-MOV-{idx}",
                employee_id=u.employee_id,
                upn=u.upn,
                display_name=u.display_name,
                event_type=JmlEventType.MOVER,
                target_department=target,
                target_job_title="Transferred Lead",
            )
            res = execute_powerautomate_jml_flow(aw_store, evt)
            if detect_sod_conflicts(set(res.resulting_groups)):
                aw_sod_leaks += 1
            _, n_sod = naive_additive_ticket_iam(naive_store, evt)
            if n_sod:
                naive_sod_leaks += 1
        elif idx % 3 == 1:
            # Explicit toxic extra role request
            evt = JmlWebhookEvent(
                event_id=f"BM-SOD-{idx}",
                employee_id=u.employee_id,
                upn=u.upn,
                display_name=u.display_name,
                event_type=JmlEventType.MOVER,
                target_department=Department.FINANCE_AP,
                target_job_title="AP Analyst",
                requested_extra_groups=["PO_CREATOR"],
            )
            res = execute_powerautomate_jml_flow(aw_store, evt)
            if res.status == "BLOCKED_SOD_CONFLICT":
                blocked_sod_attempts += 1
            if detect_sod_conflicts(set(res.resulting_groups)):
                aw_sod_leaks += 1
            _, n_sod = naive_additive_ticket_iam(naive_store, evt)
            if n_sod:
                naive_sod_leaks += 1
        else:
            # Leaver event
            evt = JmlWebhookEvent(
                event_id=f"BM-LVR-{idx}",
                employee_id=u.employee_id,
                upn=u.upn,
                display_name=u.display_name,
                event_type=JmlEventType.LEAVER,
                target_department=depts[idx % len(depts)],
                target_job_title="Terminated",
            )
            res = execute_powerautomate_jml_flow(aw_store, evt)
            if res.resulting_groups or res.sessions_revoked == 0:
                aw_orphan_leaks += 1
            n_groups, _ = naive_additive_ticket_iam(naive_store, evt)
            if n_groups:
                naive_orphan_leaks += 1

    latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    flows_valid = all(
        validate_powerautomate_flow(p).is_valid_powerautomate_definition
        for p in sorted((root / "automation/powerautomate/flows").glob("*.json"))
    )

    aw_compliance_pct = round(
        ((n_trials - aw_sod_leaks - aw_orphan_leaks) / n_trials) * 100.0, 2
    )
    naive_compliance_pct = round(
        ((n_trials - naive_sod_leaks - naive_orphan_leaks) / n_trials) * 100.0, 2
    )

    metrics = {
        "jml_transitions_evaluated": n_trials,
        "execution_latency_ms": latency_ms,
        "accessweave_governance_compliance_pct": aw_compliance_pct,
        "naive_ticket_iam_compliance_pct": naive_compliance_pct,
        "accessweave_sod_violations_leaked": aw_sod_leaks,
        "naive_sod_violations_leaked": naive_sod_leaks,
        "accessweave_orphaned_leavers": aw_orphan_leaks,
        "naive_orphaned_leavers": naive_orphan_leaks,
        "sod_toxic_requests_blocked": blocked_sod_attempts,
        "audit_chain_valid": aw_store.verify_audit_chain(),
        "powerautomate_definitions_valid": flows_valid,
    }
    out_json.write_text(json.dumps(metrics, indent=2), encoding="utf-8")

    # Plot comparison chart
    fig, ax = plt.subplots(figsize=(8, 4.4))
    cats = ["Overall Compliance (%)", "SoD Leaks (Count)", "Orphaned Leavers (Count)"]
    aw_vals = [aw_compliance_pct, aw_sod_leaks, aw_orphan_leaks]
    naive_vals = [naive_compliance_pct, naive_sod_leaks, naive_orphan_leaks]
    x = range(len(cats))
    w = 0.34
    ax.bar([i - w / 2 for i in x], aw_vals, width=w, label="AccessWeave JML + SoD", color="#2563eb")
    ax.bar(
        [i + w / 2 for i in x],
        naive_vals,
        width=w,
        label="Naive Additive IT Ticket",
        color="#dc2626",
    )
    ax.set_xticks(list(x))
    ax.set_xticklabels(cats)
    ax.set_ylim(0, max(max(aw_vals), max(naive_vals)) * 1.2)
    ax.set_title(f"IAM Governance Across {n_trials} Joiner/Mover/Leaver Transitions")
    ax.grid(axis="y", linestyle="--", alpha=0.4)
    ax.legend()
    for i, (a, n) in enumerate(zip(aw_vals, naive_vals, strict=True)):
        ax.text(i - w / 2, a + 1.5, f"{a}", ha="center", fontsize=8, fontweight="bold")
        ax.text(i + w / 2, n + 1.5, f"{n}", ha="center", fontsize=8)
    plt.tight_layout()
    plt.savefig(img_dir / "sod_and_privilege_creep.png", dpi=150)
    plt.close(fig)

    print(json.dumps(metrics, indent=2))
    return metrics


if __name__ == "__main__":
    run_benchmarks()
