"""Streamlit IAM console for AccessWeave JML lifecycle & SoD governance."""

from __future__ import annotations

import pandas as pd
import streamlit as st

from accessweave.config import get_settings
from accessweave.iam_engine import detect_sod_conflicts, generate_synthetic_directory
from accessweave.models import Department, JmlEventType, JmlWebhookEvent
from accessweave.powerautomate_runner import (
    execute_powerautomate_jml_flow,
    validate_powerautomate_flow,
)
from accessweave.store import AccessWeaveStore

st.set_page_config(page_title="AccessWeave | JML IAM & Power Automate", layout="wide")
st.title("AccessWeave — HR Joiner/Mover/Leaver IAM & Power Automate Governance")

store = AccessWeaveStore(get_settings().db_path)

with st.sidebar:
    if st.button("Seed Mock Entra Directory (60 Users)"):
        users = generate_synthetic_directory(seed=42, count=60)
        store.reset()
        for u in users:
            store.upsert_user(u)
        st.success(f"Seeded {len(users)} employee records.")

    st.subheader("Power Automate Flow Schemas")
    for p in (
        "automation/powerautomate/flows/jml_lifecycle_flow.json",
        "automation/powerautomate/flows/offboarding_revocation_sweep.json",
    ):
        v = validate_powerautomate_flow(p)
        st.write(f"`{v.trigger_names[0]}` | Valid: {v.is_valid_powerautomate_definition}")

users = store.list_users()
if not users:
    st.info("Click 'Seed Mock Entra Directory' in the sidebar to inspect IAM governance.")
else:
    sod_count = sum(len(detect_sod_conflicts(set(u.assigned_groups))) for u in users)
    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Directory Users", len(users))
    c2.metric("Active Accounts", sum(1 for u in users if u.account_enabled))
    c3.metric("SoD Policy Violations", sod_count)
    c4.metric("Audit Chain Valid", str(store.verify_audit_chain()))

    emp = st.selectbox("Employee ID", [u.employee_id for u in users[:30]])
    evt_type = st.selectbox("JML Event", [e.value for e in JmlEventType])
    dept = st.selectbox("Target Department", [d.value for d in Department])
    if st.button("Execute Power Automate JML Flow"):
        ev = JmlWebhookEvent(
            event_id=f"UI-{emp}-{evt_type}",
            employee_id=emp,
            upn=f"{emp.lower()}@synthetic-corp.example",
            display_name=emp,
            event_type=JmlEventType(evt_type),
            target_department=Department(dept),
            target_job_title=f"{dept} Specialist",
        )
        res = execute_powerautomate_jml_flow(store, ev)
        st.write(res.model_dump())

    st.subheader("Tamper-Evident Audit Log")
    st.dataframe(pd.DataFrame(store.list_audit_events(limit=25)))
