"""1-Click Post-Incident Report (PIR / Post-Mortem) Generator for SNOC Operations & Management."""

from __future__ import annotations

import json
from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.models import GuardrailAction, User, utc_now
from backend.repositories.snoc_repo import SnocRepository
from backend.security import enforce_site_access


def generate_ticket_pir(db: Session, ticket_id: int, user: User) -> dict:
    """Assemble an ISO/ITIL Post-Incident Report (timeline, MTTA/MTTR, diagnostics, RCA & CAPA)."""
    repo = SnocRepository(db)
    ticket = repo.get_ticket_by_id(ticket_id)
    if not ticket:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Tiket tidak ditemukan")

    enforce_site_access(user, ticket.site_code)

    alerts = repo.list_alerts_for_ticket(ticket.id)
    guardrails = list(
        db.scalars(
            select(GuardrailAction)
            .where(GuardrailAction.ticket_id == ticket.id)
            .order_by(GuardrailAction.created_at.asc())
        ).all()
    )
    ledgers = [e for e in repo.list_ledger_entries(ticket.site_code) if e.ticket_id == ticket.id]
    capas = repo.list_capa_actions(ticket.site_code)

    mtta_min = (
        round(max((ticket.acknowledged_at - ticket.created_at).total_seconds() / 60.0, 0.1), 1)
        if ticket.acknowledged_at
        else None
    )
    mttr_min = (
        round(max((ticket.resolved_at - ticket.created_at).total_seconds() / 60.0, 0.2), 1)
        if ticket.resolved_at
        else None
    )

    try:
        enrich = json.loads(ticket.enrichment_json) if ticket.enrichment_json else {}
    except json.JSONDecodeError:
        enrich = {}

    generated_at = utc_now().strftime("%Y-%m-%d %H:%M:%S UTC")

    lines = [
        f"# Post-Incident Report (PIR): {ticket.ticket_code}",
        f"- **Waktu Dibuat Laporan:** {generated_at}",
        f"- **Disusun Untuk:** {user.full_name} ({user.role})",
        f"- **Site & VLAN:** `{ticket.site_code}` / `{ticket.client_vlan}`",
        f"- **Host / Aset:** `{ticket.host}` (Owner: {ticket.asset_owner})",
        f"- **Kategori & Prioritas:** `{ticket.category}` | **{ticket.severity}** | Status: **{ticket.status}**",
        f"- **MITRE ATT&CK:** `{ticket.mitre_tactic or '-'} / {ticket.mitre_technique_id or '-'}`",
        f"- **Triage Disposition:** `{ticket.triage_disposition}`" + (f" (Catatan Tuning: {ticket.tuning_note})" if ticket.tuning_note else ""),
        f"- **War-Room Bridge:** {ticket.war_room_url or 'Belum ditetapkan'}",
        "",
        "## 1. Ringkasan Eksekutif & Metrik Respons",
        f"- **Judul Insiden:** {ticket.title}",
        f"- **Total Event Terkompresi:** {ticket.event_count} event (Runbook: `{ticket.runbook_ref}`)",
        f"- **MTTA Aktual:** {f'{mtta_min} menit' if mtta_min is not None else 'Belum di-acknowledge'}",
        f"- **MTTR Aktual:** {f'{mttr_min} menit' if mttr_min is not None else 'Masih berjalan'} (Target SLA: {ticket.sla_minutes} menit | Breached: {'YA' if ticket.sla_breached else 'TIDAK'})",
    ]
    if ticket.correlation_summary:
        lines.append(f"- **Korelasi SNOC / Change:** {ticket.correlation_summary}")

    suspected_change = enrich.get("suspected_change")
    if suspected_change:
        lines.extend(
            [
                "",
                "## 2. Korelasi Perubahan ITIL (Suspected Change)",
                f"- **Change ID:** `{suspected_change.get('change_code')}` ({suspected_change.get('change_type')})",
                f"- **Judul Perubahan:** {suspected_change.get('title')} (Commit/Ref: `{suspected_change.get('commit_or_ref')}`)",
                f"- **Rencana Rollback:** {suspected_change.get('rollback_plan')}",
            ]
        )

    lines.extend(["", "## 3. Kronologi Timeline & Konteks Teknis"])
    lines.append(f"- `[{ticket.created_at}]` Deteksi awal & pembukaan tiket `{ticket.ticket_code}`.")
    for al in alerts[:10]:
        lines.append(f"- `[{al.created_at}]` [{al.source_type}/{al.source_tool}] `{al.rule_id}`: {al.title}")
    if ticket.acknowledged_at:
        lines.append(f"- `[{ticket.acknowledged_at}]` Di-acknowledge oleh `{ticket.acknowledged_by}`.")
    for gr in guardrails:
        lines.append(
            f"- `[{gr.created_at}]` Guardrail `{gr.action_type}` pada `{gr.target}` -> **{gr.status}** (Keputusan: {gr.decided_by or 'Pending'})"
        )
    if ticket.resolved_at:
        lines.append(f"- `[{ticket.resolved_at}]` Insiden ditandai **RESOLVED**.")

    lines.extend(["", "## 4. Root Cause Analysis (5 Whys) & CAPA ISO 9001"])
    if ledgers:
        for entry in ledgers:
            lines.append(f"- **5 Whys:** {entry.root_cause_5whys}")
            lines.append(f"- **Resolusi:** {entry.resolution_action}")
            lines.append(f"- **CAPA Permanen:** {entry.preventive_capa} *(Ledger Hash: `{entry.entry_hash[:16]}...`)*")
    else:
        lines.append("- Belum ada entri 5 Whys di Decision Ledger untuk tiket ini (segera lengkapi pasca-resolusi).")

    if capas:
        lines.append(f"- **CAPA Aktif Site {ticket.site_code}:** {len(capas)} item tercatat.")

    return {
        "ticket_id": ticket.id,
        "ticket_code": ticket.ticket_code,
        "site_code": ticket.site_code,
        "generated_at": generated_at,
        "mtta_minutes": mtta_min,
        "mttr_minutes": mttr_min,
        "alerts_count": len(alerts),
        "guardrails_count": len(guardrails),
        "markdown_report": "\n".join(lines),
    }
