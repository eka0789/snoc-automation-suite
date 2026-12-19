"""
SNOC-Flow v8.0 Full SOC Maturity Service:
1. MITRE ATT&CK mapping & coverage matrix across alerts/tickets.
2. Analyst Triage Disposition (TP / BP / FP) + automatic SIEM rule tuning recommendations.
3. Raw Alert Threat Hunting / IOC search (including deduplicated & suppressed alerts).
4. Purple-Team Detection Validation Test (dry-run hypotheses against live YAML playbooks).
5. Public-Facing Asset & Web Defacement / Header / DNS Baseline Drift Monitor.
6. Monthly Executive IT Security SOC Report generator (JSON + Markdown).
7. Escalation Call-Tree Directory & Security Tuning / Rule Creation Service Request Queue.
"""

from __future__ import annotations

import hashlib
import json
import socket
import uuid
from datetime import datetime, timedelta
from typing import Optional

import httpx
from fastapi import HTTPException, status
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from backend.config import get_settings
from backend.models import (
    Alert,
    CapaAction,
    EscalationContact,
    PublicAssetMonitor,
    SecurityServiceRequest,
    ShiftHandover,
    Ticket,
    User,
    VulnerabilityFinding,
    utc_now,
)
from backend.repositories.snoc_repo import SnocRepository
from backend.schemas import (
    EscalationContactCreateIn,
    PublicAssetCreateIn,
    ServiceRequestCreateIn,
    ServiceRequestUpdateIn,
    TicketTriageUpdateIn,
    WebhookAlertIn,
)
from backend.security import enforce_site_access, validate_outbound_url
from backend.services.workflow_engine import evaluate_workflows

MITRE_CATALOG: list[tuple[str, str, str]] = [
    ("Initial Access", "T1566", "Phishing"),
    ("Initial Access", "T1190", "Exploit Public-Facing Application"),
    ("Persistence", "T1098", "Account Manipulation (Cloud IAM)"),
    ("Privilege Escalation", "T1068", "Exploitation for Privilege Escalation"),
    ("Defense Evasion", "T1562", "Impair Defenses (Agent Offline / Tamper)"),
    ("Credential Access", "T1110", "Brute Force / Password Spraying"),
    ("Reconnaissance", "T1595", "Active Scanning / Shadow Discovery"),
    ("Impact", "T1486", "Data Encrypted for Impact (Malware/Ransomware)"),
    ("Impact", "T1491", "Defacement / Public Web & DNS Drift"),
    ("Impact", "T1498", "Network Denial of Service"),
    ("Impact", "T1499", "Endpoint / Service Availability Degradation"),
]

_RULE_MITRE_MAP: dict[str, tuple[str, str, str]] = {
    "WAZUH-5712": ("Credential Access", "T1110", "Brute Force"),
    "WAZUH-100105": ("Credential Access", "T1110", "Account Compromise Post Brute-Force"),
    "WAZUH-PHISH-001": ("Initial Access", "T1566", "Phishing"),
    "EMAIL-SPOOF-DMARC": ("Initial Access", "T1566", "Phishing / DMARC Spoofing"),
    "WAZUH-MALWARE-001": ("Impact", "T1486", "Malware / Ransomware Execution"),
    "EDR-RANSOMWARE-LOCK": ("Impact", "T1486", "Data Encrypted for Impact"),
    "WAF-OWASP-SQLI": ("Initial Access", "T1190", "SQL Injection (OWASP A03)"),
    "WAF-OWASP-RCE": ("Initial Access", "T1190", "Remote Code Execution (OWASP)"),
    "WAF-OWASP-XSS": ("Initial Access", "T1190", "Cross-Site Scripting (OWASP A03)"),
    "CLOUD-IAM-ANOMALY": ("Persistence", "T1098", "Account Manipulation (Cloud IAM)"),
    "VULN-CRITICAL-CVE": ("Privilege Escalation", "T1068", "Exploitation for Privilege Escalation"),
    "WAZUH-AGENT-OFFLINE": ("Defense Evasion", "T1562", "Impair Defenses"),
    "ANSIBLE-DRIFT-SSH": ("Defense Evasion", "T1562", "Hardening Config Drift"),
    "WEB-DEFACEMENT-DRIFT": ("Impact", "T1491", "Defacement"),
    "PUBLIC-HEADER-DRIFT": ("Impact", "T1491", "Public Security Header Drift"),
    "DNS-RECORD-DRIFT": ("Impact", "T1491", "Public DNS Record Drift"),
    "FORTI-VPN-DOWN": ("Impact", "T1498", "Network Service Outage"),
    "ZABBIX-CPU-95": ("Impact", "T1499", "Endpoint Resource Exhaustion"),
    "ZABBIX-VOIP-JITTER": ("Impact", "T1499", "Service Quality Degradation"),
    "SYNTH-HTTP-DOWN": ("Impact", "T1499", "Web Availability Degradation"),
    "SYNTH-TCP-DOWN": ("Impact", "T1499", "Database/TCP Availability Degradation"),
    "SYNTH-SSL-EXPIRY": ("Defense Evasion", "T1562", "TLS Expiry Risk"),
    "K8S-POD-CRASHLOOP": ("Impact", "T1499", "Container Availability Degradation"),
}

SERVICE_REQUEST_SLA_HOURS: dict[str, tuple[int, int]] = {
    "RULE_CREATION": (1, 420),
    "ENDPOINT_TUNING": (1, 24),
    "SIEM_TUNING": (1, 24),
    "WAF_TUNING": (1, 24),
    "THREAT_INVESTIGATION": (1, 72),
    "GENERAL_INQUIRY": (1, 72),
}

TRACKED_SECURITY_HEADERS = (
    "content-security-policy",
    "strict-transport-security",
    "x-frame-options",
    "x-content-type-options",
)


def resolve_mitre_mapping(rule_id: str, title: str = "", raw_summary: str = "") -> tuple[str, str, str]:
    """Deterministically map a rule_id or alert text to (tactic, technique_id, technique_name)."""
    rid = (rule_id or "").strip().upper()
    if rid in _RULE_MITRE_MAP:
        return _RULE_MITRE_MAP[rid]

    blob = f"{rid} {title} {raw_summary}".lower()
    if any(k in blob for k in ("phish", "dmarc", "spf", "spoof", "malicious attachment")):
        return ("Initial Access", "T1566", "Phishing")
    if any(k in blob for k in ("sqli", "sql injection", "xss", "rce", "owasp", "path traversal", "web exploit")):
        return ("Initial Access", "T1190", "Exploit Public-Facing Application")
    if any(k in blob for k in ("ransomware", "malware", "trojan", "mimikatz", "cryptolocker")):
        return ("Impact", "T1486", "Data Encrypted for Impact")
    if any(k in blob for k in ("brute", "password spray", "failed password", "invalid user", "auth deny")):
        return ("Credential Access", "T1110", "Brute Force")
    if any(k in blob for k in ("privilege", "sudo", "root exploit", "cve-")):
        return ("Privilege Escalation", "T1068", "Exploitation for Privilege Escalation")
    if any(k in blob for k in ("iam", "access key", "assume role", "cloudtrail")):
        return ("Persistence", "T1098", "Account Manipulation")
    if any(k in blob for k in ("deface", "header drift", "dns drift", "dns change")):
        return ("Impact", "T1491", "Defacement")
    if any(k in blob for k in ("ddos", "dos_attack", "syn flood", "bgp")):
        return ("Impact", "T1498", "Network Denial of Service")
    if any(k in blob for k in ("scan", "nmap", "shadow", "recon")):
        return ("Reconnaissance", "T1595", "Active Scanning")
    if any(k in blob for k in ("agent offline", "tamper", "disabled av", "drift")):
        return ("Defense Evasion", "T1562", "Impair Defenses")
    return ("Impact", "T1499", "Endpoint / Service Availability Degradation")


def _effective_site_filter(user_site_scope: str, requested_site: Optional[str]) -> Optional[str]:
    if user_site_scope != "ALL":
        return user_site_scope
    if requested_site and requested_site != "ALL":
        return requested_site
    return None


def update_ticket_triage(
    db: Session,
    ticket_id: int,
    payload: TicketTriageUpdateIn,
    user: User,
    request_id: str,
) -> Ticket:
    """Record explicit TP/BP/FP triage disposition, tuning note, and optional war-room bridge URL."""
    repo = SnocRepository(db)
    ticket = repo.get_ticket_by_id(ticket_id)
    if not ticket:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Tiket tidak ditemukan")
    enforce_site_access(user, ticket.site_code)

    safe_war_room: Optional[str] = None
    if payload.war_room_url and payload.war_room_url.strip():
        safe_war_room = validate_outbound_url(
            payload.war_room_url.strip(),
            allow_http_dev=False,
            allowed_internal_hosts=get_settings().allowed_connector_host_set,
        )

    ticket.triage_disposition = payload.triage_disposition
    ticket.tuning_note = payload.tuning_note.strip() if payload.tuning_note else None
    ticket.war_room_url = safe_war_room
    if not ticket.mitre_technique_id:
        alerts = repo.list_alerts_for_ticket(ticket.id)
        rule_id = alerts[0].rule_id if alerts else ticket.category
        tactic, tech_id, _ = resolve_mitre_mapping(rule_id, ticket.title)
        ticket.mitre_tactic = tactic
        ticket.mitre_technique_id = tech_id
    ticket.updated_at = utc_now()

    repo.write_audit_log(
        request_id=request_id,
        actor_email=user.email,
        actor_role=user.role,
        site_code=ticket.site_code,
        action="TICKET_TRIAGE_UPDATED",
        resource_type="TICKET",
        resource_id=ticket.ticket_code,
        outcome="SUCCESS",
        details={
            "triage_disposition": payload.triage_disposition,
            "tuning_note": ticket.tuning_note or "",
            "war_room_configured": bool(safe_war_room),
        },
    )
    db.commit()
    db.refresh(ticket)
    return ticket


def get_mitre_coverage_matrix(
    db: Session,
    site_scope: str,
    requested_site: Optional[str] = None,
) -> dict:
    """Compute MITRE ATT&CK technique hits & catalog coverage across scoped tickets and alerts."""
    eff_site = _effective_site_filter(site_scope, requested_site)
    alert_stmt = select(Alert)
    ticket_stmt = select(Ticket)
    if eff_site:
        alert_stmt = alert_stmt.where(Alert.site_code == eff_site)
        ticket_stmt = ticket_stmt.where(Ticket.site_code == eff_site)

    alerts = list(db.scalars(alert_stmt).all())
    tickets = list(db.scalars(ticket_stmt).all())

    alert_hits: dict[str, int] = {}
    ticket_hits: dict[str, int] = {}
    for al in alerts:
        tech = al.mitre_technique_id or resolve_mitre_mapping(al.rule_id, al.title, al.raw_summary)[1]
        alert_hits[tech] = alert_hits.get(tech, 0) + 1
    for tk in tickets:
        tech = tk.mitre_technique_id or resolve_mitre_mapping(tk.category, tk.title)[1]
        ticket_hits[tech] = ticket_hits.get(tech, 0) + 1

    rows = []
    covered_count = 0
    for tactic, tech_id, tech_name in MITRE_CATALOG:
        a_cnt = alert_hits.get(tech_id, 0)
        t_cnt = ticket_hits.get(tech_id, 0)
        has_hit = (a_cnt + t_cnt) > 0
        if has_hit:
            covered_count += 1
        rows.append(
            {
                "tactic": tactic,
                "technique_id": tech_id,
                "technique_name": tech_name,
                "alert_count": a_cnt,
                "ticket_count": t_cnt,
                "total_hits": a_cnt + t_cnt,
                "status": "ACTIVE" if has_hit else "READY",
            }
        )

    coverage_pct = round((covered_count / len(MITRE_CATALOG)) * 100.0, 1) if MITRE_CATALOG else 0.0
    return {
        "site_scope": eff_site or "ALL",
        "catalog_size": len(MITRE_CATALOG),
        "techniques_with_hits": covered_count,
        "active_hit_ratio_pct": coverage_pct,
        "matrix": rows,
    }


def get_siem_rule_tuning_report(
    db: Session,
    site_scope: str,
    requested_site: Optional[str] = None,
) -> dict:
    """Calculate False Positive Rate per SIEM/NOC rule_id and generate actionable rule tuning advice."""
    eff_site = _effective_site_filter(site_scope, requested_site)
    stmt = select(Ticket)
    if eff_site:
        stmt = stmt.where(Ticket.site_code == eff_site)
    tickets = list(db.scalars(stmt).all())

    by_rule: dict[str, dict] = {}
    for tk in tickets:
        first_alert = db.scalar(
            select(Alert).where(Alert.ticket_id == tk.id).order_by(Alert.created_at.asc()).limit(1)
        )
        rule_id = first_alert.rule_id if first_alert else tk.category
        tactic, tech_id, _ = resolve_mitre_mapping(rule_id, tk.title)
        bucket = by_rule.setdefault(
            rule_id,
            {
                "rule_id": rule_id,
                "mitre": f"{tactic} ({tech_id})",
                "total": 0,
                "true_positive": 0,
                "benign_positive": 0,
                "false_positive": 0,
                "pending": 0,
                "sample_notes": [],
            },
        )
        bucket["total"] += 1
        disp = (tk.triage_disposition or "PENDING").upper()
        if disp == "TRUE_POSITIVE":
            bucket["true_positive"] += 1
        elif disp == "BENIGN_POSITIVE":
            bucket["benign_positive"] += 1
        elif disp == "FALSE_POSITIVE":
            bucket["false_positive"] += 1
        else:
            bucket["pending"] += 1
        if tk.tuning_note:
            bucket["sample_notes"].append(tk.tuning_note)

    items = []
    noisy_count = 0
    for data in by_rule.values():
        classified = data["true_positive"] + data["benign_positive"] + data["false_positive"]
        fp_rate = round((data["false_positive"] / classified) * 100.0, 1) if classified > 0 else 0.0
        needs_tuning = (classified >= 1 and fp_rate >= 30.0) or data["false_positive"] >= 2
        if needs_tuning:
            noisy_count += 1
            rec = (
                f"Perketat filter Wazuh/SIEM pada rule `{data['rule_id']}` (raise frequency/timeframe, "
                f"atau tambah exception sumber terpercaya) — FP rate {fp_rate}%."
            )
        elif classified == 0:
            rec = "Lengkapi klasifikasi TP/BP/FP saat menutup tiket untuk akurasi tuning."
        else:
            rec = "Akurasi rule baik; pertahankan threshold aktif."

        items.append(
            {
                "rule_id": data["rule_id"],
                "mitre": data["mitre"],
                "total_tickets": data["total"],
                "true_positive": data["true_positive"],
                "benign_positive": data["benign_positive"],
                "false_positive": data["false_positive"],
                "pending": data["pending"],
                "fp_rate_pct": fp_rate,
                "needs_tuning": needs_tuning,
                "recommendation": rec,
                "latest_note": data["sample_notes"][-1] if data["sample_notes"] else None,
            }
        )

    items.sort(key=lambda r: (not r["needs_tuning"], -r["fp_rate_pct"], -r["total_tickets"]))
    return {
        "site_scope": eff_site or "ALL",
        "rules_analyzed": len(items),
        "rules_needing_tuning": noisy_count,
        "rules": items,
    }


def hunt_raw_alerts(
    db: Session,
    site_scope: str,
    requested_site: Optional[str] = None,
    q: Optional[str] = None,
    src_ip: Optional[str] = None,
    host: Optional[str] = None,
    rule_id: Optional[str] = None,
    mitre: Optional[str] = None,
    limit: int = 100,
) -> list[Alert]:
    """Search ALL raw alerts (including deduped & suppressed logs) with strict site scoping."""
    eff_site = _effective_site_filter(site_scope, requested_site)
    stmt = select(Alert)
    if eff_site:
        stmt = stmt.where(Alert.site_code == eff_site)
    if src_ip and src_ip.strip():
        stmt = stmt.where(Alert.src_ip.ilike(f"%{src_ip.strip()}%"))
    if host and host.strip():
        stmt = stmt.where(Alert.host.ilike(f"%{host.strip()}%"))
    if rule_id and rule_id.strip():
        stmt = stmt.where(Alert.rule_id.ilike(f"%{rule_id.strip()}%"))
    if mitre and mitre.strip():
        pat = f"%{mitre.strip()}%"
        stmt = stmt.where(or_(Alert.mitre_technique_id.ilike(pat), Alert.mitre_tactic.ilike(pat)))
    if q and q.strip():
        pat = f"%{q.strip()}%"
        stmt = stmt.where(
            or_(
                Alert.title.ilike(pat),
                Alert.raw_summary.ilike(pat),
                Alert.host.ilike(pat),
                Alert.src_ip.ilike(pat),
                Alert.rule_id.ilike(pat),
            )
        )
    return list(db.scalars(stmt.order_by(Alert.created_at.desc()).limit(max(1, min(limit, 250)))).all())


_PURPLE_HYPOTHESES: list[dict] = [
    {
        "id": "phishing",
        "label": "Phishing Email / DMARC Spoofing",
        "expected_mitre": "T1566",
        "expected_workflow": "wf-soc-phishing-email",
        "alert": {
            "external_id": "PTEST-PHISH",
            "source_type": "SOC",
            "source_tool": "Wazuh",
            "host": "mail-gw-smg-01",
            "src_ip": "185.220.101.44",
            "rule_id": "WAZUH-PHISH-001",
            "rule_level": 10,
            "title": "Suspicious Phishing Attachment & DMARC Failure",
            "raw_summary": "Executive spoofing email detected targeting finance team with macro attachment.",
        },
    },
    {
        "id": "malware_ransomware",
        "label": "Malware / Ransomware Encryption Spike",
        "expected_mitre": "T1486",
        "expected_workflow": "wf-soc-malware-ransomware",
        "alert": {
            "external_id": "PTEST-MALWARE",
            "source_type": "SOC",
            "source_tool": "Wazuh",
            "host": "vdi-agent-042",
            "src_ip": "198.51.100.88",
            "rule_id": "EDR-RANSOMWARE-LOCK",
            "rule_level": 14,
            "title": "Ransomware Mass File Rename Activity Detected",
            "raw_summary": "Shadow copy deletion attempt + .locked extension burst on endpoint.",
        },
    },
    {
        "id": "owasp_sqli",
        "label": "OWASP Top 10 SQL Injection Exploit",
        "expected_mitre": "T1190",
        "expected_workflow": "wf-soc-owasp-web-exploit",
        "alert": {
            "external_id": "PTEST-SQLI",
            "source_type": "SOC",
            "source_tool": "Cloudflare WAF",
            "host": "portal-cx.transcosmos.co.id",
            "src_ip": "203.0.113.99",
            "rule_id": "WAF-OWASP-SQLI",
            "rule_level": 12,
            "title": "OWASP A03 SQLi Probe Blocked on Login Endpoint",
            "raw_summary": "Payload ' UNION SELECT password FROM users -- matched WAF rule.",
        },
    },
    {
        "id": "brute_force",
        "label": "SSH Brute-Force Credential Access",
        "expected_mitre": "T1110",
        "expected_workflow": "wf-soc-bruteforce-enrich",
        "alert": {
            "external_id": "PTEST-BF",
            "source_type": "SOC",
            "source_tool": "Wazuh",
            "host": "app-cx-smg-01",
            "src_ip": "203.0.113.50",
            "rule_id": "WAZUH-5712",
            "rule_level": 12,
            "title": "SSH Brute-Force Burst Detected",
            "raw_summary": "Multiple failed authentication attempts against deploy user.",
        },
    },
    {
        "id": "web_defacement",
        "label": "Public Web Defacement / Header Drift",
        "expected_mitre": "T1491",
        "expected_workflow": "wf-synthetic-app-ssl-alert",
        "alert": {
            "external_id": "PTEST-DEFACE",
            "source_type": "NOC",
            "source_tool": "Public Asset Monitor",
            "host": "portal-cx.transcosmos.co.id",
            "src_ip": "10.10.1.1",
            "rule_id": "WEB-DEFACEMENT-DRIFT",
            "rule_level": 12,
            "title": "Public Web Body Hash Changed Unexpectedly",
            "raw_summary": "Homepage SHA-256 baseline mismatch detected.",
        },
    },
]


def run_purple_team_detection_test(
    db: Session,
    user: User,
    hypothesis_ids: Optional[list[str]] = None,
) -> dict:
    """Validate YAML detection playbooks and MITRE ATT&CK tags with zero database mutations."""
    site_code = "SEMARANG" if user.site_code == "ALL" else user.site_code
    selected = (
        [h for h in _PURPLE_HYPOTHESES if h["id"] in set(hypothesis_ids)]
        if hypothesis_ids
        else list(_PURPLE_HYPOTHESES)
    )
    results = []
    passed = 0
    for h in selected:
        alert_in = WebhookAlertIn(**h["alert"], site_code=site_code)
        wf_eval = evaluate_workflows(db, alert_in)
        tactic, tech_id, tech_name = resolve_mitre_mapping(alert_in.rule_id, alert_in.title, alert_in.raw_summary)
        mitre_ok = tech_id == h["expected_mitre"]
        wf_ok = h["expected_workflow"] in wf_eval["matched_workflows"]
        is_pass = mitre_ok and wf_ok
        if is_pass:
            passed += 1
        results.append(
            {
                "hypothesis_id": h["id"],
                "label": h["label"],
                "rule_id": alert_in.rule_id,
                "mitre_mapped": f"{tactic} ({tech_id} — {tech_name})",
                "matched_workflows": wf_eval["matched_workflows"],
                "expected_workflow": h["expected_workflow"],
                "status": "PASS" if is_pass else "GAP",
            }
        )
    return {
        "tested_at": utc_now().isoformat(),
        "dry_run": True,
        "total_hypotheses": len(results),
        "passed": passed,
        "gaps": len(results) - passed,
        "results": results,
    }


def list_public_assets(db: Session, site_scope: str, requested_site: Optional[str] = None) -> list[PublicAssetMonitor]:
    eff_site = _effective_site_filter(site_scope, requested_site)
    stmt = select(PublicAssetMonitor)
    if eff_site:
        stmt = stmt.where(PublicAssetMonitor.site_code == eff_site)
    return list(db.scalars(stmt.order_by(PublicAssetMonitor.id.asc())).all())


def create_public_asset_monitor(
    db: Session,
    payload: PublicAssetCreateIn,
    user: User,
    request_id: str,
) -> PublicAssetMonitor:
    enforce_site_access(user, payload.site_code)
    settings = get_settings()
    safe_url = validate_outbound_url(
        payload.url.strip(),
        allow_http_dev=False,
        allowed_internal_hosts=settings.allowed_connector_host_set,
    )
    baseline_seed = hashlib.sha256(f"{safe_url}|{payload.domain.lower()}".encode("utf-8")).hexdigest()
    item = PublicAssetMonitor(
        name=payload.name.strip(),
        site_code=payload.site_code,
        url=safe_url,
        domain=payload.domain.strip().lower(),
        baseline_body_sha256=baseline_seed,
        baseline_headers_json=json.dumps({h: "present" for h in TRACKED_SECURITY_HEADERS}),
        baseline_dns_json=json.dumps([]),
        last_status="BASELINE_OK",
        last_diff_summary="Baseline awal direkam.",
        last_checked_at=utc_now(),
        is_active=True,
    )
    db.add(item)
    db.flush()
    SnocRepository(db).write_audit_log(
        request_id=request_id,
        actor_email=user.email,
        actor_role=user.role,
        site_code=payload.site_code,
        action="PUBLIC_ASSET_CREATED",
        resource_type="PUBLIC_ASSET",
        resource_id=str(item.id),
        outcome="SUCCESS",
        details={"url": safe_url, "domain": item.domain},
    )
    db.commit()
    db.refresh(item)
    return item


def _probe_public_asset_live(mon: PublicAssetMonitor) -> tuple[str, str, dict, list[str], str]:
    settings = get_settings()
    safe_url = validate_outbound_url(
        mon.url,
        allow_http_dev=False,
        allowed_internal_hosts=settings.allowed_connector_host_set,
    )
    with httpx.Client(timeout=8.0, follow_redirects=False) as client:
        resp = client.get(safe_url)
    body_hash = hashlib.sha256(resp.content).hexdigest()
    headers = {h: resp.headers.get(h, "MISSING") for h in TRACKED_SECURITY_HEADERS}
    try:
        dns_ips = sorted({ai[4][0] for ai in socket.getaddrinfo(mon.domain, None)})
    except OSError:
        dns_ips = []
    return body_hash, resp.status_code.__str__(), headers, dns_ips, f"HTTP {resp.status_code}"


def scan_public_asset_monitors(
    db: Session,
    user: User,
    request_id: str,
    requested_site: Optional[str] = None,
    simulate_drift_id: Optional[int] = None,
) -> dict:
    """Scan public web/DNS assets for defacement, security header loss, or DNS record drift."""
    from backend.services.snoc_engine import ingest_alert

    settings = get_settings()
    mons = list_public_assets(db, user.site_code, requested_site=requested_site)
    now = utc_now()
    checked = 0
    drifts: list[str] = []

    for mon in mons:
        if not mon.is_active:
            continue
        checked += 1
        diffs: list[str] = []
        rule_id = "WEB-DEFACEMENT-DRIFT"

        if simulate_drift_id is not None and mon.id == simulate_drift_id:
            diffs.append("Body SHA-256 mismatch (simulasi defacement terdeteksi pada halaman publik)")
            diffs.append("Header `content-security-policy` berubah menjadi MISSING")
            mon.last_status = "DRIFT_DETECTED"
            mon.last_diff_summary = "; ".join(diffs)
        elif settings.snoc_execution_mode == "LIVE":
            try:
                body_hash, _code, cur_headers, cur_dns, _label = _probe_public_asset_live(mon)
                base_headers = json.loads(mon.baseline_headers_json or "{}")
                base_dns = json.loads(mon.baseline_dns_json or "[]")
                if mon.baseline_body_sha256 and body_hash != mon.baseline_body_sha256:
                    diffs.append(f"HTML body SHA-256 berubah ({mon.baseline_body_sha256[:10]} -> {body_hash[:10]})")
                    rule_id = "WEB-DEFACEMENT-DRIFT"
                missing_hdrs = [h for h, v in cur_headers.items() if base_headers.get(h, "MISSING") != "MISSING" and v == "MISSING"]
                if missing_hdrs:
                    diffs.append(f"Security headers hilang: {', '.join(missing_hdrs)}")
                    if not diffs or rule_id != "WEB-DEFACEMENT-DRIFT":
                        rule_id = "PUBLIC-HEADER-DRIFT"
                if base_dns and cur_dns and sorted(base_dns) != sorted(cur_dns):
                    diffs.append(f"DNS A/AAAA berubah: {base_dns} -> {cur_dns}")
                    rule_id = "DNS-RECORD-DRIFT"
                mon.last_status = "DRIFT_DETECTED" if diffs else "BASELINE_OK"
                mon.last_diff_summary = "; ".join(diffs) if diffs else "Tidak ada perubahan baseline terdeteksi."
            except Exception as exc:  # noqa: BLE001
                mon.last_status = "UNREACHABLE"
                mon.last_diff_summary = f"Gagal memeriksa aset publik: {str(exc)[:180]}"
        else:
            if mon.last_status == "DRIFT_DETECTED":
                diffs.append(mon.last_diff_summary or "Drift baseline aktif")
            else:
                mon.last_status = "BASELINE_OK"
                mon.last_diff_summary = "Baseline hash, security headers & DNS sesuai snapshot."

        mon.last_checked_at = now
        if diffs:
            res = ingest_alert(
                db,
                WebhookAlertIn(
                    external_id=f"PUBDRIFT-{mon.id}-{uuid.uuid4().hex[:6]}",
                    source_type="SOC",
                    source_tool="Public Asset Monitor",
                    site_code=mon.site_code,
                    host=mon.domain,
                    rule_id=rule_id,
                    rule_level=12,
                    title=f"Public Asset Drift: {mon.name}",
                    raw_summary="; ".join(diffs),
                ),
                request_id=request_id,
                actor_email=user.email,
            )
            if res.get("ticket_code"):
                drifts.append(res["ticket_code"])

    db.commit()
    return {
        "checked_at": now.isoformat(),
        "assets_checked": checked,
        "drifts_detected": len(drifts),
        "tickets_triggered": drifts,
    }


def accept_public_asset_baseline(db: Session, asset_id: int, user: User, request_id: str) -> PublicAssetMonitor:
    item = db.get(PublicAssetMonitor, asset_id)
    if not item:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Aset publik tidak ditemukan")
    enforce_site_access(user, item.site_code)

    item.baseline_body_sha256 = hashlib.sha256(f"{item.url}|{utc_now().isoformat()}".encode("utf-8")).hexdigest()
    item.last_status = "BASELINE_OK"
    item.last_diff_summary = f"Baseline baru diterima & disetujui oleh {user.email}."
    item.last_checked_at = utc_now()
    SnocRepository(db).write_audit_log(
        request_id=request_id,
        actor_email=user.email,
        actor_role=user.role,
        site_code=item.site_code,
        action="PUBLIC_ASSET_BASELINE_ACCEPTED",
        resource_type="PUBLIC_ASSET",
        resource_id=str(item.id),
        outcome="SUCCESS",
        details={"domain": item.domain},
    )
    db.commit()
    db.refresh(item)
    return item


def generate_monthly_soc_report(
    db: Session,
    user: User,
    month: Optional[str] = None,
    requested_site: Optional[str] = None,
) -> dict:
    """Compile monthly executive IT Security SOC report with metrics & ready-to-print Markdown."""
    now = utc_now()
    target_month = (month or now.strftime("%Y-%m")).strip()
    try:
        start_dt = datetime.strptime(f"{target_month}-01", "%Y-%m-%d")
    except ValueError as exc:
        raise HTTPException(status_code=422, detail="Format bulan harus YYYY-MM") from exc
    if start_dt.month == 12:
        end_dt = datetime(start_dt.year + 1, 1, 1)
    else:
        end_dt = datetime(start_dt.year, start_dt.month + 1, 1)

    eff_site = _effective_site_filter(user.site_code, requested_site)
    a_stmt = select(Alert).where(Alert.created_at >= start_dt, Alert.created_at < end_dt)
    t_stmt = select(Ticket).where(Ticket.created_at >= start_dt, Ticket.created_at < end_dt)
    v_stmt = select(VulnerabilityFinding)
    c_stmt = select(CapaAction)
    h_stmt = select(ShiftHandover).where(ShiftHandover.created_at >= start_dt, ShiftHandover.created_at < end_dt)
    p_stmt = select(PublicAssetMonitor)

    if eff_site:
        a_stmt = a_stmt.where(Alert.site_code == eff_site)
        t_stmt = t_stmt.where(Ticket.site_code == eff_site)
        v_stmt = v_stmt.where(VulnerabilityFinding.site_code == eff_site)
        c_stmt = c_stmt.where(CapaAction.site_code == eff_site)
        h_stmt = h_stmt.where(ShiftHandover.site_code == eff_site)
        p_stmt = p_stmt.where(PublicAssetMonitor.site_code == eff_site)

    alerts = list(db.scalars(a_stmt).all())
    tickets = list(db.scalars(t_stmt).all())
    vulns = list(db.scalars(v_stmt).all())
    capas = list(db.scalars(c_stmt).all())
    handovers = list(db.scalars(h_stmt).all())
    pub_assets = list(db.scalars(p_stmt).all())

    dedup_suppressed = sum(1 for a in alerts if a.is_duplicate or a.suppressed_reason)
    noise_cut_pct = round((dedup_suppressed / len(alerts)) * 100.0, 1) if alerts else 0.0

    tp = sum(1 for t in tickets if t.triage_disposition == "TRUE_POSITIVE")
    bp = sum(1 for t in tickets if t.triage_disposition == "BENIGN_POSITIVE")
    fp = sum(1 for t in tickets if t.triage_disposition == "FALSE_POSITIVE")
    classified = tp + bp + fp
    fp_rate_pct = round((fp / classified) * 100.0, 1) if classified > 0 else 0.0

    breached = sum(1 for t in tickets if t.sla_breached)
    sla_compliance_pct = round(((len(tickets) - breached) / len(tickets)) * 100.0, 1) if tickets else 100.0

    mtta_vals = [
        max((t.acknowledged_at - t.created_at).total_seconds() / 60.0, 0.1)
        for t in tickets
        if t.acknowledged_at
    ]
    mttr_vals = [
        max((t.resolved_at - t.created_at).total_seconds() / 60.0, 0.2)
        for t in tickets
        if t.resolved_at
    ]
    avg_mtta = round(sum(mtta_vals) / len(mtta_vals), 1) if mtta_vals else 0.0
    avg_mttr = round(sum(mttr_vals) / len(mttr_vals), 1) if mttr_vals else 0.0

    mitre_counts: dict[str, int] = {}
    for t in tickets:
        tech = t.mitre_technique_id or resolve_mitre_mapping(t.category, t.title)[1]
        tactic = t.mitre_tactic or resolve_mitre_mapping(t.category, t.title)[0]
        label = f"{tech} ({tactic})"
        mitre_counts[label] = mitre_counts.get(label, 0) + 1
    top_mitre = sorted(mitre_counts.items(), key=lambda x: -x[1])[:5]

    tuning_report = get_siem_rule_tuning_report(db, user.site_code, requested_site=requested_site)
    noisy_rules = [r for r in tuning_report["rules"] if r["needs_tuning"]][:5]

    open_ch_vulns = sum(1 for v in vulns if v.severity in {"CRITICAL", "HIGH"} and v.status in {"OPEN", "IN_REMEDIATION"})
    overdue_capas = sum(1 for c in capas if c.status == "OVERDUE")
    drifted_pub = sum(1 for p in pub_assets if p.last_status == "DRIFT_DETECTED")
    confirmed_ho = sum(1 for h in handovers if h.status == "CONFIRMED")

    md = [
        f"# Monthly IT Security & SNOC Executive Report — {target_month}",
        f"- **Site Scope:** `{eff_site or 'ALL'}`",
        f"- **Disusun Oleh / Untuk:** {user.full_name} ({user.role})",
        f"- **Generated At:** {now.strftime('%Y-%m-%d %H:%M:%S UTC')}",
        "",
        "## 1. Executive KPI Summary",
        f"- **Total Raw Alerts:** {len(alerts)} (Noise Compressed: **{noise_cut_pct}%**)",
        f"- **Total Tickets Opened:** {len(tickets)} | **SLA Compliance:** **{sla_compliance_pct}%** ({breached} breached)",
        f"- **Average MTTA / MTTR:** {avg_mtta} mnt / {avg_mttr} mnt",
        f"- **Triage Disposition:** TP={tp} | BP={bp} | FP={fp} | **False Positive Rate:** {fp_rate_pct}%",
        f"- **Open Critical/High CVEs:** {open_ch_vulns} | **Overdue CAPAs:** {overdue_capas}",
        f"- **Public Asset Drifts Detected:** {drifted_pub} / {len(pub_assets)} monitored",
        f"- **Shift Handovers Confirmed:** {confirmed_ho} / {len(handovers)}",
        "",
        "## 2. Top MITRE ATT&CK Techniques",
    ]
    if top_mitre:
        for tech, cnt in top_mitre:
            md.append(f"- `{tech}` — **{cnt}** tiket")
    else:
        md.append("- Belum ada teknik MITRE tercatat pada periode ini.")

    md.extend(["", "## 3. SIEM Rule Tuning Recommendations"])
    if noisy_rules:
        for nr in noisy_rules:
            md.append(f"- `{nr['rule_id']}` (FP {nr['fp_rate_pct']}%): {nr['recommendation']}")
    else:
        md.append("- Seluruh rule berada dalam ambang False Positive yang sehat.")

    return {
        "month": target_month,
        "site_scope": eff_site or "ALL",
        "metrics": {
            "total_alerts": len(alerts),
            "noise_cut_pct": noise_cut_pct,
            "total_tickets": len(tickets),
            "sla_compliance_pct": sla_compliance_pct,
            "sla_breached": breached,
            "avg_mtta_minutes": avg_mtta,
            "avg_mttr_minutes": avg_mttr,
            "true_positive": tp,
            "benign_positive": bp,
            "false_positive": fp,
            "fp_rate_pct": fp_rate_pct,
            "open_critical_high_vulns": open_ch_vulns,
            "overdue_capas": overdue_capas,
            "public_asset_drifts": drifted_pub,
            "shift_handovers_confirmed": confirmed_ho,
            "top_mitre": [{"technique": k, "count": v} for k, v in top_mitre],
            "noisy_rules_count": len(noisy_rules),
        },
        "markdown": "\n".join(md) + "\n",
    }


def list_call_tree(db: Session, site_scope: str, requested_site: Optional[str] = None) -> list[EscalationContact]:
    eff_site = _effective_site_filter(site_scope, requested_site)
    stmt = select(EscalationContact).where(EscalationContact.is_active.is_(True))
    if eff_site:
        stmt = stmt.where(or_(EscalationContact.site_code == eff_site, EscalationContact.site_code == "ALL"))
    return list(db.scalars(stmt.order_by(EscalationContact.priority_order.asc(), EscalationContact.id.asc())).all())


def create_call_tree_contact(db: Session, payload: EscalationContactCreateIn, user: User, request_id: str) -> EscalationContact:
    if payload.site_code != "ALL":
        enforce_site_access(user, payload.site_code)
    item = EscalationContact(
        site_code=payload.site_code,
        priority_order=payload.priority_order,
        full_name=payload.full_name.strip(),
        role_title=payload.role_title.strip(),
        phone=payload.phone.strip(),
        email=payload.email.strip(),
        notify_method=payload.notify_method,
        is_active=True,
    )
    db.add(item)
    db.flush()
    SnocRepository(db).write_audit_log(
        request_id=request_id,
        actor_email=user.email,
        actor_role=user.role,
        site_code=payload.site_code,
        action="CALL_TREE_CONTACT_CREATED",
        resource_type="ESCALATION_CONTACT",
        resource_id=str(item.id),
        outcome="SUCCESS",
        details={"full_name": item.full_name, "priority_order": item.priority_order},
    )
    db.commit()
    db.refresh(item)
    return item


def delete_call_tree_contact(db: Session, contact_id: int, user: User, request_id: str) -> dict:
    item = db.get(EscalationContact, contact_id)
    if not item:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Kontak call-tree tidak ditemukan")
    if item.site_code != "ALL":
        enforce_site_access(user, item.site_code)
    name = item.full_name
    site = item.site_code
    db.delete(item)
    SnocRepository(db).write_audit_log(
        request_id=request_id,
        actor_email=user.email,
        actor_role=user.role,
        site_code=site,
        action="CALL_TREE_CONTACT_DELETED",
        resource_type="ESCALATION_CONTACT",
        resource_id=str(contact_id),
        outcome="SUCCESS",
        details={"full_name": name},
    )
    db.commit()
    return {"status": "deleted", "id": contact_id}


def list_service_requests(
    db: Session,
    site_scope: str,
    requested_site: Optional[str] = None,
) -> list[SecurityServiceRequest]:
    eff_site = _effective_site_filter(site_scope, requested_site)
    stmt = select(SecurityServiceRequest)
    if eff_site:
        stmt = stmt.where(SecurityServiceRequest.site_code == eff_site)
    return list(db.scalars(stmt.order_by(SecurityServiceRequest.created_at.desc())).all())


def create_service_request(
    db: Session,
    payload: ServiceRequestCreateIn,
    user: User,
    request_id: str,
) -> SecurityServiceRequest:
    enforce_site_access(user, payload.site_code)
    first_h, comp_h = SERVICE_REQUEST_SLA_HOURS.get(payload.request_type, (1, 72))
    seq = int(db.scalar(select(func.count(SecurityServiceRequest.id))) or 0) + 1
    req_code = f"SR-{utc_now().year}-{seq:04d}-{uuid.uuid4().hex[:3].upper()}"
    item = SecurityServiceRequest(
        request_code=req_code,
        site_code=payload.site_code,
        request_type=payload.request_type,
        title=payload.title.strip(),
        description=payload.description.strip(),
        requester_email=user.email,
        status="OPEN",
        first_response_sla_hours=first_h,
        completion_sla_hours=comp_h,
    )
    db.add(item)
    db.flush()
    SnocRepository(db).write_audit_log(
        request_id=request_id,
        actor_email=user.email,
        actor_role=user.role,
        site_code=payload.site_code,
        action="SERVICE_REQUEST_CREATED",
        resource_type="SERVICE_REQUEST",
        resource_id=req_code,
        outcome="SUCCESS",
        details={"request_type": payload.request_type, "completion_sla_hours": comp_h},
    )
    db.commit()
    db.refresh(item)
    return item


def update_service_request(
    db: Session,
    req_id: int,
    payload: ServiceRequestUpdateIn,
    user: User,
    request_id: str,
) -> SecurityServiceRequest:
    item = db.get(SecurityServiceRequest, req_id)
    if not item:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Service request tidak ditemukan")
    enforce_site_access(user, item.site_code)

    now = utc_now()
    item.status = payload.status
    if payload.assigned_to is not None:
        item.assigned_to = payload.assigned_to.strip() or None
    if payload.status == "IN_PROGRESS" and not item.first_responded_at:
        item.first_responded_at = now
    if payload.status in {"COMPLETED", "REJECTED"}:
        if not item.first_responded_at:
            item.first_responded_at = now
        item.completed_at = now

    SnocRepository(db).write_audit_log(
        request_id=request_id,
        actor_email=user.email,
        actor_role=user.role,
        site_code=item.site_code,
        action="SERVICE_REQUEST_UPDATED",
        resource_type="SERVICE_REQUEST",
        resource_id=item.request_code,
        outcome="SUCCESS",
        details={"status": item.status, "assigned_to": item.assigned_to or ""},
    )
    db.commit()
    db.refresh(item)
    return item
