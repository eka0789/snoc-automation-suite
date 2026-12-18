"""SNOC-Flow v7.0 Analytics Aggregation & CMDB Dependency Topology Service."""

from __future__ import annotations

from collections import Counter
from typing import Optional

from sqlalchemy.orm import Session

from backend.models import User
from backend.repositories.snoc_repo import SnocRepository
from backend.security import enforce_site_access
from backend.services.ops_audit_service import get_dashboard_summary


def _classify_asset_layer(hostname: str, vlan: str) -> str:
    h = hostname.lower()
    v = vlan.lower()
    if any(k in h for k in ("gw-", "fw-", "edge", "router", "sw-", "wan")) or "voip" in v:
        return "GATEWAY"
    if any(k in h for k in ("db-", "sql", "pg", "redis", "mongo")):
        return "DATABASE"
    if any(k in h for k in ("app-", "api-", "web-", "portal", "svc", "srv")):
        return "APP"
    return "ENDPOINT"


def get_analytics_overview(
    db: Session,
    user: User,
    requested_site: Optional[str] = None,
) -> dict:
    """Compute real database metrics for SVG charts (dedup, domain, severity, status, site)."""
    if requested_site and requested_site != "ALL":
        enforce_site_access(user, requested_site)

    repo = SnocRepository(db)
    summary = get_dashboard_summary(db, user, requested_site=requested_site)
    tickets = repo.list_tickets(site_scope=user.site_code, requested_site=requested_site)

    domain_counts = Counter(t.category for t in tickets)
    severity_counts = Counter(t.severity for t in tickets)
    status_counts = Counter(t.status for t in tickets)
    site_counts = Counter(t.site_code for t in tickets)

    total_alerts = int(summary["total_alerts"])
    deduped = int(summary["deduplicated_alerts"])

    return {
        "site_scope": summary["site_filter"],
        "dedup_comparison": {
            "total_alerts": total_alerts,
            "deduplicated_alerts": deduped,
            "tickets_created": len(tickets),
            "noise_reduction_pct": float(summary["noise_reduction_pct"]),
        },
        "by_domain": {
            "NOC": int(domain_counts.get("NOC", 0)),
            "SOC": int(domain_counts.get("SOC", 0)),
            "SNOC_CORRELATED": int(domain_counts.get("SNOC_CORRELATED", 0)),
        },
        "by_severity": {
            "P1": int(severity_counts.get("P1", 0)),
            "P2": int(severity_counts.get("P2", 0)),
            "P3": int(severity_counts.get("P3", 0)),
            "P4": int(severity_counts.get("P4", 0)),
        },
        "by_status": {
            "OPEN": int(status_counts.get("OPEN", 0)),
            "ACKNOWLEDGED": int(status_counts.get("ACKNOWLEDGED", 0)),
            "MITIGATED": int(status_counts.get("MITIGATED", 0)),
            "RESOLVED": int(status_counts.get("RESOLVED", 0)),
        },
        "by_site": {
            "SEMARANG": int(site_counts.get("SEMARANG", 0)),
            "HQ_JAKARTA": int(site_counts.get("HQ_JAKARTA", 0)),
        },
        "sla_metrics": {
            "avg_mtta_minutes": float(summary["mtta_minutes"]),
            "avg_mttr_minutes": float(summary["mttr_minutes"]),
            "sla_compliance_pct": float(summary["sla_compliance_pct"]),
            "audit_readiness_pct": float(summary["audit_readiness_pct"]),
        },
    }


def get_cmdb_topology(
    db: Session,
    user: User,
    requested_site: Optional[str] = None,
) -> dict:
    """Assemble site-scoped CMDB asset dependency topology with live blast-radius health."""
    if requested_site and requested_site != "ALL":
        enforce_site_access(user, requested_site)

    repo = SnocRepository(db)
    assets = repo.list_assets(site_scope=user.site_code, requested_site=requested_site)
    tickets = repo.list_tickets(site_scope=user.site_code, requested_site=requested_site)
    vulns = repo.list_vulnerabilities(site_scope=user.site_code, requested_site=requested_site)

    open_tickets_by_host: dict[str, list] = {}
    for t in tickets:
        if t.status != "RESOLVED":
            open_tickets_by_host.setdefault(t.host, []).append(t)

    open_crit_vulns_by_host: dict[str, int] = {}
    for v in vulns:
        if v.status in {"OPEN", "IN_REMEDIATION"} and v.severity in {"CRITICAL", "HIGH"}:
            open_crit_vulns_by_host[v.asset_host] = open_crit_vulns_by_host.get(v.asset_host, 0) + 1

    sev_rank = {"P1": 3, "P2": 2, "P3": 1, "P4": 0}
    nodes: list[dict] = []
    for asset in assets:
        host_tickets = open_tickets_by_host.get(asset.hostname, [])
        crit_vulns = open_crit_vulns_by_host.get(asset.hostname, 0)
        max_sev = "NONE"
        if host_tickets:
            max_sev = max((t.severity for t in host_tickets), key=lambda s: sev_rank.get(s, 0))

        health_state = "HEALTHY"
        if max_sev == "P1" or asset.agent_status == "OFFLINE":
            health_state = "CRITICAL"
        elif host_tickets or asset.drift_status == "DRIFT_DETECTED" or crit_vulns > 0:
            health_state = "WARNING"

        blast_score = (
            len(host_tickets) * 25
            + (35 if max_sev == "P1" else 15 if max_sev == "P2" else 0)
            + crit_vulns * 15
            + (20 if asset.agent_status == "OFFLINE" else 0)
            + (15 if asset.drift_status == "DRIFT_DETECTED" else 0)
        )
        nodes.append(
            {
                "id": asset.hostname,
                "ip_address": asset.ip_address,
                "site_code": asset.site_code,
                "client_vlan": asset.client_vlan,
                "asset_owner": asset.asset_owner,
                "criticality": asset.criticality,
                "layer": _classify_asset_layer(asset.hostname, asset.client_vlan),
                "agent_status": asset.agent_status,
                "drift_status": asset.drift_status,
                "open_tickets": len(host_tickets),
                "max_severity": max_sev,
                "open_critical_vulns": crit_vulns,
                "health_state": health_state,
                "blast_radius_score": min(blast_score, 100),
            }
        )

    # Derive logical north-south service dependency edges per site
    edges: list[dict] = []
    by_site: dict[str, list[dict]] = {}
    for n in nodes:
        by_site.setdefault(n["site_code"], []).append(n)

    for site_nodes in by_site.values():
        gws = [n for n in site_nodes if n["layer"] == "GATEWAY"]
        apps = [n for n in site_nodes if n["layer"] == "APP"]
        dbs = [n for n in site_nodes if n["layer"] == "DATABASE"]
        endpoints = [n for n in site_nodes if n["layer"] == "ENDPOINT"]

        for gw in gws:
            for app in apps:
                edges.append({"source": gw["id"], "target": app["id"], "relation": "NORTH_SOUTH_INGRESS"})
            for ep in endpoints:
                edges.append({"source": gw["id"], "target": ep["id"], "relation": "SITE_ACCESS"})
            if not apps and dbs:
                for dbn in dbs:
                    edges.append({"source": gw["id"], "target": dbn["id"], "relation": "DATA_PATH"})
        for app in apps:
            for dbn in dbs:
                edges.append({"source": app["id"], "target": dbn["id"], "relation": "DB_DEPENDENCY"})

    # Cross-site HQ <-> Semarang WAN backbone link when multiple sites visible
    hq_gws = [n["id"] for n in nodes if n["site_code"] == "HQ_JAKARTA" and n["layer"] == "GATEWAY"]
    smg_gws = [n["id"] for n in nodes if n["site_code"] == "SEMARANG" and n["layer"] == "GATEWAY"]
    if hq_gws and smg_gws:
        edges.append({"source": hq_gws[0], "target": smg_gws[0], "relation": "IPSEC_WAN_BACKBONE"})

    return {
        "site_scope": requested_site or user.site_code,
        "node_count": len(nodes),
        "edge_count": len(edges),
        "nodes": nodes,
        "edges": edges,
    }
