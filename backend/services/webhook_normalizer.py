"""Universal Webhook Normalizers for Prometheus Alertmanager, Grafana, Sentinel/SIEM, Kubernetes, and Trivy."""

from __future__ import annotations

import uuid
from typing import Any

from fastapi import HTTPException, status

from backend.schemas import VulnerabilityIn, WebhookAlertIn


def _normalize_site(val: Any) -> str:
    raw = str(val or "SEMARANG").strip().upper()
    if raw in {"HQ", "HQ_JAKARTA", "JAKARTA"}:
        return "HQ_JAKARTA"
    return "SEMARANG"


def _severity_to_level(sev: Any) -> int:
    s = str(sev or "warning").strip().lower()
    if s in {"critical", "p1", "high_critical", "fatal"}:
        return 13
    if s in {"high", "error", "p2", "major"}:
        return 10
    if s in {"warning", "medium", "p3"}:
        return 7
    return 4


def normalize_alertmanager_payload(payload: dict[str, Any]) -> list[WebhookAlertIn]:
    alerts = payload.get("alerts")
    if not isinstance(alerts, list) or not alerts:
        raise HTTPException(status_code=getattr(status, "HTTP_422_UNPROCESSABLE_CONTENT", 422), detail="Payload Alertmanager membutuhkan array 'alerts'")
    normalized: list[WebhookAlertIn] = []
    for item in alerts:
        labels = item.get("labels", {}) or {}
        ann = item.get("annotations", {}) or {}
        host = str(labels.get("instance") or labels.get("host") or labels.get("node") or "app-cx-smg-01").split(":")[0]
        alertname = str(labels.get("alertname") or "PrometheusAlert")
        normalized.append(
            WebhookAlertIn(
                external_id=str(item.get("fingerprint") or f"AM-{uuid.uuid4().hex[:8]}")[:64],
                source_type="NOC",
                source_tool="Prometheus Alertmanager",
                site_code=_normalize_site(labels.get("site_code") or labels.get("site")),
                host=host[:100],
                src_ip=labels.get("src_ip"),
                rule_id=f"PROM-{alertname.upper()}"[:64],
                rule_level=_severity_to_level(labels.get("severity")),
                title=str(ann.get("summary") or alertname)[:200],
                raw_summary=str(ann.get("description") or f"Alertmanager status={item.get('status', 'firing')}")[:2000],
            )
        )
    return normalized


def normalize_grafana_payload(payload: dict[str, Any]) -> list[WebhookAlertIn]:
    alerts = payload.get("alerts")
    if isinstance(alerts, list) and alerts:
        items = alerts
    else:
        items = [payload]

    normalized: list[WebhookAlertIn] = []
    for item in items:
        labels = item.get("labels", {}) or {}
        ann = item.get("annotations", {}) or {}
        title = str(item.get("title") or ann.get("summary") or labels.get("alertname") or "Grafana Alert")
        host = str(labels.get("host") or labels.get("instance") or payload.get("host") or "app-cx-smg-01").split(":")[0]
        normalized.append(
            WebhookAlertIn(
                external_id=str(item.get("fingerprint") or f"GF-{uuid.uuid4().hex[:8]}")[:64],
                source_type="NOC",
                source_tool="Grafana Alerting",
                site_code=_normalize_site(labels.get("site_code") or payload.get("site_code")),
                host=host[:100],
                src_ip=labels.get("src_ip"),
                rule_id=str(labels.get("rule_id") or "GRAFANA-SLO-BREACH")[:64],
                rule_level=_severity_to_level(labels.get("severity") or payload.get("severity") or "high"),
                title=title[:200],
                raw_summary=str(ann.get("description") or item.get("message") or title)[:2000],
            )
        )
    return normalized


def normalize_sentinel_siem_payload(payload: dict[str, Any]) -> list[WebhookAlertIn]:
    title = str(payload.get("title") or payload.get("AlertDisplayName") or payload.get("rule_name") or "SIEM Security Incident")
    host = str(payload.get("host") or payload.get("CompromisedEntity") or "app-cx-smg-01")
    sev = payload.get("severity") or payload.get("Severity") or "high"
    return [
        WebhookAlertIn(
            external_id=str(payload.get("external_id") or payload.get("SystemAlertId") or f"SIEM-{uuid.uuid4().hex[:8]}")[:64],
            source_type="SOC",
            source_tool=str(payload.get("source_tool") or "Microsoft Sentinel / SIEM")[:48],
            site_code=_normalize_site(payload.get("site_code")),
            host=host[:100],
            src_ip=payload.get("src_ip") or payload.get("AttackerIP"),
            rule_id=str(payload.get("rule_id") or "CLOUD-IAM-ANOMALY")[:64],
            rule_level=_severity_to_level(sev),
            title=title[:200],
            raw_summary=str(payload.get("description") or payload.get("raw_summary") or title)[:2000],
        )
    ]


def normalize_kubernetes_payload(payload: dict[str, Any]) -> list[WebhookAlertIn]:
    pod = str(payload.get("pod") or payload.get("object_name") or payload.get("host") or "snoc-api-pod")
    ns = str(payload.get("namespace") or "snoc-prod")
    reason = str(payload.get("reason") or payload.get("title") or "CrashLoopBackOff")
    source_type = "SOC" if str(payload.get("tool", "")).lower() == "falco" else "NOC"
    return [
        WebhookAlertIn(
            external_id=str(payload.get("uid") or f"K8S-{uuid.uuid4().hex[:8]}")[:64],
            source_type=source_type,
            source_tool=str(payload.get("tool") or "Kubernetes / Falco")[:48],
            site_code=_normalize_site(payload.get("site_code")),
            host=pod[:100],
            src_ip=payload.get("src_ip"),
            rule_id=str(payload.get("rule_id") or "K8S-POD-CRASHLOOP")[:64],
            rule_level=_severity_to_level(payload.get("severity") or "high"),
            title=f"K8s [{ns}/{pod}] {reason}"[:200],
            raw_summary=str(payload.get("message") or payload.get("raw_summary") or f"Namespace={ns} Reason={reason}")[:2000],
        )
    ]


def normalize_trivy_payload(payload: dict[str, Any]) -> list[VulnerabilityIn]:
    findings: list[VulnerabilityIn] = []
    site = _normalize_site(payload.get("site_code"))
    host = str(payload.get("asset_host") or payload.get("ArtifactName") or "app-cx-smg-01")[:100]
    results = payload.get("Results")

    if isinstance(results, list):
        for res in results:
            target_pkg = str(res.get("Target") or "container-image")
            for vuln in res.get("Vulnerabilities") or []:
                sev = str(vuln.get("Severity") or "MEDIUM").upper()
                if sev not in {"CRITICAL", "HIGH", "MEDIUM", "LOW"}:
                    sev = "MEDIUM"
                cvss_val = 9.5 if sev == "CRITICAL" else (7.5 if sev == "HIGH" else (5.0 if sev == "MEDIUM" else 3.0))
                findings.append(
                    VulnerabilityIn(
                        cve_id=str(vuln.get("VulnerabilityID") or f"TRIVY-{uuid.uuid4().hex[:6]}")[:64],
                        site_code=site,
                        asset_host=host,
                        scanner_source="TRIVY",
                        target_layer="CONTAINER",
                        package_or_resource=f"{vuln.get('PkgName', target_pkg)}@{vuln.get('InstalledVersion', 'unknown')}"[:160],
                        severity=sev,  # type: ignore[arg-type]
                        cvss_score=float(vuln.get("CVSSScore") or cvss_val),
                        owner_team="DevSecOps & Platform Ops",
                        remediation_note=f"FixedVersion: {vuln.get('FixedVersion', 'Periksa rilis vendor')}"[:1000],
                    )
                )
    elif payload.get("cve_id"):
        findings.append(
            VulnerabilityIn(
                cve_id=str(payload["cve_id"])[:64],
                site_code=site,
                asset_host=host,
                scanner_source="TRIVY",
                target_layer=payload.get("target_layer", "CONTAINER"),
                package_or_resource=str(payload.get("package_or_resource") or "container-pkg")[:160],
                severity=str(payload.get("severity") or "HIGH").upper(),  # type: ignore[arg-type]
                cvss_score=float(payload.get("cvss_score") or 7.5),
                owner_team=str(payload.get("owner_team") or "DevSecOps & Platform Ops")[:120],
                remediation_note=payload.get("remediation_note"),
            )
        )

    if not findings:
        raise HTTPException(
            status_code=getattr(status, "HTTP_422_UNPROCESSABLE_CONTENT", 422),
            detail="Tidak ada temuan kerentanan Trivy yang valid dalam payload",
        )
    return findings
