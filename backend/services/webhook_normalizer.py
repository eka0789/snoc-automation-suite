"""Universal Webhook Normalizers for Prometheus, Grafana, Sentinel/SIEM, K8s, Trivy, AWS/Azure/GCP/Cloudflare, Syslog/SNMP, and Dynamic Connectors."""

from __future__ import annotations

import base64
import json
import uuid
from typing import Any

from fastapi import HTTPException, status

from backend.models import ConnectorEndpoint
from backend.schemas import VulnerabilityIn, WebhookAlertIn
from backend.security import resolve_json_path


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


def normalize_aws_payload(payload: dict[str, Any]) -> list[WebhookAlertIn]:
    """Normalize AWS SNS-wrapped EventBridge / CloudWatch Alarm / GuardDuty payloads."""
    data = payload
    if isinstance(payload.get("Message"), str):
        try:
            unwrapped = json.loads(payload["Message"])
            if isinstance(unwrapped, dict):
                data = unwrapped
        except json.JSONDecodeError:
            pass

    detail = data.get("detail") if isinstance(data.get("detail"), dict) else {}
    site = _normalize_site(data.get("site_code") or payload.get("site_code") or "HQ_JAKARTA")

    # GuardDuty / Security Hub finding shape
    if detail and ("type" in detail or "AlarmName" not in data):
        finding_type = str(detail.get("type") or data.get("detail-type") or "AWS-GUARDDUTY-FINDING")
        sev_num = detail.get("severity")
        rule_level = int(min(max(round(float(sev_num) * 1.6), 4), 14)) if isinstance(sev_num, (int, float)) else _severity_to_level(sev_num or "high")
        res = detail.get("resource", {}) or {}
        inst = res.get("instanceDetails", {}) or {}
        host = str(
            inst.get("instanceId")
            or data.get("host")
            or (res.get("accessKeyDetails", {}) or {}).get("userName")
            or "aws-ec2-prod-01"
        )[:100]
        src_ip = (
            (((detail.get("service") or {}).get("action") or {}).get("networkConnectionAction") or {}).get("remoteIpDetails") or {}
        ).get("ipAddressV4") or detail.get("src_ip")
        return [
            WebhookAlertIn(
                external_id=str(detail.get("id") or data.get("id") or f"AWS-{uuid.uuid4().hex[:8]}")[:64],
                source_type="SOC",
                source_tool="AWS GuardDuty / SecurityHub",
                site_code=site,
                host=host,
                src_ip=src_ip,
                rule_id=f"AWS-{finding_type.split(':')[0].upper()}"[:64],
                rule_level=rule_level,
                title=str(detail.get("title") or data.get("detail-type") or "AWS Cloud Security Finding")[:200],
                raw_summary=str(detail.get("description") or data.get("Subject") or finding_type)[:2000],
            )
        ]

    # CloudWatch Alarm shape
    alarm_name = str(data.get("AlarmName") or data.get("title") or "AWS CloudWatch Alarm")
    dims = (data.get("Trigger") or {}).get("Dimensions") or []
    dim_host = next((d.get("value") for d in dims if isinstance(d, dict) and d.get("name") in {"InstanceId", "DBInstanceIdentifier", "LoadBalancer"}), None)
    host = str(dim_host or data.get("host") or "aws-cloudwatch-node")[:100]
    new_state = str(data.get("NewStateValue") or "ALARM").upper()
    level = 12 if new_state == "ALARM" else 5
    return [
        WebhookAlertIn(
            external_id=str(payload.get("MessageId") or f"AWSCW-{uuid.uuid4().hex[:8]}")[:64],
            source_type="NOC",
            source_tool="AWS CloudWatch",
            site_code=site,
            host=host,
            src_ip=data.get("src_ip"),
            rule_id=f"AWSCW-{alarm_name.upper().replace(' ', '-')}"[:64],
            rule_level=level,
            title=f"AWS CloudWatch [{new_state}] {alarm_name}"[:200],
            raw_summary=str(data.get("NewStateReason") or data.get("AlarmDescription") or alarm_name)[:2000],
        )
    ]


def normalize_azure_payload(payload: dict[str, Any]) -> list[WebhookAlertIn]:
    """Normalize Azure Monitor Common Alert Schema & Microsoft Defender for Cloud payloads."""
    data = payload.get("data") if isinstance(payload.get("data"), dict) else {}
    essentials = data.get("essentials") if isinstance(data.get("essentials"), dict) else payload
    site = _normalize_site(payload.get("site_code") or "HQ_JAKARTA")
    targets = essentials.get("alertTargetIDs") or []
    first_target = str(targets[0]).split("/")[-1] if isinstance(targets, list) and targets else None
    host = str(essentials.get("host") or payload.get("CompromisedEntity") or first_target or "azure-vm-cx-01")[:100]
    sev_raw = str(essentials.get("severity") or payload.get("Severity") or "Sev1")
    sev_map = {"sev0": 14, "sev1": 12, "sev2": 9, "sev3": 6, "sev4": 4}
    level = sev_map.get(sev_raw.lower(), _severity_to_level(sev_raw))
    signal = str(essentials.get("signalType") or "").lower()
    src_type = "SOC" if ("security" in signal or "defender" in str(essentials.get("monitoringService", "")).lower() or payload.get("SystemAlertId")) else "NOC"
    rule_name = str(essentials.get("alertRule") or payload.get("AlertDisplayName") or payload.get("title") or "Azure Alert")
    return [
        WebhookAlertIn(
            external_id=str(essentials.get("alertId") or payload.get("SystemAlertId") or f"AZ-{uuid.uuid4().hex[:8]}").split("/")[-1][:64],
            source_type=src_type,
            source_tool="Azure Monitor / Defender",
            site_code=site,
            host=host,
            src_ip=payload.get("src_ip") or payload.get("AttackerIP"),
            rule_id=f"AZURE-{rule_name.upper().replace(' ', '-')}"[:64],
            rule_level=level,
            title=rule_name[:200],
            raw_summary=str(essentials.get("description") or payload.get("Description") or rule_name)[:2000],
        )
    ]


def normalize_gcp_payload(payload: dict[str, Any]) -> list[WebhookAlertIn]:
    """Normalize GCP Cloud Monitoring, Security Command Center, or Pub/Sub Push JSON payloads."""
    data = payload
    msg = payload.get("message")
    if isinstance(msg, dict) and isinstance(msg.get("data"), str):
        try:
            decoded = json.loads(base64.b64decode(msg["data"]).decode("utf-8"))
            if isinstance(decoded, dict):
                data = decoded
        except Exception:  # noqa: BLE001
            pass

    site = _normalize_site(data.get("site_code") or payload.get("site_code") or "HQ_JAKARTA")
    inc = data.get("incident") if isinstance(data.get("incident"), dict) else {}
    finding = data.get("finding") if isinstance(data.get("finding"), dict) else {}

    if finding:
        category = str(finding.get("category") or "GCP-SCC-FINDING")
        host = str(finding.get("resourceName") or data.get("host") or "gcp-gke-cluster").split("/")[-1][:100]
        return [
            WebhookAlertIn(
                external_id=str(finding.get("name") or f"GCPSCC-{uuid.uuid4().hex[:8]}").split("/")[-1][:64],
                source_type="SOC",
                source_tool="GCP Security Command Center",
                site_code=site,
                host=host,
                src_ip=(finding.get("sourceProperties") or {}).get("source_ip") or data.get("src_ip"),
                rule_id=f"GCP-{category.upper().replace(' ', '-')}"[:64],
                rule_level=_severity_to_level(finding.get("severity") or "high"),
                title=f"GCP SCC: {category}"[:200],
                raw_summary=str(finding.get("description") or category)[:2000],
            )
        ]

    res_labels = (inc.get("resource") or {}).get("labels") or {}
    host = str(res_labels.get("instance_id") or res_labels.get("pod_name") or inc.get("resource_name") or data.get("host") or "gcp-compute-01")[:100]
    policy = str(inc.get("policy_name") or data.get("title") or "GCP Cloud Monitoring Alert")
    return [
        WebhookAlertIn(
            external_id=str(inc.get("incident_id") or f"GCPMON-{uuid.uuid4().hex[:8]}")[:64],
            source_type="NOC",
            source_tool="GCP Cloud Monitoring",
            site_code=site,
            host=host,
            src_ip=data.get("src_ip"),
            rule_id=f"GCP-{policy.upper().replace(' ', '-')}"[:64],
            rule_level=_severity_to_level(inc.get("severity") or data.get("severity") or "high"),
            title=policy[:200],
            raw_summary=str(inc.get("summary") or data.get("summary") or policy)[:2000],
        )
    ]


def normalize_cloudflare_payload(payload: dict[str, Any]) -> list[WebhookAlertIn]:
    """Normalize Cloudflare WAF, DDoS Mitigation, and Healthcheck webhooks."""
    data = payload.get("data") if isinstance(payload.get("data"), dict) else {}
    site = _normalize_site(payload.get("site_code") or data.get("site_code") or "HQ_JAKARTA")
    alert_type = str(payload.get("alert_type") or data.get("alert_type") or "dos_attack_l7")
    is_noc = "health" in alert_type.lower() or "origin" in alert_type.lower() or "tunnel" in alert_type.lower()
    host = str(data.get("zone_name") or data.get("host") or payload.get("host") or "edge-cf-transcosmos.co.id")[:100]
    src_ip = data.get("client_ip") or data.get("src_ip") or payload.get("src_ip")
    title = str(payload.get("text") or payload.get("name") or f"Cloudflare {alert_type} pada {host}")
    return [
        WebhookAlertIn(
            external_id=str(payload.get("id") or data.get("ray_id") or f"CF-{uuid.uuid4().hex[:8]}")[:64],
            source_type="NOC" if is_noc else "SOC",
            source_tool="Cloudflare WAF/Edge",
            site_code=site,
            host=host,
            src_ip=src_ip,
            rule_id=f"CF-{alert_type.upper()}"[:64],
            rule_level=_severity_to_level(payload.get("severity") or data.get("severity") or ("critical" if "dos" in alert_type.lower() else "high")),
            title=title[:200],
            raw_summary=str(data.get("description") or payload.get("text") or f"Cloudflare action={data.get('action', 'block')}")[:2000],
        )
    ]


def normalize_syslog_snmp_payload(payload: dict[str, Any]) -> list[WebhookAlertIn]:
    """Normalize single or batched Syslog/SNMP Trap/Ping events from network devices or snoc-collector."""
    raw_items = payload.get("events") if isinstance(payload.get("events"), list) and payload.get("events") else [payload]
    normalized: list[WebhookAlertIn] = []
    for item in raw_items:
        if not isinstance(item, dict):
            continue
        site = _normalize_site(item.get("site_code") or payload.get("site_code"))
        host = str(item.get("host") or item.get("device") or item.get("hostname") or "net-switch-smg-01")[:100]
        title = str(item.get("title") or item.get("message") or item.get("trap_oid") or "Network Syslog/SNMP Event")
        raw_src_type = str(item.get("source_type") or "").upper()
        if raw_src_type not in {"NOC", "SOC"}:
            lowered = title.lower()
            raw_src_type = "SOC" if any(k in lowered for k in ("auth", "login", "ssh fail", "drop", "intrusion", "acl deny")) else "NOC"
        level_val = item.get("rule_level")
        rule_level = int(level_val) if isinstance(level_val, int) and 1 <= level_val <= 15 else _severity_to_level(item.get("severity") or "high")
        normalized.append(
            WebhookAlertIn(
                external_id=str(item.get("external_id") or f"NET-{uuid.uuid4().hex[:8]}")[:64],
                source_type=raw_src_type,  # type: ignore[arg-type]
                source_tool=str(item.get("source_tool") or "Syslog/SNMP Collector")[:48],
                site_code=site,
                host=host,
                src_ip=item.get("src_ip") or item.get("device_ip"),
                rule_id=str(item.get("rule_id") or "NET-SYSLOG-EVENT")[:64],
                rule_level=rule_level,
                title=title[:200],
                raw_summary=str(item.get("raw_summary") or item.get("raw_line") or item.get("message") or title)[:2000],
            )
        )
    if not normalized:
        raise HTTPException(status_code=getattr(status, "HTTP_422_UNPROCESSABLE_CONTENT", 422), detail="Tidak ada event Syslog/SNMP valid")
    return normalized


def normalize_dynamic_connector_payload(connector: ConnectorEndpoint, payload: dict[str, Any]) -> WebhookAlertIn:
    """Normalize arbitrary external service JSON via ConnectorEndpoint mapping_json JSONPath rules."""
    try:
        mapping = json.loads(connector.mapping_json) if connector.mapping_json else {}
    except json.JSONDecodeError:
        mapping = {}
    if not isinstance(mapping, dict):
        mapping = {}

    def _pick(field: str, fallbacks: tuple[str, ...], default: Any = None) -> Any:
        expr = mapping.get(field)
        if expr:
            val = resolve_json_path(payload, expr)
            if val is not None and str(val).strip() != "":
                return val
        for key in fallbacks:
            if key in payload and payload[key] is not None and str(payload[key]).strip() != "":
                return payload[key]
        return default

    host = str(_pick("host", ("host", "hostname", "device", "instance", "node"), f"{connector.slug}-target"))[:100]
    title = str(_pick("title", ("title", "subject", "message", "alert", "summary"), f"Event dari {connector.name}"))[:200]
    raw_summary = str(_pick("raw_summary", ("raw_summary", "description", "details", "message"), title))[:2000]
    rule_id = str(_pick("rule_id", ("rule_id", "code", "alert_type", "event_type"), f"CONN-{connector.slug.upper()}"))[:64]
    src_ip_raw = _pick("src_ip", ("src_ip", "ip", "client_ip", "source_ip"), None)
    src_ip = str(src_ip_raw)[:64] if src_ip_raw else None
    sev_raw = _pick("severity", ("rule_level", "severity", "priority", "level"), "high")
    if isinstance(sev_raw, int) and 1 <= sev_raw <= 15:
        rule_level = sev_raw
    elif isinstance(sev_raw, str) and sev_raw.isdigit() and 1 <= int(sev_raw) <= 15:
        rule_level = int(sev_raw)
    else:
        rule_level = _severity_to_level(sev_raw)

    src_type_raw = str(_pick("source_type", ("source_type",), mapping.get("source_type") or ("SOC" if connector.category == "SECURITY_EDR" else "NOC"))).upper()
    source_type = "SOC" if src_type_raw == "SOC" else "NOC"
    site_val = _pick("site_code", ("site_code", "site"), connector.site_code if connector.site_code in {"SEMARANG", "HQ_JAKARTA"} else "SEMARANG")
    ext_id = str(_pick("external_id", ("external_id", "id", "event_id"), f"CONN-{uuid.uuid4().hex[:8]}"))[:64]

    return WebhookAlertIn(
        external_id=ext_id,
        source_type=source_type,  # type: ignore[arg-type]
        source_tool=connector.name[:48],
        site_code=_normalize_site(site_val),  # type: ignore[arg-type]
        host=host,
        src_ip=src_ip,
        rule_id=rule_id,
        rule_level=rule_level,
        title=title,
        raw_summary=raw_summary,
    )
