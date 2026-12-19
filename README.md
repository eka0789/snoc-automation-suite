# SNOC-Flow Automation Suite

**Unified Network Operations Center (NOC), Security Operations Center (SOC), ITIL Governance, AI Advisory Copilot & Multi-Cloud Orchestration Platform**

`SNOC-Flow` (`v8.0`) transforms fragmented, manual multi-site IT operations into an automated, audit-ready **24/7 Security & Network Operations Center (SNOC)**. Engineered for enterprise BPO and managed service environments, it merges telemetry ingestion, 10-minute alert deduplication, cross-domain NOC+SOC correlation, human-in-the-loop containment guardrails, real-time SVG analytics & CMDB blast-radius topology, live YAML playbook editing + dry-run testing, advisory AI triage synthesis, **MITRE ATT&CK coverage matrix, analyst TP/BP/FP triage & SIEM rule tuning, raw-alert threat hunting, purple-team detection testing, public-facing web/DNS defacement drift monitoring, monthly executive SOC reporting, call-tree directory & service request queue**, time-based escalation chains, multi-channel Teams/Telegram/SMTP fan-out, self-service TOTP MFA, formula-safe CSV exports, real UDP Syslog collector daemons, Redis Pub/Sub multi-worker SSE, user/session/JWKS OIDC governance, and a Universal Connector Hub into one production-hardened FastAPI + PostgreSQL/SQLite + Vanilla JS command center — featuring instant **Bilingual Indonesian (`ID`) & English (`EN`)** switching.

> **Production Rollout & Device Integration Guide:** Follow the complete step-by-step setup for Linux/Docker/PostgreSQL 16/Redis 7, security scans (`pip-audit`, `bandit`, `trivy`, `checkov`), Cisco/MikroTik/FortiGate/Wazuh/Zabbix/Cloud integrations, and Prometheus/Grafana monitoring in [**`docs/PRODUCTION_DEPLOYMENT_AND_INTEGRATION_GUIDE.md`**](docs/PRODUCTION_DEPLOYMENT_AND_INTEGRATION_GUIDE.md).

---

## Executive Summary & Operational Value

| Operational Challenge (Before) | SNOC-Flow Automation Capability (After) | Verified Outcome |
|---|---|---|
| **Alert Fatigue** — 25+ duplicate monitoring notifications flood L1 operators per outage | **10-Minute Alert Deduplication Key** merges repeated telemetry into enriched GLPI/ITSM incidents | Up to **~92% noise reduction** on alert bursts |
| **Blind Restarts Destroy Evidence** — NOC reboots high-CPU servers during active brute-force intrusions | **Cross-Domain SNOC Correlation + AI Copilot** correlates spikes (`Zabbix`) with intrusions (`Wazuh`) into one `P1` ticket with evidence-grounded triage briefs | Sub-minute cross-signal correlation with evidence preservation |
| **Runaway Auto-Blocking Causes Outages** — Naive SOAR blocks office NAT gateways or Domain Controllers | **Human-in-the-Loop Guardrails & Protected Allowlist** stop dangerous targets, enforce hourly rate caps, attach auto-expiring TTLs, and provide 1-click rollback | **Zero unintended NAT/DC outages** with Supervisor sign-off |
| **Audit Readiness, Escalation & Compliance Gaps** — Unacked tickets, missing shift records, and manual evidence gathering | **Tiered Time-Based Escalation Chains, Ops Drift Watchdog, 5-Point Shift Handover, SHA-256 WORM Archive & 5-Whys Ledger** | Continuous **ISO/IEC 27001 & ISO 9001 CAPA** traceability |
| **Tool Sprawl Across Hardware & Cloud** — Bespoke glue scripts for MikroTik, Cisco, FortiGate, AWS/Azure/GCP, and webhooks | **Universal Connector Hub (`v6.0`) & Remote Collector (`automation/snoc_collector.py`)** with JSONPath mapping and Fernet-encrypted secrets | Zero-code telemetry & containment integration across multi-vendor fleets |

---

## Architecture Overview

```mermaid
flowchart LR
    subgraph Sources["Telemetry & Signal Sources"]
        NOC["NOC Telemetry (Zabbix / Prometheus / SNMP / Syslog)"]
        SOC["SOC Telemetry (Wazuh / Suricata / AWS GuardDuty / Cloudflare WAF)"]
        COL["Remote Site Collector (automation/snoc_collector.py)"]
        SYN["Full-Stack Synthetic Probes (HTTP / TCP / SSL / DNS / K8s)"]
    end

    subgraph Engine["SNOC-Flow Core Engine (FastAPI + Worker)"]
        ING["Universal Ingest & HMAC / Service API Key Guard"]
        DEDUP["10-Min Deduplication & Maintenance Mute"]
        CORR["Cross-Domain NOC+SOC, CMDB Topology & Change Correlator"]
        YAML["Live Editable YAML Playbook & Dry-Run Engine"]
        COP["Advisory AI Triage Copilot (Local / BYO-LLM)"]
        GRD["Human-in-the-Loop Guardrails & Allowlist Shield"]
        ESC["Watchdog SLA & Tiered Escalation Chain (T1 -> T2 -> T3)"]
    end

    subgraph Data["Persistence & Audit"]
        DB["PostgreSQL / SQLite (Alembic Schema + Append-Only Hash Chain)"]
        PROM["Prometheus /metrics & Grafana Telemetry"]
        SSE["Real-Time SSE Event Stream"]
    end

    subgraph Targets["ITSM, Containment & UI"]
        CON["Universal Connector Hub (FortiGate / MikroTik / Cloud / GLPI / Teams)"]
        UI["Bilingual UI (ID / EN, SVG Analytics, Topology, Admin & Wallboard)"]
    end

    NOC --> ING
    SOC --> ING
    COL --> ING
    SYN --> CORR
    ING --> DEDUP
    DEDUP --> CORR
    CORR --> YAML
    CORR --> COP
    YAML --> GRD
    ESC --> CON
    GRD --> DB
    GRD --> CON
    DB --> PROM
    DB --> SSE
    SSE --> UI
```

---

## Visual Walkthrough & Screenshots

All screenshots below are captured directly from a live `1440x900` session of SNOC-Flow running in `DRY_RUN` mode.

### 1. Bilingual Authentication & Role Switcher (`EN` / `ID`)
Users can switch between English and Indonesian cleanly from both the login screen and the command center topbar without page reloads.

![Bilingual Login Screen](docs/screenshots/01-login-bilingual.png)

### 2. Command Center Overview, Real-Time SVG Analytics & CMDB Topology (`EN`)
Executive KPI strip paired with live pure-SVG Incident Analytics (`Alert Compression`, `NOC/SOC/SNOC`, `P1–P3`, `OPEN/RESOLVED`), an interactive **CMDB Asset Topology & Blast Radius Map** (`Gateway -> App -> Database -> Endpoint`), and 9 operational simulator scenarios.

![Overview Command Center EN](docs/screenshots/02-overview-command-center-en.png)

### 3. Instant Live Switching to Bahasa Indonesia (`ID`)
Every navigation tab, KPI card, button, simulator card, table header, modal, drawer label, and notification updates dynamically in Bahasa Indonesia (`localStorage` persisted, strict CSP compliant).

![Overview Command Center ID](docs/screenshots/03-overview-bilingual-id.png)

### 4. SNOC Tickets, GLPI Auto-Enrichment & Advisory AI Triage Copilot Drawer
Unified queue combining NOC, SOC, and correlated SNOC tickets with Runbook auto-assignment, Threat Intel + Owner enrichment, 1-click **Advisory AI Triage Copilot** summaries, `.md` PIR downloads, and guarded containment actions inside the slide-over drawer.

![Tickets and PIR Drawer](docs/screenshots/04-tickets-and-drawer-pir.png)

### 5. Human-in-the-Loop Guardrails & Protected Anti-Outage Allowlist
Pending firewall/WAF/EDR containment requests require explicit Supervisor/Manager approval with hourly rate caps and auto-reverting TTLs. Critical infrastructure (`dc-ad-smg-01`, NAT gateway `103.10.20.1`, tunnel peers) is shielded automatically.

![Guardrails and Protected Allowlist](docs/screenshots/05-guardrails-allowlist.png)

### 6. Live YAML Playbook Editor, Dry-Run Simulator & SHA-256 RCA Ledger
Git-auditable orchestration rules (`workflows/snoc_playbooks.yml`) with live schema-validated YAML editing (Manager only), instant sample-alert dry-run simulation, and an immutable hash-chained 5-Whys RCA Decision Ledger.

![YAML Playbooks and RCA Ledger](docs/screenshots/06-playbooks-yaml-ledger.png)

### 7. Full-Stack Synthetic Monitoring, DevSecOps Vulnerabilities & CAPA (`v4.0`)
Tracks HTTP/API, PostgreSQL TCP, SSL expiry, DNS, ICMP, and Kubernetes targets alongside Trivy/Wazuh/Checkov vulnerability SLAs and ISO 9001 Corrective & Preventive Actions.

![Full-Stack Monitors and Vulnerability SLA](docs/screenshots/07-fullstack-monitors-vuln-capa.png)

### 8. ITIL Change Correlation, Shadow IT Discovery & Scoped API Keys (`v5.0`)
Automatically links post-deployment incidents back to CI/CD commits with rollback instructions, flags telemetry from unmanaged Shadow IT hosts for one-click CMDB onboarding, and manages least-privilege machine API keys + WORM `.jsonl` exports.

![Enterprise Change Shadow IT and API Keys](docs/screenshots/08-enterprise-change-shadow-apikeys.png)

### 9. Universal Connector Hub & Multi-Cloud / Network Telemetry (`v6.0`)
Pre-wired and extensible connectors for MikroTik RouterOS REST, Cisco/Syslog/SNMP, Cloudflare WAF, AWS GuardDuty, Azure, GCP, Telegram, and arbitrary JSONPath webhooks with Fernet-encrypted credentials and live connection testing.

![Universal Connector Hub v6.0](docs/screenshots/09-connectors-cloud-hub.png)

### 10. Users, Time-Based Escalation Policies & Enterprise OIDC SSO (`v7.0`)
Manage tiered escalation thresholds (`Tier 1 L2 -> Tier 2 Supervisor -> Tier 3 Manager`), provision/disable RBAC user accounts, monitor/revoke active refresh sessions, and inspect OIDC SSO group-to-role mappings.

![Users Escalation Policies and OIDC SSO v7.0](docs/screenshots/11-admin-users-escalation-sso.png)

### 11. SOC Maturity, MITRE ATT&CK Matrix, Threat Hunting & Monthly Report (`v8.0`)
Track monthly executive SOC KPIs (`Alerts`, `Noise Cut`, `TP/FP`, `FP Rate`, `MTTA/MTTR`), validate 5 attack hypotheses via Purple-Team Detection Tests, inspect MITRE ATT&CK technique hits, search raw/suppressed alerts by IOC, detect public web/DNS defacement drift, and manage escalation call-trees & security tuning requests.

![SOC Maturity MITRE Hunting and Monthly Report v8.0](docs/screenshots/12-soc-maturity-mitre-hunting.png)

### 12. 24/7 Wallboard TV Dark Mode
High-contrast dark-mode layout designed for continuous NOC/SOC large-screen operations displays (`Wallboard TV`, press `Esc` to exit).

![24/7 Wallboard TV Dark Mode](docs/screenshots/10-wallboard-dark-mode.png)

---

## Core Feature Matrix (`v1.0` to `v8.0`)

- **v1.0–v2.0 SNOC Core & Guardrails**: Multi-site RBAC (`L1_OPERATOR`, `SUPERVISOR`, `MANAGER`), 10-minute alert deduplication, cross-domain NOC+SOC correlation, protected NAT/DC allowlist, TTL-bounded containment approvals, 1-click rollback, Dead Letter Queue (DLQ), SLA/OLA escalation, Ops Drift & Silent Agent Watchdog, and 5-point Shift Handovers.
- **v3.0 AIOps & Hardening**: Declarative YAML playbook engine (`workflows/snoc_playbooks.yml`), maintenance mute windows, Threat Intel + NOC diagnostics enrichment, SHA-256 hash-chained Append-Only RCA Decision Ledger, Redis distributed locking (`backend/distributed.py`), Alembic migrations (`migrations/`), Prometheus `/metrics`, and Docker/Nginx TLS configs.
- **v4.0 Full-Stack & ISO Governance**: Synthetic App/DB/SSL/K8s probing, Trivy/Wazuh/Checkov CVE remediation SLA management with Manager-only risk acceptance, ISO 9001 CAPA tracker, 24/7 shift roster, and real-time Server-Sent Events (`GET /api/v1/events/stream`).
- **v5.0 Enterprise ITIL & Immutability**: Change-aware incident correlation, unmanaged Shadow IT discovery, scoped non-interactive Service API Keys (`snoc_sk_...`), optional TOTP MFA, automated Markdown PIR downloads, and WORM `.jsonl` audit exports.
- **v6.0–v6.1 Universal Connector Hub & Bilingual UI**: Bi-directional adapter framework (`GENERIC_WEBHOOK`, `MIKROTIK_REST`, `CISCO`, `FORTIGATE`, `CLOUDFLARE_WAF`, `AWS_CLOUD`, `AZURE_CLOUD`, `GCP_CLOUD`, `TELEGRAM`) with JSONPath extraction, Fernet secret vault, lightweight edge collector (`automation/snoc_collector.py`), and complete `ID | EN` live UI translation (`frontend/js/i18n.js`).
- **v7.0 Analytics, Topology, Copilot & Governance**:
  - **Real-Time Pure-SVG Analytics & CMDB Blast-Radius Topology**: Live `GET /api/v1/analytics/overview` and `GET /api/v1/ops/topology` interactive node map (`Gateway -> App -> Database -> Endpoint`) rendered via strict CSP-safe SVG.
  - **Live YAML Playbook Editor & Dry-Run Engine**: Manager-only schema-validated save (`PUT /api/v1/workflows`) with audit logging + Supervisor/Manager dry-run testing (`POST /api/v1/workflows/dry-run`).
  - **Advisory AI Triage Copilot**: Evidence-grounded triage synthesis (`POST /api/v1/tickets/{id}/copilot-triage`) combining alerts, Change Log, Threat Intel, and 5-Whys Ledger (offline deterministic synthesizer by default + optional BYO-LLM; strictly advisory).
  - **Tiered Escalation Chains & User/Session/OIDC Admin**: Configurable `EscalationPolicy` thresholds (`Tier 1 -> Tier 2 -> Tier 3`), Manager session inspection & forced token revocation (`/api/v1/auth/sessions`, `/revoke-sessions`), fail-closed OIDC token exchange (`/api/v1/auth/oidc/exchange`), and ready-to-import Prometheus/Grafana configs (`deploy/monitoring/`).
- **v7.1 Security Hardening, Multi-Channel & Self-Service Governance**:
  - **Asymmetric OIDC JWKS Verification (`RS256` / `ES256`)**: Validates production OIDC `id_token` signatures via `SNOC_OIDC_JWKS_URL` (`jwt.PyJWKClient`), failing closed (`503`) if `SNOC_OIDC_JWKS_URL` is unconfigured in `SNOC_APP_ENV=production`.
  - **TCP / SSL / DNS / ICMP Probe Anti-SSRF Guard**: Enforces `validate_outbound_host()` on synthetic monitor targets against private/link-local/metadata IP ranges while dynamically allowlisting registered site CMDB assets and `SNOC_ALLOWED_CONNECTOR_HOSTS`.
  - **PostgreSQL WORM Triggers & Legacy SQLite Compatibility**: Alembic revision `20261218_0007` installs PostgreSQL `BEFORE UPDATE OR DELETE` immutability triggers on `audit_logs` and `decision_ledger_entries`, alongside safe additive `escalation_level` fallback for legacy SQLite files.
  - **Multi-Channel LIVE Fan-Out (Teams/Slack + Telegram + Email SMTP)**: `ChatOpsNotifierAdapter.notify()` fans out `LIVE` alerts across Teams/Slack webhooks, Telegram Bot API, and STARTTLS/SSL SMTP (`EmailSmtpNotifierAdapter`) with per-channel delivery logging and isolated `PARTIAL_DLQ` / `FAILED_TO_DLQ` Dead Letter Queue recording.
  - **Self-Service TOTP MFA (`2FA`) Sidebar Modal**: Authenticated users can generate `otpauth://` provisioning URIs, verify codes to enable 2FA, or disable 2FA directly from the sidebar (`#mfa-modal-open-btn`).
  - **Formula-Safe CSV Exports & Zero-CLS Layout**: Site-scoped `/api/v1/export/tickets.csv`, `/api/v1/export/assets.csv`, and `/api/v1/export/vulnerabilities.csv` endpoints with spreadsheet formula neutralization (`=`, `+`, `-`, `@`, tab, CR), plus `min-height: 224px` container reservations keeping authenticated cold-load CLS at `0.02669` desktop and `0.00074` mobile.
- **v7.2 Production Readiness, Live Network Collector & Multi-Worker Ops**:
  - **Real UDP Syslog Collector Daemon (`automation/snoc_collector.py`)**: Added `--listen-udp <host:port>`, `--interval`, `--ca-bundle`, graceful `SIGTERM`/`SIGINT` loop, and bounded `CollectorRetryBuffer` across transient uplink outages alongside active LAN TCP probing.
  - **Watchdog Auto-Probing & Real DLQ Re-Dispatch**: `backend/worker.py` / `run_watchdog_cycle()` automatically schedule `run_synthetic_probes()` in `LIVE` mode (`SNOC_WATCHDOG_RUN_PROBES=true`), while `replay_dlq_event()` executes genuine adapter re-dispatch (GLPI, FortiGate/MikroTik/Cloudflare, SMTP, ChatOps) and preserves `PENDING` (`HTTP 502`) on upstream failure.
  - **Redis Pub/Sub SSE Bridge & Deep `/api/v1/ready` Probe**: `EventHub` bridges live SSE events across multi-worker API processes and the standalone watchdog via Redis Pub/Sub (`snoc:sse:events`), paired with `/api/v1/ready` verifying live PostgreSQL/SQLite & Redis connectivity.
  - **Synchronized Production Manifests & Lockfile**: Updated `docker-compose.prod.yml` (removed unused RabbitMQ, forwarded all `v5.0`–`v7.2` env vars, persisted workflows volume), `deploy/nginx/snoc-flow.conf` (SSE `proxy_buffering off` + full `/api/v1/ingest/` rate-limiting), `deploy/k8s/` (tag `8.0.0`, writable workflows volume, SMTP egress NetworkPolicy), strict production CLI checks (`check-config --strict-prod` / `check-readiness`), and deterministic `requirements.lock`.
- **v8.0 Full SOC Maturity (CYREBRO, Barracuda SOC Runbook & SOC Analyst JD Alignment)**:
  - **MITRE ATT&CK Auto-Mapping & Coverage Matrix**: Automatically maps incoming alerts/tickets (`rule_id` + text heuristic) to MITRE tactics/techniques (`T1566`, `T1190`, `T1486`, `T1110`, `T1491`, `T1098`, `T1068`, `T1562`, `T1595`, `T1498`, `T1499`) with live coverage grid (`GET /api/v1/soc/mitre-matrix`).
  - **Analyst Triage Disposition (`TP`/`BP`/`FP`) & SIEM Rule Tuning**: Explicit `PATCH /api/v1/tickets/{id}/triage` with `tuning_note`, SSRF-validated `war_room_url`, and automated False Positive Rate analytics (`GET /api/v1/soc/rule-tuning`) flagging rules `>= 30%` FP.
  - **Threat Hunting, Purple-Team Detection Test & 3 New Playbooks**: Raw/deduped/suppressed alert IOC search (`GET /api/v1/soc/hunt/alerts`), zero-mutation detection validation (`POST /api/v1/soc/detection-test` — 5/5 PASS), and declarative playbooks for Phishing (`wf-soc-phishing-email`), Malware/Ransomware (`wf-soc-malware-ransomware`), and OWASP Web Exploits (`wf-soc-owasp-web-exploit`).
  - **Public-Facing Asset & Web Defacement Monitor**: Tracks HTML body SHA-256, CSP/HSTS/XFO/XCTO headers, and DNS record drift (`/api/v1/soc/public-assets`), plus Supervisor/Manager baseline acceptance & Case 10 simulator.
  - **Monthly Executive SOC Report, Call-Tree & Service Request Queue**: Generates JSON & downloadable `.md` monthly SOC reports (`GET /api/v1/soc/reports/monthly`), ordered High-Risk Escalation Call-Tree CRUD (`/api/v1/soc/call-tree`), Barracuda-SLA tuning/rule-creation request queue (`/api/v1/soc/service-requests`), and proactive ChatOps notices on Maintenance Window creation.

---

## Quick Start (Local Demo / Development)

### Prerequisites
- Python **3.11+**
- Git

### 1. Clone & Configure Environment
```powershell
git clone https://github.com/eka0789/snoc-automation-suite.git
cd snoc-automation-suite
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
Copy-Item .env.example .env
```

*(On Linux/macOS, activate with `source .venv/bin/activate` and copy with `cp .env.example .env`. Replace `SNOC_JWT_SECRET` and `SNOC_WEBHOOK_HMAC_SECRET` placeholders in `.env` before running.)*

### 2. Run Migrations & Launch Live Command Center

**Windows PowerShell:**
```powershell
.\run_demo.ps1
```
**Manual Startup (Cross-Platform):**
```bash
python -m alembic upgrade head
uvicorn backend.main:app --host 127.0.0.1 --port 8000
```

Open **`http://127.0.0.1:8000`** in your browser. Use the `ID | EN` toggle in the header to switch languages at any time.

### Isolated Local Demo Accounts (`APP_ENV=development` Only)
When `SNOC_SEED_DEMO_DATA=true` in development mode, the application seeds isolated non-production demo accounts (all automatically disabled when `SNOC_APP_ENV=production`):

| Role | Site Scope | Email | Local Demo Password |
|---|---|---|---|
| **L1 Operator (Semarang)** | `SEMARANG` | `l1.operator@transcosmos.local` | `SnocDemo!2026` |
| **L1 Operator (HQ Jakarta)** | `HQ_JAKARTA` | `hq.operator@transcosmos.local` | `SnocDemo!2026` |
| **SNOC Supervisor** | `SEMARANG` | `supervisor@transcosmos.local` | `SnocDemo!2026` |
| **IT Ops & Security Manager** | `ALL` | `manager@transcosmos.local` | `SnocDemo!2026` |

*(For production deployments, set `SNOC_APP_ENV=production`, `SNOC_SEED_DEMO_DATA=false`, configure cryptographic secrets, and bootstrap your initial administrator with `python -m backend.cli create-admin`.)*

---

## Enterprise Production Deployment

SNOC-Flow ships ready-to-adapt deployment manifests, observability packs, and edge collectors:

- **Docker Compose (Production & Lab)**:
  ```bash
  cp .env.example .env   # Configure SNOC_APP_ENV=production, SNOC_DB_URL, SNOC_JWT_SECRET, etc.
  docker compose -f docker-compose.prod.yml up -d --build
  ```
  *(Use `docker compose -f automation/docker-compose.lab.yml up -d` for local multi-container lab simulation.)*
- **Nginx Reverse Proxy (`deploy/nginx/snoc-flow.conf`)**: TLS termination, HSTS, `X-Content-Type-Options: nosniff`, strict CSP, `Referrer-Policy`, and internal access restrictions for `/metrics` and `/api/docs`.
- **Observability (`deploy/monitoring/`)**:
  - `deploy/monitoring/prometheus-alerts.yml`: Scrape job + alerting rules covering synthetic monitor failures, DLQ backlogs, high open ticket counts, critical/high CVEs, overdue CAPAs, and unmanaged Shadow IT.
  - `deploy/monitoring/grafana-snoc-dashboard.json`: Ready-to-import Grafana dashboard mapped to all 11 `/metrics` gauges.
- **Kubernetes, Terraform & Ansible**:
  - Kubernetes manifests: `deploy/k8s/deployment.yaml`, `deploy/k8s/hpa-pdb.yaml`, `deploy/k8s/networkpolicy.yaml`
  - Terraform provisioning: `deploy/terraform/` (`main.tf`, `variables.tf`, `outputs.tf`)
  - Ansible CIS/agent drift playbook: `automation/ansible/snoc_hardening_and_drift.yml`
- **Remote Site Syslog/SNMP Collector (`automation/snoc_collector.py`)**:
  ```bash
  python automation/snoc_collector.py --dry-run --once --site SEMARANG
  ```

---

## Security Architecture (OWASP Top 10 Baseline)

1. **Session & Auth Hardening**: `bcrypt` password hashing, signed `HttpOnly` + `SameSite` session cookies (`Secure` enforced in production), refresh token rotation with reuse detection, active session inspection/forced revocation, login rate limiting, self-service RFC 6238 TOTP MFA, and fail-closed `RS256`/`ES256` JWKS OIDC SSO.
2. **Server-Side RBAC & Anti-IDOR**: Every endpoint and CSV export enforces role permissions (`L1_OPERATOR`, `SUPERVISOR`, `MANAGER`) and strict tenant/site scoping (`SEMARANG` vs `HQ_JAKARTA` vs `ALL`) purely from verified server session claims.
3. **Anti-SSRF & Allowlist Validation**: All outbound webhooks, ITSM tools, SMTP relays, firewall/cloud connectors, synthetic probes (`HTTP`, `TCP`, `SSL`, `DNS`, `ICMP_PING`), and BYO-LLM endpoints validate against private/link-local/metadata IP blocks unless explicitly permitted via CMDB assets or `SNOC_ALLOWED_CONNECTOR_HOSTS`.
4. **CSRF & Anti-Replay Webhook Security**: Double-submit `X-CSRF-Token` validation on state-changing browser calls; HMAC-SHA256 signatures + timestamp skew enforcement (or scoped Service API Keys) on external ingestors.
5. **Cryptographic Secret Storage & WORM Audit Integrity**: Connector credentials are encrypted at rest with Fernet (`SNOC_CONNECTOR_ENC_KEY`); every critical action writes to an append-only audit log and 5-Whys ledger chained via SHA-256 (`entry_hash`), protected by PostgreSQL/SQLite `BEFORE UPDATE OR DELETE` immutability triggers, and exportable as signed WORM `.jsonl` archives.

---

## Verification & Quality Checks

The repository includes an automated 55-test integration/security/UI suite, Alembic migration round-trip validation, CLI backup/restore checks, load testing, and a CI pipeline (`.github/workflows/ci.yml`) running both SQLite and **PostgreSQL 16 + Redis 7**:

```bash
# 1. Run full 55-test backend, security, v8.0 & i18n suite
python -m unittest discover -s tests -v

# 2. Verify Alembic up/down migrations round-trip (0001 -> 20261219_0008)
python -m alembic downgrade base && python -m alembic upgrade head

# 3. Validate frontend JavaScript syntax (Node.js)
node --check frontend/js/i18n.js
node --check frontend/js/app.js

# 4. Run CLI strict production config audit, backup/restore verification & burst load benchmark
python -m backend.cli check-config --strict-prod
python automation/backup_and_restore_verify.py --verify
python automation/load_test_burst.py
```

---

## Repository Structure

```text
snoc-automation-suite/
├── .github/workflows/ci.yml        # CI security gate + PostgreSQL 16 & Redis 7 integration job
├── automation/
│   ├── ansible/                    # Hardening & drift playbooks (snoc_hardening_and_drift.yml)
│   ├── backup_and_restore_verify.py# DB backup/restore & audit chain verification
│   ├── cli_demo_runner.py          # Non-interactive E2E CLI simulation runner
│   ├── load_test_burst.py          # Async alert burst throughput benchmark
│   ├── snoc_collector.py           # Lightweight remote-site Syslog / SNMP collector
│   └── wazuh_glpi_connector.py     # Standalone Wazuh -> GLPI bridge utility
├── backend/
│   ├── main.py                     # FastAPI v8.0 entrypoint, security headers, /metrics, /ready, SSE
│   ├── config.py                   # Pydantic Settings & fail-fast validation
│   ├── models.py                   # SQLAlchemy ORM models (+ EscalationPolicy & v7 fields)
│   ├── schemas.py                  # Strict Pydantic v2 validators (extra='forbid')
│   ├── security.py                 # JWT, bcrypt, CSRF, TOTP MFA, Fernet vault, anti-SSRF
│   ├── seed.py                     # Idempotent multi-site baseline seeding
│   ├── cli.py                      # Admin bootstrap, watchdog CLI, WORM export & readiness
│   ├── adapters/                   # External connector & enrichment adapters
│   ├── repositories/               # Parameterized ORM repository (snoc_repo.py)
│   ├── routers/                    # Modular FastAPI routers (auth, snoc, ops, connectors, v7)
│   └── services/                   # Business logic (engine, workflows, copilot, analytics, auth)
├── deploy/
│   ├── k8s/                        # Kubernetes Deployment, HPA/PDB & NetworkPolicy
│   ├── monitoring/                 # Prometheus alerts YAML & Grafana telemetry dashboard JSON
│   ├── nginx/snoc-flow.conf        # Hardened TLS reverse-proxy config
│   └── terraform/                  # Baseline Terraform infrastructure modules
├── docs/
│   ├── PRODUCTION_DEPLOYMENT_AND_INTEGRATION_GUIDE.md # Complete Linux/Docker/Device/Monitoring runbook
│   └── screenshots/                # Verified 1440x900 bilingual & v7.1 UI showcase screenshots
├── frontend/
│   ├── index.html                  # CSP-safe Command Center UI shell & zero-CLS boot loader
│   ├── css/styles.css              # Light, dark wallboard & mobile-responsive styling
│   └── js/
│       ├── i18n.js                 # ID/EN bilingual dictionary & live DOM translator
│       └── app.js                  # Dashboard state, pure-SVG charts/topology, SSE & controls
├── migrations/                     # Alembic schema versions (0001 -> 20261219_0008)
├── tests/test_snoc_suite.py        # 55 automated integration, RBAC, security & UI tests
├── workflows/snoc_playbooks.yml    # Git-auditable & UI-editable SOAR/NOC rules
├── requirements.lock               # Deterministically pinned runtime dependencies
├── requirements.txt
├── docker-compose.prod.yml
├── Dockerfile
├── run_demo.ps1
└── README.md
```

---

## Disclaimer

SNOC-Flow defaults to `SNOC_EXECUTION_MODE=DRY_RUN` in development so simulations, connector tests, YAML dry-runs, and advisory triage can be evaluated safely without modifying live network devices. Always validate `SNOC_ALLOWED_CONNECTOR_HOSTS`, TLS certificates, backup schedules, and human approval policies before enabling `LIVE` execution in production.
