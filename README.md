# SNOC-Flow Automation Suite

**Unified Network Operations Center (NOC), Security Operations Center (SOC), ITIL Governance & Multi-Cloud Orchestration Platform**

`SNOC-Flow` transforms fragmented, manual multi-site IT operations into an automated, audit-ready **24/7 Security & Network Operations Center (SNOC)**. Engineered for enterprise BPO and managed service environments, it merges telemetry ingestion, 10-minute alert deduplication, cross-domain NOC+SOC correlation, human-in-the-loop containment guardrails, declarative YAML playbooks, full-stack synthetic monitoring, DevSecOps vulnerability SLA tracking, ITIL change correlation, and a Universal Connector Hub into one production-hardened FastAPI + PostgreSQL + Vanilla JS command center — now featuring instant **Bilingual Indonesian (`ID`) & English (`EN`)** switching.

---

## Executive Summary & Operational Value

| Operational Challenge (Before) | SNOC-Flow Automation Capability (After) | Verified Outcome |
|---|---|---|
| **Alert Fatigue** — 25+ duplicate monitoring notifications flood L1 operators per outage | **10-Minute Alert Deduplication Key** merges repeated telemetry into enriched GLPI/ITSM incidents | Up to **~92% noise reduction** on alert bursts |
| **Blind Restarts Destroy Evidence** — NOC reboots high-CPU servers during active brute-force intrusions | **Cross-Domain SNOC Correlation** correlates infrastructure spikes (`Zabbix`) with intrusion events (`Wazuh`) into one `P1` correlated ticket | Sub-minute cross-signal correlation with evidence preservation |
| **Runaway Auto-Blocking Causes Outages** — Naive SOAR blocks office NAT gateways or Domain Controllers | **Human-in-the-Loop Guardrails & Protected Allowlist** block dangerous actions, enforce hourly caps, attach auto-expiring TTLs, and provide 1-click rollback | **Zero unintended NAT/DC outages** with Supervisor sign-off |
| **Audit Readiness & Compliance Gaps** — Missing shift records, silent agents, and manual evidence gathering | **Ops Drift Watchdog, Structured 5-Point Shift Handover, SHA-256 WORM Audit Archive & 5-Whys Decision Ledger** | Continuous **ISO/IEC 27001 & ISO 9001 CAPA** traceability |
| **Tool Sprawl Across Hardware & Cloud** — Bespoke glue scripts for MikroTik, Cisco, FortiGate, AWS/Azure/GCP, and webhooks | **Universal Connector Hub (`v6.0`) & Remote Collector (`snoc_collector.py`)** with JSONPath mapping and Fernet-encrypted secrets | Zero-code telemetry & containment integration across multi-vendor fleets |

---

## Architecture Overview

```mermaid
flowchart LR
    subgraph Sources["Telemetry & Signal Sources"]
        NOC["NOC Telemetry (Zabbix / Prometheus / SNMP / Syslog)"]
        SOC["SOC Telemetry (Wazuh / Suricata / AWS GuardDuty / Cloudflare WAF)"]
        COL["Remote Site Collector (collector/snoc_collector.py)"]
        SYN["Full-Stack Synthetic Probes (HTTP / TCP / SSL / DNS / K8s)"]
    end

    subgraph Engine["SNOC-Flow Core Engine (FastAPI + Worker)"]
        ING["Universal Ingest & HMAC/Replay Guard"]
        DEDUP["10-Min Deduplication & Maintenance Mute"]
        CORR["Cross-Domain NOC+SOC & Change-Aware Correlator"]
        YAML["Declarative YAML Playbook & Enrichment Engine"]
        GRD["Human-in-the-Loop Guardrails & Allowlist Shield"]
        DLQ["Retry Queue & Dead Letter Queue (DLQ)"]
    end

    subgraph Data["Persistence & Audit"]
        DB["PostgreSQL / SQLite (Alembic Schema + Append-Only Hash Chain)"]
        SSE["Real-Time SSE Event Stream"]
    end

    subgraph Targets["ITSM, Containment & UI"]
        CON["Universal Connector Hub (FortiGate / MikroTik / Cisco / Cloud / GLPI / Teams)"]
        UI["Bilingual Command Center UI (ID / EN + 24/7 Wallboard Mode)"]
    end

    NOC --> ING
    SOC --> ING
    COL --> ING
    SYN --> CORR
    ING --> DEDUP
    DEDUP --> CORR
    CORR --> YAML
    YAML --> GRD
    YAML --> DLQ
    CORR --> DB
    GRD --> DB
    GRD --> CON
    DLQ --> CON
    DB --> SSE
    SSE --> UI
```

---

## Visual Walkthrough & Screenshots

All screenshots below are captured directly from a live `1440×900` session of SNOC-Flow running in `DRY_RUN` mode.

### 1. Bilingual Authentication & Role Switcher (`EN` / `ID`)
Users can switch between English and Indonesian cleanly from both the login screen and the command center topbar without page reloads.

![Bilingual Login Screen](docs/screenshots/01-login-bilingual.png)

### 2. Command Center Overview & 9-Case Operational Simulator (`EN`)
Executive KPI strip displaying real-time Alert Noise Reduction, Active P1/P2 & SNOC Incidents, Guardrail Queue, ISO 27001 Readiness, MTTA/MTTR, Client SLA Compliance, Synthetic Monitors, and CVE/CAPA counts alongside interactive stakeholder simulations.

![Overview Command Center EN](docs/screenshots/02-overview-command-center-en.png)

### 3. Instant Live Switching to Bahasa Indonesia (`ID`)
Every navigation tab, KPI card, button, simulator description, table header, modal, and toast notification updates dynamically in Bahasa Indonesia (`localStorage` persisted, strict CSP compliant).

![Overview Command Center ID](docs/screenshots/03-overview-bilingual-id.png)

### 4. SNOC Tickets, GLPI Auto-Enrichment & Interactive PIR Drawer
Unified queue combining NOC, SOC, and correlated SNOC tickets with Runbook auto-assignment, Threat Intel + Asset Owner enrichment, markdown Post-Incident Report (`.md` PIR) downloads, and guarded containment submission directly from the slide-over drawer.

![Tickets and PIR Drawer](docs/screenshots/04-tickets-and-drawer-pir.png)

### 5. Human-in-the-Loop Guardrails & Protected Anti-Outage Allowlist
Pending firewall/WAF/EDR containment requests require explicit Supervisor/Manager approval with hourly rate caps and auto-reverting TTLs. Critical infrastructure (`dc-ad-smg-01`, NAT gateway `103.10.20.1`, tunnel peers) is shielded automatically.

![Guardrails and Protected Allowlist](docs/screenshots/05-guardrails-allowlist.png)

### 6. Declarative YAML Playbooks & SHA-256 RCA Decision Ledger
Git-auditable orchestration workflows (`workflows/snoc_playbooks.yml`) paired with an immutable, hash-chained 5-Whys Root Cause Analysis ledger with one-click SHA-256 chain verification.

![YAML Playbooks and RCA Ledger](docs/screenshots/06-playbooks-yaml-ledger.png)

### 7. Full-Stack Synthetic Monitoring, DevSecOps Vulnerabilities & CAPA (`v4.0`)
Tracks HTTP/API, PostgreSQL TCP, SSL expiry, DNS, ICMP, and Kubernetes targets alongside Trivy/Wazuh/Checkov vulnerability SLAs and ISO 9001 Corrective & Preventive Actions.

![Full-Stack Monitors and Vulnerability SLA](docs/screenshots/07-fullstack-monitors-vuln-capa.png)

### 8. ITIL Change Correlation, Shadow IT Discovery & Scoped API Keys (`v5.0`)
Automatically links post-deployment incidents back to CI/CD commits with rollback instructions, flags telemetry from unmanaged Shadow IT hosts for one-click CMDB onboarding, and manages least-privilege machine API keys + WORM `.jsonl` exports.

![Enterprise Change Shadow IT and API Keys](docs/screenshots/08-enterprise-change-shadow-apikeys.png)

### 9. Universal Connector Hub & Multi-Cloud / Network Telemetry (`v6.0`)
Pre-wired and custom extensible connectors for MikroTik RouterOS REST, Cisco/Syslog/SNMP, Cloudflare WAF, AWS GuardDuty, Azure, GCP, Telegram, and arbitrary JSONPath webhooks with Fernet-encrypted credentials and live connection testing.

![Universal Connector Hub v6.0](docs/screenshots/09-connectors-cloud-hub.png)

### 10. 24/7 Wallboard TV Dark Mode
High-contrast dark-mode layout designed for continuous NOC/SOC large-screen operations displays (`Wallboard TV`, press `Esc` to exit).

![24/7 Wallboard TV Dark Mode](docs/screenshots/10-wallboard-dark-mode.png)

---

## Core Feature Matrix

- **v1.0–v2.0 SNOC Core & Guardrails**: Multi-site RBAC (`L1_OPERATOR`, `SUPERVISOR`, `MANAGER`), 10-minute alert deduplication, cross-domain NOC+SOC correlation, protected NAT/DC allowlist, TTL-bounded containment approvals, 1-click rollback, Dead Letter Queue (DLQ), SLA/OLA escalation, Ops Drift & Silent Agent Watchdog, and structured 5-point Shift Handovers.
- **v3.0 AIOps & Production Hardening**: Declarative YAML playbook engine (`workflows/snoc_playbooks.yml`), maintenance mute windows, read-only Threat Intel + NOC diagnostics enrichment, SHA-256 hash-chained Append-Only RCA Decision Ledger, Redis distributed lock support, Alembic migrations, Prometheus `/metrics`, and Docker/Nginx TLS deployment stack.
- **v4.0 Full-Stack & ISO Governance**: Synthetic App/DB/SSL/K8s probing, Trivy/Wazuh/Checkov CVE remediation SLA management with Manager-only risk acceptance, ISO 9001 CAPA tracker, 24/7 shift roster, and real-time Server-Sent Events (SSE) updates.
- **v5.0 Enterprise ITIL & Immutability**: Change-aware incident correlation, unmanaged Shadow IT discovery, scoped non-interactive Service API Keys (`snoc_sk_...`), optional TOTP Multi-Factor Authentication (MFA), automated Markdown Post-Incident Report (`.md` PIR) generation, and WORM `.jsonl` audit log exports with manifest checksums.
- **v6.0 Universal Connector Hub & Remote Collector**: Bi-directional adapter framework (`GENERIC_WEBHOOK`, `MIKROTIK_REST`, `CISCO_IOS_XE`, `FORTIGATE_REST`, `CLOUDFLARE_WAF`, `AWS_CLOUD`, `AZURE_SENTINEL`, `GCP_SCC`, `TELEGRAM_BOT`) with configurable JSONPath extraction, anti-SSRF host/CIDR enforcement, Fernet secret storage, and lightweight Syslog/SNMP/trap shipper (`collector/snoc_collector.py`).
- **v6.1 Bilingual Command Center (`ID` / `EN`)**: Complete 190+ key dictionary (`frontend/js/i18n.js`) synchronized across login, navigation, simulator cards, tables, modals, drawers, and dynamic notifications with strict CSP compliance (zero inline scripts).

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

*(On Linux/macOS, activate with `source .venv/bin/activate` and copy with `cp .env.example .env`.)*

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
When `SEED_DEMO_DATA=true` in development mode, the application seeds isolated non-production demo accounts (all automatically disabled when `APP_ENV=production`):

| Role | Site Scope | Email | Local Demo Password |
|---|---|---|---|
| **L1 Operator** | `SEMARANG` | `operator@transcosmos.local` | `SnocDemo!2026` |
| **SNOC Supervisor** | `SEMARANG` | `supervisor@transcosmos.local` | `SnocDemo!2026` |
| **IT Ops & Security Manager** | `ALL` | `manager@transcosmos.local` | `SnocDemo!2026` |

*(For production deployments, set `APP_ENV=production`, `SEED_DEMO_DATA=false`, configure `SESSION_SECRET_KEY`, and bootstrap your initial administrator with `python -m backend.cli create-admin`.)*

---

## Enterprise Production Deployment

SNOC-Flow ships ready-to-adapt infrastructure-as-code templates alongside container & TLS reverse-proxy configurations:

- **Docker Compose + PostgreSQL + Redis + Nginx TLS**:
  ```bash
  cp .env.example .env   # Configure APP_ENV=production, POSTGRES_*, SESSION_SECRET_KEY, SNOC_CONNECTOR_KEY
  docker compose up -d --build
  ```
  - `deploy/nginx/nginx.conf`: Enforces TLS termination, HSTS, `X-Content-Type-Options: nosniff`, strict CSP, `Referrer-Policy`, and internal protection for `/metrics` and `/api/docs`.
  - `deploy/backup/backup_postgres.sh` & `verify_backup.py`: Automated PostgreSQL backup and integrity verification scripts.
- **Kubernetes Manifests (`deploy/k8s/`)**: Namespace, hardened ConfigMap, Deployment (`snoc-api`, `snoc-worker`), Service, and NetworkPolicy.
- **Terraform & Ansible (`deploy/terraform/`, `deploy/ansible/`)**: Automated baseline provisioning and host SSH/agent compliance playbooks.
- **Remote Site Syslog/SNMP Collector (`collector/snoc_collector.py`)**:
  ```bash
  python collector/snoc_collector.py \
    --target-url https://snoc.example.com/api/v1/ingest/universal/syslog_snmp \
    --api-key snoc_sk_your_scoped_key \
    --site-code SEMARANG \
    --syslog-port 5514
  ```

---

## Security Architecture (OWASP Top 10 Baseline)

1. **Session & Auth Hardening**: PBKDF2-SHA256 / bcrypt password hashing, signed `HttpOnly` + `SameSite` session cookies (`Secure` enforced in production), token refresh rotation, account lockout after failed attempts, and optional RFC 6238 TOTP MFA.
2. **Server-Side RBAC & Anti-IDOR**: Every endpoint enforces role permissions (`L1_OPERATOR`, `SUPERVISOR`, `MANAGER`) and strict tenant/site scoping (`SEMARANG` vs `HQ_JAKARTA` vs `ALL`) purely from verified server session claims.
3. **Anti-SSRF & Allowlist Validation**: All outbound webhook, ITSM, firewall, and Universal Connector URLs validate against private/link-local IP blocks unless explicitly whitelisted in `ALLOWED_CONNECTOR_HOSTS`.
4. **CSRF & Anti-Replay Webhook Security**: Double-submit `X-CSRF-Token` validation on state-changing browser calls; HMAC-SHA256 signature + nonce/timestamp replay window validation on external webhook ingestors.
5. **Cryptographic Secret Storage & Audit Integrity**: Connector credentials are encrypted at rest with Fernet (`SNOC_CONNECTOR_KEY`); every critical action is written to an append-only ledger chained via SHA-256 (`entry_hash`) and verifiable offline via WORM `.jsonl` archives.

---

## Verification & Quality Checks

The project is validated against an automated test suite, database migration round-trips, backup checks, and syntax validation:

```bash
# 1. Run full 35-test backend, security & i18n suite
python -m unittest discover -s tests -v

# 2. Verify Alembic up/down migrations round-trip
python -m alembic downgrade base && python -m alembic upgrade head

# 3. Validate frontend JavaScript syntax (Node.js)
node --check frontend/js/i18n.js
node --check frontend/js/app.js

# 4. Run end-to-end production-readiness & backup verification
python -m backend.cli check-readiness
python verify_backup.py
```

---

## Repository Structure

```text
snoc-automation-suite/
├── alembic/                    # Database migrations (v1.0 -> v6.0 schema)
├── backend/
│   ├── main.py                 # FastAPI entrypoint, security headers, SSE, static mount
│   ├── config.py               # Environment config & fail-fast production validators
│   ├── models.py               # SQLAlchemy ORM models (Tickets, Guardrails, Ledger, Connectors)
│   ├── schemas.py              # Strict Pydantic v2 request/response validators
│   ├── security.py             # Cookies, CSRF, RBAC, MFA, Fernet vault, SSRF guard
│   ├── snoc_engine.py          # Deduplication, correlation, watchdog, PIR & audit chain
│   ├── connectors.py           # Universal Connector Hub adapters (MikroTik/Cloud/Webhook)
│   ├── playbooks.py            # Declarative YAML rule evaluation & enrichment engine
│   ├── worker.py               # Distributed background loop (SLA, TTL rollback, probes)
│   ├── cli.py                  # Bootstrap admin, backup, WORM export & readiness CLI
│   └── routers/                # Modular FastAPI route handlers (auth, ops, connectors, etc.)
├── collector/
│   └── snoc_collector.py       # Lightweight edge Syslog / SNMP collector agent
├── deploy/                     # Nginx TLS, Kubernetes, Terraform, Ansible, backup scripts
├── docs/screenshots/           # Verified 1440x900 bilingual UI showcase screenshots
├── frontend/
│   ├── index.html              # Responsive CSP-safe SNOC Command Center markup
│   ├── css/styles.css          # Enterprise light & 24/7 dark wallboard styles
│   └── js/
│       ├── i18n.js             # ID/EN bilingual dictionary & live DOM translator
│       └── app.js              # Interactive dashboard state, SSE, charts & controls
├── tests/
│   ├── test_snoc_suite.py      # 35 comprehensive integration, security & i18n tests
│   └── load_test.py            # Async ingestion & latency benchmark harness
├── workflows/
│   └── snoc_playbooks.yml      # Git-auditable SOAR / NOC automation rules
├── docker-compose.yml
├── Dockerfile
├── run_demo.ps1
└── README.md
```

---

## Disclaimer

SNOC-Flow defaults to `EXECUTION_MODE=DRY_RUN` in development so simulations, connector tests, and containment playbooks can be demonstrated safely without modifying live network devices. Always validate `ALLOWED_CONNECTOR_HOSTS`, TLS certificates, backup schedules, and human approval workflows before enabling `LIVE` execution in production.
