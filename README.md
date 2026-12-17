# SNOC-Flow — Enterprise NOC, SOC & SNOC Automation Suite

Suite otomasi operasional terpadu **NOC + SOC + SNOC** untuk studi kasus operasional **PT Transcosmos Indonesia (Semarang Site & HQ Jakarta)** — mengubah proses manual yang memicu *alert fatigue*, tiket ganda, titik buta korelasi serangan-gangguan, dan risiko blokir salah sasaran menjadi alur otomatis berbasis **deduplikasi, korelasi silang, guardrail *human-in-the-loop*, dan jejak audit ISO 27001**.

## Komponen Utama (v5.0 — Enterprise War Room, Change-Aware SNOC & Governance Edition)

1. **Backend API, Watchdog & Engine v5.0 (`backend/`, `workflows/`):** FastAPI + SQLAlchemy (PostgreSQL 16 / SQLite) + Alembic Migrations + Redis Streams/Locks + **Real-Time SSE Event Stream (`/api/v1/events/stream`)** + **1-Click Post-Incident Report (PIR)** + **ITIL Change Management & Change-Aware Correlation (`CHG-xxxx`)** + **CMDB Auto-Discovery & Shadow IT Detection** + **Async Ingestion Queue (`/api/v1/ingest/alert/async`)** + **Scoped Service API Keys** + **WORM Audit Archive Export** + **Enterprise OIDC/AD Group Mapping** + seluruh fitur v4.0 (Synthetic Monitors, Universal Webhooks, Vulnerability Management, MTTD/MTTA/MTTR, ISO 9001 CAPA, YAML Playbooks, Append-Only Hash Ledger).
2. **Dashboard Web Interaktif (`frontend/`):** UI/UX presisi (Light/Dark Mode + **Wallboard TV Mode**, SSE Live Stream otomatis, zero inline script / CSP-strict) dengan **8 Live Case Problem Simulator**, **Tab Change, Shadow IT & Keys (v5.0)**, **Tab Full-Stack & Vuln (v4.0)**, **Tab Playbook YAML & RCA Ledger**, **1-Click PIR Download**, dan **Verifikasi Hash Audit**.
3. **DevSecOps IaC, Kubernetes, Ansible, Docker & Uji Backup (`deploy/`, `automation/`, `.github/workflows/ci.yml`):** Manifest Kubernetes zero-trust (`deploy/k8s/`), Terraform AWS IaC hardened (`deploy/terraform/`), Nginx TLS Proxy (`deploy/nginx/`), CI/CD security gates (`Gitleaks`, `Checkov`, `Trivy`, `pip-audit`, `bandit`), playbook Ansible idempoten, `backup_and_restore_verify.py` (SQLite + PostgreSQL), dan `cli_demo_runner.py`.
4. **Executive Blueprint & PDF (`docs/`):** Analisis *Before Manual vs After Automated*, dampak MTTA/MTTR/Noise, kesiapan produksi, rencana 30-60-90 hari, dan skrip demo 5 menit untuk Manager & GM (`Blueprint_Otomatisasi_NOC_SOC_SNOC_CaseStudy_TCID.pdf`).

## Cara Menjalankan Demo Lokal (Windows PowerShell)

```powershell
Set-Location 'C:\Users\LENOVO\.gemini\antigravity\scratch\snoc-automation-suite'
.\run_demo.ps1
```

Lalu buka `http://127.0.0.1:8000` di browser.

## Cara Menjalankan di Staging / Production (Docker + Nginx TLS + PostgreSQL + Redis)

1. Salin `.env.example` menjadi `.env` dan isi seluruh secret (`SNOC_JWT_SECRET`, `SNOC_WEBHOOK_HMAC_SECRET`, `SNOC_METRICS_TOKEN`, `POSTGRES_PASSWORD`, `REDIS_PASSWORD`, `SNOC_CORS_ORIGINS`), serta set `SNOC_APP_ENV=production` dan `SNOC_SEED_DEMO_DATA=false`.
2. Letakkan sertifikat TLS di `deploy/certs/fullchain.pem` dan `deploy/certs/privkey.pem`, lalu daftarkan appliance internal di `SNOC_ALLOWED_CONNECTOR_HOSTS` (jika GLPI/FortiGate berada pada IP privat RFC 1918).
3. Jalankan stack produksi: `docker compose -f docker-compose.prod.yml up -d --build` (otomatis menjalankan `alembic upgrade head`, Nginx TLS `:443`, worker Watchdog terpisah dengan Redis distributed lock).
4. Buat akun admin/manager awal secara aman lewat CLI:
   `docker compose -f docker-compose.prod.yml exec snoc-flow python -m backend.cli create-admin --email manager@perusahaan.co.id --name "IT Manager"`
5. Audit konfigurasi produksi sebelum *go-live*:
   `docker compose -f docker-compose.prod.yml exec snoc-flow python -m backend.cli check-config --strict-prod`

## Catatan Keamanan & Kejujuran

- Seluruh secret dibaca dari environment variable / `.env` secara *fail-fast* (`backend/config.py`).
- Demo UI menyediakan tombol isi cepat kredensial **hanya untuk akun demo lokal terisolasi** (`L1_OPERATOR`, `SUPERVISOR`, `MANAGER`).
- Suite ini dirancang sebagai *working proof-of-concept* dan alat bantu belajar/presentasi arsitektur; integrasi ke produksi wajib menyesuaikan versi FortiOS, Wazuh, GLPI, dan SOP internal perusahaan.
