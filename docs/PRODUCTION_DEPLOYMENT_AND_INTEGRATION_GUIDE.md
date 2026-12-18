# Panduan Lengkap Deployment Production, Audit Keamanan, Integrasi Perangkat Network/Cloud & Monitoring 24/7 — SNOC-Flow `v7.2`

Dokumen ini adalah panduan operasional **dari awal sampai akhir** untuk memindahkan SNOC-Flow dari tahap simulasi lokal menjadi sistem **24/7 Security & Network Operations Center (SNOC)** di lingkungan staging/production perusahaan — sekaligus menuntaskan seluruh verifikasi yang pada mesin Windows lokal berstatus **`NOT RUN`**.

---

## Ringkasan Alur Go-Live (End-to-End)

1. **Tahap 1 — Hardening Server Linux & Secret Management**
2. **Tahap 2 — Menjalankan Stack Production (`PostgreSQL 16 + Redis 7 + SNOC API + Watchdog + Nginx TLS`) & Verifikasi WORM**
3. **Tahap 3 — Menjalankan Audit Keamanan & Container (`pip-audit`, `bandit`, `gitleaks`, `checkov`, `trivy`)**
4. **Tahap 4 — Integrasi Perangkat Network, Endpoint/SIEM, Cloud, ITSM, ChatOps/SMTP & OIDC SSO**
5. **Tahap 5 — Setup Monitoring 24/7 (`Prometheus + Alertmanager + Grafana + Wallboard TV`)**
6. **Tahap 6 — Uji Backup/Restore PostgreSQL & Transisi Bertahap `DRY_RUN -> LIVE`**

---

## Tahap 1 — Persiapan Server Linux, Sertifikat TLS & Rahasia Produksi

### 1.1 Prasyarat Host Production
- OS: **Ubuntu 22.04/24.04 LTS** atau **RHEL 9** (`2+ vCPU`, `4+ GB RAM`, `40+ GB SSD`).
- Software: `docker` + `docker compose` v2, `git`, `openssl`.
- Firewall Host / Security Group: buka **TCP 80 & 443** (HTTPS Dashboard & Webhook Ingest), **TCP 514/5514 UDP** internal LAN khusus untuk site collector (`snoc_collector.py`). **Jangan pernah** membuka port PostgreSQL (`5432`) atau Redis (`6379`) ke publik.

### 1.2 Generate Seluruh Secret Produksi
Masuk ke direktori repositori di server Linux:

```bash
git clone https://github.com/eka0789/snoc-automation-suite.git
cd snoc-automation-suite
cp .env.example .env
chmod 600 .env
```

Generate secret kriptografis unik untuk masing-masing variabel:

```bash
python3 - <<'EOF'
import secrets
from cryptography.fernet import Fernet
print("SNOC_JWT_SECRET=" + secrets.token_urlsafe(48))
print("SNOC_WEBHOOK_HMAC_SECRET=" + secrets.token_urlsafe(32))
print("SNOC_CONNECTOR_ENC_KEY=" + Fernet.generate_key().decode())
print("SNOC_METRICS_TOKEN=" + secrets.token_urlsafe(32))
print("POSTGRES_PASSWORD=" + secrets.token_urlsafe(24))
print("REDIS_PASSWORD=" + secrets.token_urlsafe(24))
EOF
```

### 1.3 Pengaturan Wajib di `.env` Sebelum `up`
Pastikan baris berikut diisi benar di `.env` (mulai dulu dengan `SNOC_EXECUTION_MODE=DRY_RUN` saat hari ke-1 onboarding perangkat):

```ini
SNOC_APP_ENV=production
SNOC_SEED_DEMO_DATA=false
SNOC_SECURE_COOKIES=true
SNOC_ENFORCE_CSRF=true
SNOC_ENFORCE_FOUR_EYES=true
SNOC_EXECUTION_MODE=DRY_RUN

SNOC_CORS_ORIGINS=https://snoc.perusahaan.co.id
SNOC_TRUSTED_PROXIES=172.16.0.0/12,127.0.0.1
SNOC_ALLOWED_CONNECTOR_HOSTS=glpi.internal.local,fortigate-smg.internal.local,mikrotik-smg.internal.local,smtp.internal.local

# Async queue + Watchdog probes
SNOC_INGEST_QUEUE_MODE=ASYNC_QUEUE
SNOC_WATCHDOG_RUN_PROBES=true
```

### 1.4 Pasang Sertifikat TLS Korporat / Let's Encrypt
Salin sertifikat TLS ke folder `deploy/certs/`:

```bash
mkdir -p deploy/certs
cp /path/to/fullchain.pem deploy/certs/fullchain.pem
cp /path/to/privkey.pem   deploy/certs/privkey.pem
chmod 600 deploy/certs/privkey.pem
```

*(Jika memakai CA internal korporat untuk GLPI/FortiGate/OIDC, mount CA `.crt`/`.pem` dan isi `SNOC_OUTBOUND_CA_BUNDLE=/app/certs/corp-ca.pem`.)*

---

## Tahap 2 — Menjalankan Stack Production & Verifikasi PostgreSQL 16 + Redis 7 + WORM

### 2.1 Build & Jalankan Stack (`docker-compose.prod.yml`)

```bash
docker compose -f docker-compose.prod.yml up -d --build
docker compose -f docker-compose.prod.yml ps
```

Container `snoc-flow` otomatis menjalankan `alembic upgrade head` hingga revisi `20261218_0007` (termasuk trigger PL/pgSQL WORM `snoc_prevent_immutable_mutation`).

### 2.2 Audit Konfigurasi Ketat (`check-config --strict-prod`) & Bootstrap Admin

```bash
# Harus exit 0 dan issues: []
docker compose -f docker-compose.prod.yml exec snoc-flow \
  python -m backend.cli check-config --strict-prod

# Buat akun Manager awal (jangan pernah pakai akun demo)
docker compose -f docker-compose.prod.yml exec snoc-flow \
  python -m backend.cli create-admin \
  --email ops.manager@perusahaan.co.id \
  --name "IT Ops & Security Manager" \
  --role MANAGER \
  --site ALL
```

### 2.3 Verifikasi Deep Readiness (`/api/v1/ready`) & Trigger Imutabilitas PostgreSQL

```bash
# Cek DB + Redis + SSE worker readiness
curl -fsS https://snoc.perusahaan.co.id/api/v1/ready
# Output diharapkan: {"status":"ready","service":"snoc-flow","version":"7.2.0","database":"ok","redis":"ok"}

# Uji WORM trigger langsung di PostgreSQL 16 (harus GAGAL dengan exception!)
docker compose -f docker-compose.prod.yml exec postgres \
  psql -U snoc_user -d snoc_prod -c "DELETE FROM audit_logs WHERE id = 1;"
# Output diharapkan: ERROR: SNOC-Flow WORM policy forbids UPDATE or DELETE on audit_logs
```

### 2.4 Menjalankan Seluruh Test Suite Langsung Terhadap PostgreSQL 16 + Redis 7
Untuk memverifikasi `NOT RUN` test PostgreSQL di server staging (atau GitHub Actions job `postgres-redis-integration`):

```bash
docker compose -f docker-compose.prod.yml exec -T \
  -e SNOC_APP_ENV=development \
  -e SNOC_SEED_DEMO_DATA=true \
  snoc-flow python -m unittest discover -s tests -v
```

---

## Tahap 3 — Audit Keamanan, SAST, IaC & Container Scanning (`NOT RUN` di Windows Lokal)

Jalankan perintah berikut pada runner **Linux / CI** untuk memverifikasi seluruh gerbang keamanan di `.github/workflows/ci.yml`:

```bash
# 1. Dependency CVE scan (gunakan requirements.lock untuk build deterministik)
pip install pip-audit bandit
pip-audit -r requirements.lock

# 2. Static Application Security Testing (SAST)
bandit -r backend automation -ll

# 3. Secret Scanning (memastikan 0 secret/API key pernah masuk riwayat Git)
docker run --rm -v "$(pwd):/path" zricethezav/gitleaks:latest detect --source="/path" -v

# 4. IaC, Dockerfile & Kubernetes Policy Scan
docker run --rm -v "$(pwd):/tf" bridgecrew/checkov:latest -d /tf/deploy --framework terraform,kubernetes,dockerfile

# 5. Build & Trivy Container Vulnerability Scan
docker build -t snoc-flow:7.2.0 .
docker run --rm -v /var/run/docker.sock:/var/run/docker.sock \
  aquasecurity/trivy:latest image --severity CRITICAL,HIGH --ignore-unfixed --exit-code 1 snoc-flow:7.2.0
```

*(Jika memakai Kubernetes, terapkan `deploy/k8s/deployment.yaml`, `deploy/k8s/hpa-pdb.yaml`, dan `deploy/k8s/networkpolicy.yaml` setelah membuat Kubernetes Secret `snoc-flow-secrets` berisi seluruh variabel `.env`.)*

---

## Tahap 4 — Integrasi Step-by-Step Perangkat Network, SIEM, Cloud & Notifikasi

### 4.1 Membuat Service API Key Terbatas (Least-Privilege)
Masuk ke UI SNOC-Flow sebagai **Manager** -> **Change, Shadow IT & Keys (v5.0)** -> **Create Scoped Service API Key**:
- Key Collector Cabang Semarang: scope `ingest:alert`, site `SEMARANG` (simpan `snoc_sk_...`).
- Key CI/CD Deploy Change Tracker: scope `ingest:change`, site `ALL`.
- Key Prometheus Metrics Scraper: scope `read:metrics`, site `ALL`.

### 4.2 Cisco IOS / NX-OS / Juniper / Aruba Switch (Syslog UDP -> `snoc_collector.py`)
Karena router/switch on-prem tidak mengirim JSON HTTPS secara native, pasang **`automation/snoc_collector.py`** di sebuah VM ringan / jump host pada tiap site LAN (Semarang & Jakarta) sebagai service `systemd`.

1. **Jalankan service collector di VM site (`SEMARANG`)**:
   ```ini
   # /etc/systemd/system/snoc-collector.service
   [Unit]
   Description=SNOC-Flow Remote Syslog & LAN Prober (Semarang)
   After=network-online.target

   [Service]
   User=snoc
   WorkingDirectory=/opt/snoc-automation-suite
   Environment="SNOC_COLLECTOR_API_KEY=snoc_sk_isi_key_semarang"
   ExecStart=/opt/snoc-automation-suite/.venv/bin/python automation/snoc_collector.py \
     --site SEMARANG \
     --listen-udp 0.0.0.0:5514 \
     --interval 15 \
     --server-url https://snoc.perusahaan.co.id \
     --targets 10.10.1.1:443,10.40.2.30:5432
   Restart=always
   RestartSec=5

   [Install]
   WantedBy=multi-user.target
   ```
   ```bash
   sudo systemctl daemon-reload && sudo systemctl enable --now snoc-collector
   ```
   *(Collector otomatis menahan antrean di `CollectorRetryBuffer` bila uplink HTTPS terputus sementara.)*

2. **Konfigurasi perangkat Cisco IOS/XE**:
   ```cisco
   configure terminal
   logging host <IP_VM_COLLECTOR> transport udp port 5514
   logging trap warnings
   logging source-interface Loopback0
   service timestamps log datetime msec localtime
   end
   write memory
   ```

### 4.3 MikroTik RouterOS v7 (Telemetry + Guarded Containment IP Address-List)
1. **Aktifkan REST API TLS (`www-ssl`) di RouterOS**:
   ```rsc
   /ip service set www-ssl disabled=no certificate=mikrotik-api-cert address=10.10.0.0/16
   /user group add name=snoc-ops policy=read,write,api,rest-api
   /user add name=snoc-api group=snoc-ops password="GantiPasswordAcakKuat!"
   ```
2. Pastikan IP/hostname MikroTik masuk ke `SNOC_ALLOWED_CONNECTOR_HOSTS`.
3. Isi `.env` (`SNOC_MIKROTIK_API_URL`, `SNOC_MIKROTIK_USERNAME`, `SNOC_MIKROTIK_PASSWORD`) **atau** daftarkan via UI tab **Connectors & Cloud Hub (v6.0)** -> driver `MIKROTIK_REST` (secret dienkripsi Fernet) -> klik **Test**.
4. Saat Supervisor menekan **Approve** pada Guardrail `BLOCK_IP_MIKROTIK`, SNOC-Flow menambah IP ke address-list `SNOC_AUTO_BLOCK` lengkap dengan TTL (`timeout=4h`) dan mencabutnya otomatis saat kadaluarsa/rollback.
5. Untuk kirim syslog MikroTik ke collector:
   ```rsc
   /system logging action add name=snoc-remote target=remote remote=<IP_VM_COLLECTOR> remote-port=5514 bsd-syslog=yes
   /system logging add topics=firewall,warning,critical,error action=snoc-remote
   ```

### 4.4 FortiGate FortiOS (Syslog + Automated Containment Address Group)
1. Buat Address Group kosong di FortiGate: `SNOC_AUTO_BLOCK_GRP` dan pasang pada Firewall Policy paling atas (*Deny All Source: `SNOC_AUTO_BLOCK_GRP`*).
2. Buat **REST API Admin** di FortiGate (System -> Administrators -> REST API Admin) dengan *Trusted Host* khusus IP server SNOC-Flow.
3. Masukkan ke `.env`:
   - `SNOC_FORTIGATE_API_URL=https://fortigate-smg.internal.local`
   - `SNOC_FORTIGATE_API_TOKEN=<rest-api-token>`
   - `SNOC_FORTIGATE_VDOM=root`
   - `SNOC_FORTIGATE_BLOCK_GROUP=SNOC_AUTO_BLOCK_GRP`
4. Arahkan Syslog FortiGate ke `<IP_VM_COLLECTOR>:5514`.
5. **Anti-Outage Shield**: Pastikan IP NAT gateway kantor, Domain Controller, dan peer VPN selalu tercatat di **Allowlist** UI sebelum mengaktifkan mode `LIVE`.

### 4.5 Wazuh SIEM, Zabbix & Prometheus Alertmanager (Push Webhook Terotentikasi)
- **Endpoint**: `POST https://snoc.perusahaan.co.id/api/v1/ingest/universal/{connector_key}` atau `POST /api/v1/ingest/alert`.
- **Otentikasi Mesin**: kirim header `X-API-Key: snoc_sk_...` (disarankan untuk per-tool revocation) atau HMAC-SHA256 (`X-Webhook-Signature` + `X-Webhook-Source` memakai `SNOC_WEBHOOK_SECRETS_JSON`).
- **Zabbix Media Type**: atur Webhook JS di Zabbix mengirim payload `{site_code, host, rule_id, rule_level, title, raw_summary}` dengan header `X-API-Key`.
- **Wazuh Custom Integrator (`automation/wazuh_glpi_connector.py` / custom hook)**: arahkan alert level `>= 7` ke `/api/v1/ingest/alert` dengan HMAC signature.

### 4.6 Cloudflare WAF, AWS GuardDuty, Azure Monitor & GCP Security Command Center
1. Daftarkan konektor di tab **Connectors & Cloud Hub (v6.0)** menggunakan driver `CLOUDFLARE_WAF`, `AWS_CLOUD`, `AZURE_CLOUD`, atau `GCP_CLOUD`.
2. Untuk **Cloudflare WAF**, isi `SNOC_CLOUDFLARE_API_TOKEN` (izin `Zone.Firewall Services:Edit`) dan `SNOC_CLOUDFLARE_ZONE_ID` agar aksi `BLOCK_IP_CLOUDFLARE_WAF` dapat mengeksekusi blokir & rollback IP di Cloudflare Edge.
3. Untuk AWS EventBridge / Azure Action Group / GCP Pub/Sub Push Subscription, arahkan webhook HTTPS ke `/api/v1/ingest/universal/<slug_konektor>` dengan JSONPath mapping kustom.

### 4.7 GLPI ITSM, MS Teams / Slack, Telegram & Email SMTP Relay
- **GLPI ITSM**: aktifkan API REST di GLPI (`Setup -> General -> API`), isi `SNOC_GLPI_API_URL=https://glpi.internal.local/apirest.php`, `SNOC_GLPI_APP_TOKEN`, dan `SNOC_GLPI_USER_TOKEN`.
- **Teams / Slack**: isi `SNOC_CHATOPS_WEBHOOK_URL` dan pilih `SNOC_CHATOPS_FORMAT=TEAMS` atau `SLACK`.
- **Telegram Bot**: buat bot via `@BotFather`, isi `SNOC_TELEGRAM_BOT_TOKEN` & `SNOC_TELEGRAM_CHAT_ID`.
- **Email SMTP Relay** *(baru di `v7.1`)*: isi `SNOC_SMTP_HOST`, `SNOC_SMTP_PORT` (`587` STARTTLS / `465` SSL), `SNOC_SMTP_USE_TLS=true`, kredensial, dan `SNOC_SMTP_TO_EMAILS=noc@perusahaan.co.id,soc-lead@perusahaan.co.id`.
- **Anti-Silent Failure**: Bila salah satu kanal gagal saat fan-out `LIVE`, event tetap tercatat di **Dead Letter Queue (DLQ)** per kanal dan bisa di-replay ulang ke target aslinya (`POST /api/v1/dlq/{id}/replay`).

### 4.8 Enterprise OIDC SSO (Entra ID / Okta / Keycloak) dengan JWKS Asimetris
1. Buat Application OIDC di IdP dengan group claim `groups` (mapping group: `SNOC-Managers`, `SNOC-Supervisors`, `SNOC-L1`).
2. Isi `.env`:
   ```ini
   SNOC_OIDC_ENABLED=true
   SNOC_OIDC_ISSUER_URL=https://login.microsoftonline.com/<tenant-id>/v2.0
   SNOC_OIDC_CLIENT_ID=<client-id>
   SNOC_OIDC_JWKS_URL=https://login.microsoftonline.com/<tenant-id>/discovery/v2.0/keys
   SNOC_OIDC_ROLE_CLAIM=groups
   ```
3. Dalam `SNOC_APP_ENV=production`, server otomatis menolak (`503`) jika `SNOC_OIDC_JWKS_URL` belum diisi dan selalu memverifikasi tanda tangan asimetris (`RS256` / `ES256`) lewat `PyJWKClient`.

---

## Tahap 5 — Setup Monitoring 24/7 (Prometheus, Grafana, Synthetic Probes & Wallboard TV)

### 5.1 Menghubungkan Prometheus ke `/metrics` SNOC-Flow
File aturan & konfigurasi sudah tersedia di [`deploy/monitoring/prometheus-alerts.yml`](../deploy/monitoring/prometheus-alerts.yml).

1. Pastikan endpoint `/metrics` hanya dapat diakses dari jaringan internal (sudah dibatasi CIDR di [`deploy/nginx/snoc-flow.conf`](../deploy/nginx/snoc-flow.conf)) **dan** wajib memakai Bearer token `SNOC_METRICS_TOKEN` (atau API Key berscope `read:metrics`).
2. Tambahkan scrape job berikut ke `prometheus.yml`:
   ```yaml
   scrape_configs:
     - job_name: snoc_flow
       scheme: https
       metrics_path: /metrics
       authorization:
         type: Bearer
         credentials: "<ISI_DENGAN_SNOC_METRICS_TOKEN>"
       static_configs:
         - targets: ["snoc.perusahaan.co.id"]
   rule_files:
     - "/etc/prometheus/rules/prometheus-alerts.yml"
   ```
3. Verifikasi scrape secara manual:
   ```bash
   curl -fsS -H "Authorization: Bearer $SNOC_METRICS_TOKEN" https://snoc.perusahaan.co.id/metrics
   ```
   Metrik kunci yang terpantau: `snoc_alerts_total`, `snoc_open_tickets`, `snoc_dlq_pending`, `snoc_monitors_down`, `snoc_vulns_open_critical_high`, `snoc_capa_overdue`, `snoc_shadow_assets_unmanaged`, `snoc_ingest_queue_depth`, dan `snoc_connectors_active`.

### 5.2 Mengimpor Dashboard Grafana
1. Buka Grafana -> **Dashboards -> New -> Import**.
2. Upload file [`deploy/monitoring/grafana-snoc-dashboard.json`](../deploy/monitoring/grafana-snoc-dashboard.json) dan arahkan datasource ke Prometheus di langkah 5.1.

### 5.3 Pemantauan Proaktif Otomatis (Watchdog & Synthetic Probes)
Container **`snoc-watchdog`** berjalan terus setiap 60 detik (`backend/worker.py`) memegang distributed lock Redis `snoc:watchdog:lock` dan secara otomatis:
- Menjalankan seluruh probe aktif **`HTTP`, `TCP`, `SSL` (<14 hari expiry), `DNS`, `ICMP_PING`** (`SNOC_WATCHDOG_RUN_PROBES=true`),
- Me-rollback blokir Guardrail yang TTL-nya sudah habis (`EXPIRED_AUTO_REVERTED`),
- Mengecek SLA Breach tiket, silent agent (`WAZUH-AGENT-OFFLINE`), CVE/CAPA overdue, serta Tiered Escalation `T1 -> T2 -> T3`.

### 5.4 TV Wallboard NOC/SOC 24/7
Buka dashboard dengan akun **L1 Operator / Supervisor** pada layar TV ruang operasi, lalu klik **Wallboard TV** (mode gelap kontras tinggi, streaming pembaruan *real-time* melalui SSE `/api/v1/events/stream` yang sudah disinkronkan antar-worker lewat **Redis Pub/Sub**).

---

## Tahap 6 — Uji Backup/Restore PostgreSQL & Cutover Aman `DRY_RUN -> LIVE`

### 6.1 Jadwal Backup Terenkripsi PostgreSQL & Arsip WORM Audit Log
Pasang cron harian di host Linux:

```bash
# 1. Backup terkompresi PostgreSQL harian (retensi 35 hari)
0 1 * * * docker exec snoc-prod-postgres pg_dump -U snoc_user -Fc snoc_prod > /var/backups/snoc/snoc_$(date +\%F).dump

# 2. Ekspor WORM JSONL Audit Log bertanda SHA-256 harian (retensi 365 hari)
15 1 * * * docker compose -f /opt/snoc-automation-suite/docker-compose.prod.yml exec -T snoc-flow python -m backend.cli export-audit-worm --out-dir /app/backups/audit_worm

# 3. Verifikasi integritas hash-chain audit log setiap minggu
30 2 * * 0 docker compose -f /opt/snoc-automation-suite/docker-compose.prod.yml exec -T snoc-flow python -m backend.cli verify-audit
```

Selalu lakukan **simulasi restore** ke database terisolasi setiap bulan untuk memverifikasi target RPO (`60 menit`) & RTO (`240 menit`).

### 6.2 Checklist Cutover Aman dari `DRY_RUN` ke `LIVE`
Jangan langsung menyalakan `SNOC_EXECUTION_MODE=LIVE` di hari pertama. Ikuti fase berikut:
1. **Hari 1–3 (`SNOC_EXECUTION_MODE=DRY_RUN`)**:
   - Onboarding syslog collector, webhook Wazuh/Zabbix, dan seluruh aset CMDB (**Ops Drift & Handover** + **Shadow IT**).
   - Pastikan seluruh IP kritis (NAT Gateway, AD/DC, VPN peers, Core DNS) sudah terdaftar di **Protected Allowlist**.
   - Verifikasi rasio deduplikasi & kesesuaian rule playbook pada tab **YAML Playbooks & Ledger**.
2. **Hari 4–5 (Uji Terkontrol)**:
   - Uji koneksi tiap konektor dari tab **Connectors & Cloud Hub** (**Test**).
   - Verifikasi `/api/v1/ready`, Prometheus alerts, dan Grafana panel terisi live.
3. **Go-Live (`SNOC_EXECUTION_MODE=LIVE`, `SNOC_ENFORCE_FOUR_EYES=true`)**:
   - Ubah `SNOC_EXECUTION_MODE=LIVE` di `.env`, lalu restart container aplikasi & watchdog:
     ```bash
     docker compose -f docker-compose.prod.yml up -d snoc-flow snoc-watchdog
     ```
   - Pantau `snoc_dlq_pending` dan log notification fan-out (Teams/Telegram/SMTP) selama 24 jam pertama; bila ada kegagalan sementara pada firewall/GLPI/SMTP, perbaiki jaringan/kredensial lalu klik **Replay** langsung pada tab **Guardrails / Ops** atau via `/api/v1/ops/dlq/{id}/replay`.
