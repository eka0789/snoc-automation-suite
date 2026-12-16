# Blueprint Otomatisasi NOC, SOC & SNOC — Studi Kasus PT Transcosmos Indonesia (Semarang Site)

**Disusun untuk Presentasi & Interview User (IT Manager & General Manager)**
**Kandidat:** Eka Prasetyo (S1 Teknik Informatika — Latar Belakang Software Engineering & Reliability Automation)

---

## 1. Mengapa Otomatisasi NOC + SOC → SNOC Krusial di Lingkungan BPO 24/7?

Di bisnis *Customer Experience* (CX) dan BPO multi-klien seperti PT Transcosmos Indonesia (Semarang Site & HQ Jakarta), infrastruktur TI adalah mesin produksi. Ketika proses deteksi, pembuatan tiket, korelasi ancaman, pemeriksaan kesehatan agen, hingga serah terima *shift* masih dijalankan secara manual dalam *silo* terpisah (NOC sendiri, SOC sendiri), muncul empat kerugian nyata:

1. **Alert Fatigue & Tiket Ganda:** Satu serangan *brute-force* atau lonjakan latensi memicu puluhan pesan yang disalin manual oleh L1 ke GLPI. Alert insiden kritikal berisiko tenggelam.
2. **Silo Titik Buta NOC vs SOC:** NOC melihat CPU 98% dan langsung me-restart server, padahal akar masalahnya adalah *brute-force* yang sukses disusul *webshell*—restart menghapus bukti forensik di RAM.
3. **Risiko Otomasi Tanpa Guardrail (*Self-Inflicted Outage*):** Skrip blokir IP otomatis tanpa *allowlist* bisa memblokir IP NAT kantor (`103.10.20.1`) dan memutus seluruh lantai agen sekaligus.
4. **Kepatuhan Audit ISO 27001 Terlambat Diketahui:** Agen Wazuh/EDR yang *offline* diam-diam, deviasi *hardening* SSH (`PermitRootLogin`), serta serah terima *shift* lisan sering baru terbongkar menjelang audit atau setelah insiden.

---

## 2. Arsitektur Solusi SNOC-Flow (Aman, Idempoten & Siap Audit)

Alur otomatisasi dibangun di atas lima lapisan yang saling terhubung:
1. **Lapisan Telemetri (NOC + SOC):** Zabbix/Prometheus (metrik infra, CPU, VoIP) + Wazuh/FortiGate/Ansible (log keamanan, *compliance drift*) mengirim JSON melalui Webhook bertanda tangan **HMAC-SHA256**.
2. **Lapisan Penyangga & Deduplikasi (RabbitMQ + Redis):** Menahan lonjakan *burst alert* dengan *Dead-Letter Queue* (DLQ) + kunci deduplikasi deterministik `sha256(site|host|rule_id|bucket_10m)` sehingga 1 serangan = 1 tiket GLPI yang diperbarui.
3. **Lapisan Korelasi Silang SNOC:** Jika sinyal **NOC** dan **SOC** muncul pada *host* atau *VLAN* yang sama dalam jendela 15 menit, tiket otomatis dinaikkan ke **P1 SNOC Correlated Incident** lengkap dengan CMDB *Asset Owner* dan tautan *Runbook*.
4. **Lapisan Guardrail *Human-in-the-Loop* (5 Kunci Keselamatan):** (1) Cek *Allowlist* anti-blokir IP NAT/VPN/DC, (2) *Approval Gate* wajib oleh Supervisor/Manager, (3) *Rate Limit* aksi/jam (*blast-radius cap*), (4) TTL *auto-expire* 1–24 jam, dan (5) *Rollback* 1-klik + *Audit Trail*.
5. **Lapisan Operasi Harian & Audit ISO 27001:** Pemantauan *heartbeat* agen, deteksi *drift* Ansible, serah terima *shift* 5-poin wajib konfirmasi tertulis, dan ekspor laporan bukti audit instan.

---

## 3. Empat Studi Kasus Operasional (*Before Manual vs After Automated*)

| Case Problem | Kondisi Manual Sebelumnya | Solusi Otomasi SNOC-Flow | Dampak Terukur |
|---|---|---|---|
| **Case 1: Badai 25 Alert Beruntun** | L1 menerima 25 notifikasi terpisah dan membuat tiket kembar manual (~45 menit). | Kunci deduplikasi 10 menit mengompresi 25 event menjadi 2 tiket unik + *Runbook* & *Owner*. | **~92% pengurangan noise L1** |
| **Case 2: NOC CPU 98% + SOC Brute-Force Sukses** | NOC mengira hanya gangguan aplikasi dan hendak restart server. | Korelasi silang <15 menit menyatukan sinyal NOC+SOC menjadi **1 Tiket P1 SNOC Correlated**. | **MTTD korelasi <1 menit; bukti RAM aman** |
| **Case 3: Salah Blokir IP NAT Kantor** | Skrip auto-block memblokir `103.10.20.1`, melumpuhkan 150+ agen BPO. | Guardrail menolak blokir ke *Allowlist* secara otomatis (`BLOCKED_BY_ALLOWLIST`); IP penyerang tunggu *Approval* TTL. | **0 outage akibat salah blokir** |
| **Case 4: Agen Mati, Drift SSH & Handover Lisan** | Ketahuan berbulan-bulan kemudian saat audit ISO 27001 atau pasca-insiden. | Deteksi agen *offline* + cek *drift* Ansible (`--check`) menjadi tiket & draf *handover* 5-poin. | **Bukti audit harian selalu siap** |
| **Case 5: TTL Lupa Dicabut, SLA Breach & GLPI Timeout** | Blokir IP tertinggal permanen, tiket P2 diam-diam lewat SLA, alert gagal kirim hilang. | **Watchdog Otonom** mencabut TTL habis, kirim kartu eskalasi ChatOps & tampung pesan ke **DLQ Replay 1-Klik**. | **0 alert hilang & 0 blokir tertinggal** |
| **Case 6: Patching Noise, Reputasi IP & Memori RCA** | Alert patching mengganggu L1; L2 cek reputasi IP & histori RCA manual berulang. | **Maintenance Mute Window** meredam noise; **YAML Playbook** memperkaya Threat Intel + Diagnostik NOC + Recall **RCA Hash Ledger**. | **Triase L2 lebih cepat & anti-PII ke AI publik** |

---

## 3B. Kesiapan Menuju Produksi Perusahaan (*Production-Ready Upgrades v2.0*)

- **Dual Execution Mode (`DRY_RUN` vs `LIVE`):** Aman dipresentasikan di laptop interviewer (`DRY_RUN`), namun siap disambungkan ke API GLPI, FortiGate, dan Webhook Teams/Slack via `.env` dengan validasi URL **Anti-SSRF**.
- **Ketahanan Keamanan Enterprise:** Proteksi *Replay Timestamp* pada Webhook (`X-Webhook-Timestamp` ≤ 300 dtk), **CSRF Origin Check**, opsi *Four-Eyes Segregation of Duties* (`SNOC_ENFORCE_FOUR_EYES=true`), serta pengelolaan *Allowlist* khusus role **IT Manager**.
- **Infrastruktur Siap Kontainer & Audit Backup:** Tersedia `Dockerfile` *non-root*, `docker-compose.prod.yml` (**PostgreSQL 16 + Redis + RabbitMQ**, `cap_drop: [ALL]`), metrik **Prometheus `/metrics`**, dan skrip `automation/backup_and_restore_verify.py` untuk uji *restore* sandbox ISO 27001.

---

## 4. Peta Jalan Adopsi Bertahap 30–60–90 Hari (Anti-Mengganggu Produksi)

- **Hari 1–30 (*Observe & Baseline*):** *Shadowing* seluruh *shift*, inventarisasi CMDB & *Allowlist* wajib (NAT kantor, IPsec VPN, DC, server monitoring), ukur *top-10 alert* paling berisik.
- **Hari 31–60 (*Read-Only Enrichment & Standardization*):** Jalankan pipeline **Read-Only** (alert → RabbitMQ/Redis dedup → tiket GLPI + *Owner* + *Runbook*), wajibkan *handover* 5-poin tertulis, terapkan *Ansible `--check`* berkala.
- **Hari 61–90 (*Guarded Containment Pilot*):** Aktifkan antrean *Guardrail* dengan persetujuan penuh Supervisor/Manager (*TTL* & *1-click rollback*), uji melalui 1× *Tabletop Exercise*, dan sajikan laporan KPI triwulanan ke Manager & GM.

---

## 5. Skrip Demo 5 Menit di Hadapan IT Manager & General Manager

1. **Menit 1 (Konteks & Kejujuran):** Jelaskan bahwa purwarupa ini dibangun langsung di atas Python/FastAPI/SQLite/Ansible sebagai bukti cara kerja arsitektur SNOC modern—mengakui dengan jujur batas pengalaman produksi vendor tertentu sekaligus menonjolkan kekuatan integrasi & otomasi Anda.
2. **Menit 2 (Demo Case 1 & 2 di Dashboard):** Klik **Simulasi 1** (25 alert menyusut menjadi 2 tiket; noise turun ~92%) lalu klik **Simulasi 2** dan buka laci tiket untuk menunjukkan banner korelasi **P1 SNOC** agar operator tidak gegabah me-restart server.
3. **Menit 3 (Demo Case 3 — Guardrail Keselamatan):** Klik **Simulasi 3**, tunjukkan di tab **Guardrail & Allowlist** bahwa blokir ke `103.10.20.1` otomatis dicegah (`BLOCKED_BY_ALLOWLIST`), lalu demonstrasikan **Approve** dan **Rollback 1-Klik** untuk IP penyerang (`198.51.100.77`). *(Tips GM: tekankan "otomatisasi tidak boleh mematikan bisnis".)*
4. **Menit 4 (Demo Case 4 & Bukti Audit):** Klik **Simulasi 4**, perlihatkan deteksi agen *offline* + *SSH drift* di tab **Ops Drift & Handover**, lakukan konfirmasi tertulis *shift handover*, lalu buka tab **ISO 27001 & Audit Trail** untuk menunjukkan laporan bukti siap unduh.
5. **Menit 5 (Penutup Bisnis):** Tegaskan bahwa sistem ini tidak menggantikan SOP atau tim L2 senior—melainkan **memangkas kerja manual L1, melindungi agen dari salah blokir, dan menjaga kepatuhan audit 24/7**.
