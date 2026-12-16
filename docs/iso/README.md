# Baseline Tata Kelola ISO 27001:2022 & ISO 9001

Dokumen ini adalah baseline implementasi, bukan sertifikasi. Kepatuhan final ditetapkan oleh audit internal dan audit independen organisasi.

## Scope

- Aplikasi SNOC-Flow dan API `/api/v1`.
- Infrastruktur Docker/Kubernetes, PostgreSQL, Redis, RabbitMQ, dan Nginx.
- CI/CD, CMDB, monitoring, incident operations, backup/restore, dan integrasi GLPI/ChatOps.
- Lokasi: Semarang Site dan HQ Jakarta.
- Area yang belum termasuk: kebijakan SDM, vendor, fisik, dan legal yang dioperasikan organisasi harus ditambahkan ke ISMS/QMS.

## RACI minimum

| Aktivitas | PIC | Approver |
|---|---|---|
| ISMS/QMS owner | IT Manager | GM |
| Risk acceptance | Information Security Manager | IT Manager |
| CAPA closure | Supervisor atau PIC terkait | Manager |
| Backup restore | Platform/Infrastructure | IT Manager |
| Internal audit | Auditor independen fungsi | Management |

## Objectives

- 100% akun produksi aktif memiliki kebijakan password dan MFA sesuai konfigurasi.
- Ticket/SLA dan guardrail memiliki audit trail lengkap.
- Backup diuji secara berkala dan hasil restore didokumentasikan.
- P1/P2 findings memiliki owner, deadline, dan eskalasi.
- CAPA ditutup hanya dengan evidence terverifikasi.

## Retensi

Gunakan `SNOC_AUDIT_RETENTION_DAYS` dan `SNOC_BACKUP_RETENTION_DAYS`. Nilai default 365 dan 35 hari adalah baseline; legal/contract retention dapat mewajibkan periode lebih lama.

## RPO/RTO

Nilai default:

- RPO: `60` menit
- RTO: `240` menit

Ubah melalui `SNOC_RPO_MINUTES` dan `SNOC_RTO_MINUTES`, lalu verifikasi dengan disaster recovery exercise.

## Control evidence

Evidence tetap harus memiliki bukti eksternal: screenshot, log CI, result test, approval record, meeting minutes, restore report, dan artefak audit.

## Template Terkait

- [Statement of Applicability & ISO 9001 Template](./statement-of-applicability-template.md)
- [Risk Register Template](./risk-register-template.csv)
