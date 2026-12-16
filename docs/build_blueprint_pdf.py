"""
Compile Executive Case Study Blueprint into a print-ready A4 PDF with inline vector SVG diagram,
running headers/footers, and PDF bookmarks using Chrome Headless + pypdf + reportlab.
"""

from __future__ import annotations

import io
import os
import subprocess
from pathlib import Path

from pypdf import PdfReader, PdfWriter
from reportlab.lib.pagesizes import A4
from reportlab.pdfgen import canvas

DOCS_DIR = Path(__file__).resolve().parent
OUT_PDF = DOCS_DIR / "Blueprint_Otomatisasi_NOC_SOC_SNOC_CaseStudy_TCID.pdf"
CHROME_EXE = r"C:\Program Files\Google\Chrome\Application\chrome.exe"

SVG_ARCHITECTURE = """
<svg viewBox="0 0 920 265" width="100%" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="Arsitektur Otomasi NOC SOC SNOC">
  <defs>
    <marker id="arrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
      <path d="M 0 1 L 10 5 L 0 9 z" fill="#0f766e"/>
    </marker>
  </defs>
  <rect x="6" y="6" width="908" height="253" rx="10" fill="#f8fafc" stroke="#cbd5e1" stroke-width="1.2"/>

  <!-- Box 1: Telemetry -->
  <rect x="20" y="26" width="155" height="145" rx="8" fill="#ffffff" stroke="#0f2744" stroke-width="1.5"/>
  <rect x="20" y="26" width="155" height="28" rx="8" fill="#0f2744"/>
  <text x="97" y="44" text-anchor="middle" fill="#ffffff" font-size="11" font-weight="700" font-family="Segoe UI, sans-serif">1. TELEMETRI</text>
  <text x="32" y="74" fill="#0f172a" font-size="10" font-weight="600" font-family="Segoe UI, sans-serif">NOC: Zabbix / Prometheus</text>
  <text x="32" y="91" fill="#475569" font-size="9" font-family="Segoe UI, sans-serif">CPU, RAM, VoIP Jitter, VPN</text>
  <text x="32" y="114" fill="#0f172a" font-size="10" font-weight="600" font-family="Segoe UI, sans-serif">SOC: Wazuh / FortiGate</text>
  <text x="32" y="131" fill="#475569" font-size="9" font-family="Segoe UI, sans-serif">Brute-force, FIM, Drift</text>
  <rect x="30" y="144" width="135" height="19" rx="4" fill="#e2e8f0"/>
  <text x="97" y="157" text-anchor="middle" fill="#0f2744" font-size="9" font-weight="700" font-family="Segoe UI, sans-serif">Webhook HMAC-SHA256</text>

  <line x1="175" y1="98" x2="205" y2="98" stroke="#0f766e" stroke-width="2" marker-end="url(#arrow)"/>

  <!-- Box 2: Buffer & Dedup -->
  <rect x="208" y="26" width="165" height="145" rx="8" fill="#ffffff" stroke="#0f766e" stroke-width="1.5"/>
  <rect x="208" y="26" width="165" height="28" rx="8" fill="#0f766e"/>
  <text x="290" y="44" text-anchor="middle" fill="#ffffff" font-size="11" font-weight="700" font-family="Segoe UI, sans-serif">2. DEDUP &amp; ANTREAN</text>
  <text x="220" y="74" fill="#0f172a" font-size="10" font-weight="600" font-family="Segoe UI, sans-serif">RabbitMQ + DLQ</text>
  <text x="220" y="91" fill="#475569" font-size="9" font-family="Segoe UI, sans-serif">Tahan lonjakan burst alert</text>
  <text x="220" y="114" fill="#0f172a" font-size="10" font-weight="600" font-family="Segoe UI, sans-serif">Redis SETNX (10 Menit)</text>
  <text x="220" y="131" fill="#475569" font-size="9" font-family="Segoe UI, sans-serif">sha256(site|host|rule|win)</text>
  <rect x="218" y="144" width="145" height="19" rx="4" fill="#ccfbf1"/>
  <text x="290" y="157" text-anchor="middle" fill="#0f766e" font-size="9" font-weight="700" font-family="Segoe UI, sans-serif">Potong 80-92% Noise</text>

  <line x1="373" y1="98" x2="403" y2="98" stroke="#0f766e" stroke-width="2" marker-end="url(#arrow)"/>

  <!-- Box 3: SNOC Correlator -->
  <rect x="406" y="26" width="170" height="145" rx="8" fill="#ffffff" stroke="#b91c1c" stroke-width="1.5"/>
  <rect x="406" y="26" width="170" height="28" rx="8" fill="#991b1b"/>
  <text x="491" y="44" text-anchor="middle" fill="#ffffff" font-size="11" font-weight="700" font-family="Segoe UI, sans-serif">3. KORELASI SNOC</text>
  <text x="418" y="74" fill="#0f172a" font-size="10" font-weight="600" font-family="Segoe UI, sans-serif">Cross-Domain (&lt;15 mnt)</text>
  <text x="418" y="91" fill="#475569" font-size="9" font-family="Segoe UI, sans-serif">NOC + SOC pada host/VLAN</text>
  <text x="418" y="114" fill="#0f172a" font-size="10" font-weight="600" font-family="Segoe UI, sans-serif">CMDB &amp; Runbook Lookup</text>
  <text x="418" y="131" fill="#475569" font-size="9" font-family="Segoe UI, sans-serif">Owner + SLA + Langkah triase</text>
  <rect x="416" y="144" width="150" height="19" rx="4" fill="#fee2e2"/>
  <text x="491" y="157" text-anchor="middle" fill="#991b1b" font-size="9" font-weight="700" font-family="Segoe UI, sans-serif">Eskalasi Otomatis P1 SNOC</text>

  <line x1="576" y1="98" x2="606" y2="98" stroke="#0f766e" stroke-width="2" marker-end="url(#arrow)"/>

  <!-- Box 4: GLPI & Ops -->
  <rect x="609" y="26" width="142" height="145" rx="8" fill="#ffffff" stroke="#1d4ed8" stroke-width="1.5"/>
  <rect x="609" y="26" width="142" height="28" rx="8" fill="#1e40af"/>
  <text x="680" y="44" text-anchor="middle" fill="#ffffff" font-size="11" font-weight="700" font-family="Segoe UI, sans-serif">4. GLPI &amp; SHIFT</text>
  <text x="620" y="74" fill="#0f172a" font-size="10" font-weight="600" font-family="Segoe UI, sans-serif">Auto-Ticket ITSM</text>
  <text x="620" y="91" fill="#475569" font-size="9" font-family="Segoe UI, sans-serif">1 kejadian = 1 tiket</text>
  <text x="620" y="114" fill="#0f172a" font-size="10" font-weight="600" font-family="Segoe UI, sans-serif">Ops Drift &amp; Agent</text>
  <text x="620" y="131" fill="#475569" font-size="9" font-family="Segoe UI, sans-serif">Handover 5-poin tertulis</text>
  <rect x="619" y="144" width="122" height="19" rx="4" fill="#dbeafe"/>
  <text x="680" y="157" text-anchor="middle" fill="#1e40af" font-size="9" font-weight="700" font-family="Segoe UI, sans-serif">Exponential Backoff</text>

  <line x1="751" y1="98" x2="774" y2="98" stroke="#0f766e" stroke-width="2" marker-end="url(#arrow)"/>

  <!-- Box 5: Compliance Audit -->
  <rect x="777" y="26" width="123" height="145" rx="8" fill="#ffffff" stroke="#15803d" stroke-width="1.5"/>
  <rect x="777" y="26" width="123" height="28" rx="8" fill="#166534"/>
  <text x="838" y="44" text-anchor="middle" fill="#ffffff" font-size="11" font-weight="700" font-family="Segoe UI, sans-serif">5. AUDIT ISO</text>
  <text x="787" y="74" fill="#0f172a" font-size="10" font-weight="600" font-family="Segoe UI, sans-serif">Audit Trail Utuh</text>
  <text x="787" y="91" fill="#475569" font-size="9" font-family="Segoe UI, sans-serif">Auth, Tiket, Guardrail</text>
  <text x="787" y="114" fill="#0f172a" font-size="10" font-weight="600" font-family="Segoe UI, sans-serif">ISO 27001 / PDP</text>
  <text x="787" y="131" fill="#475569" font-size="9" font-family="Segoe UI, sans-serif">Laporan 1-Klik (.md)</text>
  <rect x="786" y="144" width="105" height="19" rx="4" fill="#dcfce7"/>
  <text x="838" y="157" text-anchor="middle" fill="#166534" font-size="9" font-weight="700" font-family="Segoe UI, sans-serif">Siap Audit 24/7</text>

  <!-- Guardrail Bar -->
  <rect x="20" y="186" width="880" height="58" rx="8" fill="#fffbeb" stroke="#b45309" stroke-width="1.4"/>
  <text x="460" y="206" text-anchor="middle" fill="#92400e" font-size="11" font-weight="700" font-family="Segoe UI, sans-serif">
    PAGAR GUARDRAIL HUMAN-IN-THE-LOOP (WAJIB UNTUK BLOKIR IP FORTIGATE / ISOLASI EDR / NONAKTIF AD)
  </text>
  <text x="460" y="226" text-anchor="middle" fill="#78350f" font-size="9.8" font-family="Segoe UI, sans-serif">
    [1] Cek Allowlist NAT/VPN/DC   &bull;   [2] Approval Supervisor/Manager   &bull;   [3] Cap Aksi/Jam   &bull;   [4] TTL 1-24 Jam   &bull;   [5] Rollback 1-Klik
  </text>
</svg>
"""

HTML_TEMPLATE = f"""<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Blueprint Otomatisasi NOC, SOC &amp; SNOC — PT Transcosmos Indonesia</title>
<style>
  @page {{
    size: A4;
    margin: 13mm 12mm 13mm 12mm;
  }}
  body {{
    font-family: "Segoe UI", Arial, sans-serif;
    color: #0f172a;
    font-size: 9pt;
    line-height: 1.38;
    margin: 0;
  }}
  .hero {{
    background: linear-gradient(135deg, #0f2744 0%, #0f766e 100%);
    color: #ffffff;
    padding: 18px 20px;
    border-radius: 10px;
    margin-bottom: 14px;
  }}
  .hero .eyebrow {{
    font-size: 8.5pt;
    letter-spacing: 0.08em;
    text-transform: uppercase;
    color: #99f6e4;
    font-weight: 700;
  }}
  .hero h1 {{
    margin: 4px 0 6px;
    font-size: 16.5pt;
    line-height: 1.25;
  }}
  .hero p {{
    margin: 0;
    font-size: 9.5pt;
    color: #e2e8f0;
  }}
  h2 {{
    font-size: 11.4pt;
    color: #0f2744;
    border-bottom: 2px solid #0f766e;
    padding-bottom: 3px;
    margin: 10px 0 6px;
    break-after: avoid;
  }}
  table {{
    width: 100%;
    border-collapse: collapse;
    margin: 6px 0 9px;
    font-size: 8.5pt;
  }}
  th {{
    background: #0f2744;
    color: #ffffff;
    text-align: left;
    padding: 5px 7px;
  }}
  td {{
    border: 1px solid #cbd5e1;
    padding: 4.5px 7px;
    vertical-align: top;
  }}
  tr:nth-child(even) td {{
    background: #f8fafc;
  }}
  .callout {{
    border-left: 4px solid #0f766e;
    background: #f0fdfa;
    padding: 9px 12px;
    border-radius: 0 6px 6px 0;
    margin: 10px 0;
    break-inside: avoid;
  }}
  .callout-warn {{
    border-left-color: #b45309;
    background: #fffbeb;
  }}
  .diagram-wrap {{
    margin: 10px 0 12px;
    break-inside: avoid;
  }}
  ul, ol {{
    margin: 4px 0 10px;
    padding-left: 18px;
  }}
  li {{
    margin-bottom: 4px;
  }}
  .page-break {{
    page-break-before: always;
  }}
</style>
</head>
<body>
  <div class="hero">
    <div class="eyebrow">Blueprint &amp; Studi Kasus Otomatisasi SNOC &bull; PT Transcosmos Indonesia</div>
    <h1>Otomatisasi Terpadu NOC, SOC &amp; SNOC Berbasis Guardrail</h1>
    <p>Kandidat: Eka Prasetyo (S1 Teknik Informatika) &bull; Fokus: Menurunkan Alert Fatigue, Korelasi Lintas Domain, Anti-Outage, dan Kesiapan Audit ISO 27001</p>
  </div>

  <h2>1. Latar Belakang Masalah Manual di Operasi BPO 24/7</h2>
  <p>
    Pada lingkungan <em>Customer Experience</em> (CX) dan BPO multi-klien (seperti Semarang Site &amp; HQ Jakarta), infrastruktur TI adalah mesin produksi.
    Ketika proses deteksi NOC dan keamanan SOC dijalankan terpisah secara manual, muncul empat hambatan kritis:
  </p>
  <ul>
    <li><strong>Alert Fatigue &amp; Tiket Kembar:</strong> 1 insiden <em>brute-force</em> membanjiri layar L1 dengan puluhan alert berulang; L1 menyalin tiket secara manual sehingga insiden penting berisiko terlewat.</li>
    <li><strong>Silo Titik Buta NOC vs SOC:</strong> NOC melihat CPU 98% dan hendak me-restart server, padahal akar masalahnya serangan yang baru berhasil masuk (restart menghilangkan bukti forensik di RAM).</li>
    <li><strong>Risiko Salah Blokir (Self-Inflicted Outage):</strong> Skrip auto-block tanpa <em>allowlist</em> dapat memblokir IP NAT kantor atau VPN mitra dan melumpuhkan ratusan agen sekaligus.</li>
    <li><strong>Keterlambatan Temuan Audit ISO 27001:</strong> Agen Wazuh/EDR yang mati diam-diam, deviasi <em>hardening</em> SSH, dan serah terima <em>shift</em> lisan sering baru terungkap menjelang audit.</li>
  </ul>

  <h2>2. Arsitektur Solusi Otomatisasi SNOC-Flow</h2>
  <div class="diagram-wrap">
    {SVG_ARCHITECTURE}
  </div>

  <div class="callout callout-warn">
    <strong>Prinsip Kejujuran Kandidat di Hadapan Manager &amp; GM:</strong>
    Saya membangun purwarupa suite SNOC-Flow ini menggunakan Python/FastAPI, Ansible, dan Docker sebagai bukti arsitektur operasional yang terukur. Untuk perangkat produksi spesifik seperti FortiGate atau konsol SIEM enterprise tertentu yang belum saya operasikan langsung, saya siap mempelajarinya cepat lewat SOP dan kolaborasi L2 senior.
  </div>

  <div class="page-break"></div>

  <h2>3. Enam Studi Kasus Nyata &amp; Kesiapan Produksi (v3.0)</h2>
  <table>
    <thead>
      <tr>
        <th style="width:18%;">Case Problem</th>
        <th style="width:27%;">Proses Manual Sebelumnya</th>
        <th style="width:33%;">Otomasi SNOC-Flow</th>
        <th style="width:22%;">Dampak Terukur</th>
      </tr>
    </thead>
    <tbody>
      <tr>
        <td><strong>Case 1: Badai 25 Alert Beruntun</strong></td>
        <td>L1 menerima 25 alert terpisah dan mencatat tiket kembar di GLPI (~45 menit triase manual).</td>
        <td>Kunci hash 10-menit <code>sha256(site|host|rule|win)</code> mengompresi 25 alert ke 2 tiket + Runbook &amp; Asset Owner.</td>
        <td><strong>92% reduksi noise L1</strong>; fokus langsung ke penyelesaian.</td>
      </tr>
      <tr>
        <td><strong>Case 2: NOC CPU 98% + SOC Brute-Force Sukses</strong></td>
        <td>NOC hendak me-restart server karena aplikasi lambat; SOC telat tahu ada akun kompromi.</td>
        <td>Korelasi silang jendela &lt;15 menit menyatukan keduanya menjadi <strong>1 Tiket P1 SNOC Correlated</strong>.</td>
        <td><strong>MTTD korelasi &lt;1 menit</strong>; bukti RAM tidak terhapus.</td>
      </tr>
      <tr>
        <td><strong>Case 3: Salah Blokir IP NAT Kantor</strong></td>
        <td>Auto-block mentah memblokir <code>103.10.20.1</code> dan memutus koneksi 150+ agen BPO.</td>
        <td>Guardrail menolak blokir Allowlist otomatis; IP penyerang menunggu Approval Supervisor + TTL + 1-Klik Rollback.</td>
        <td><strong>0 outage salah blokir</strong>; akuntabilitas penuh.</td>
      </tr>
      <tr>
        <td><strong>Case 4: Agen Mati, Drift &amp; Handover</strong></td>
        <td>Agen endpoint mati dan celah <code>PermitRootLogin</code> baru ketahuan saat audit tahunan.</td>
        <td>Pemantauan heartbeat &amp; Ansible <code>--check</code> otomatis membuka tiket + draf handover 5-poin konfirmasi tertulis.</td>
        <td><strong>Kesiapan bukti audit ISO 27001 24/7</strong>.</td>
      </tr>
      <tr>
        <td><strong>Case 5: TTL Lupa Dicabut, SLA Breach &amp; GLPI Down</strong></td>
        <td>Blokir IP tertinggal permanen, tiket P2 diam-diam lewat SLA, dan alert gagal kirim hilang selamanya.</td>
        <td><strong>Watchdog Otonom</strong> auto-revert TTL habis, kirim eskalasi ChatOps, &amp; tampung gagal kirim ke <strong>DLQ Replay 1-Klik</strong>.</td>
        <td><strong>0 blokir tertinggal &bull; 0 alert hilang</strong>.</td>
      </tr>
      <tr>
        <td><strong>Case 6: Mute Patching, Threat Intel &amp; RCA Ledger</strong></td>
        <td>Alert patching memicu noise L1; cek IP &amp; histori RCA dilakukan manual berulang.</td>
        <td><strong>Maintenance Mute Window</strong>, <strong>YAML Playbooks</strong> (Threat Intel + Diagnostik NOC) &amp; <strong>RCA SHA-256 Ledger</strong>.</td>
        <td><strong>Triase cepat, aman PII &amp; terstandar Git</strong>.</td>
      </tr>
    </tbody>
  </table>

  <p style="font-size:8.4pt;margin:4px 0 6px;">
    <strong>Arsitektur Siap Produksi (v3.0):</strong> Playbook YAML deklaratif (<code>workflows/snoc_playbooks.yml</code>), mode <code>DRY_RUN</code> vs <code>LIVE</code>, Anti-SSRF, CSRF Origin Check, Webhook Replay Protection, opsi <em>Four-Eyes</em>, Prometheus <code>/metrics</code>, kontainer non-root PostgreSQL 16 + Redis + RabbitMQ (<code>docker-compose.prod.yml</code>), &amp; uji restore ISO 27001.
  </p>

  <h2>4. Rencana Implementasi Aman 30-60-90 Hari</h2>
  <table>
    <thead>
      <tr>
        <th style="width:22%;">Fase</th>
        <th style="width:48%;">Aktivitas Teknis &amp; Proses</th>
        <th style="width:30%;">Output &amp; Guardrail</th>
      </tr>
    </thead>
    <tbody>
      <tr>
        <td><strong>Hari 1–30: Assess &amp; Allowlist</strong></td>
        <td>Shadowing semua shift; inventarisasi CMDB &amp; daftar Allowlist kritis (NAT, VPN, DC, Monitor); petakan Top-10 alert paling berisik.</td>
        <td>Baseline KPI &amp; daftar Allowlist terverifikasi Manager.</td>
      </tr>
      <tr>
        <td><strong>Hari 31–60: Read-Only &amp; Standard</strong></td>
        <td>Jalankan pipeline deduplikasi &amp; pengayaan tiket GLPI mode <em>read-only</em>; seragamkan template handover 5-poin; jadwal Ansible <code>--check</code>.</td>
        <td>Noise turun terukur tanpa risiko blokir otomatis.</td>
      </tr>
      <tr>
        <td><strong>Hari 61–90: Guarded Pilot &amp; Audit</strong></td>
        <td>Aktifkan antrean approval blokir IP/isolasi EDR untuk Supervisor/Manager (TTL + rollback); lakukan 1x Tabletop Exercise &amp; review KPI.</td>
        <td>Laporan bulanan SLA, MTTR &amp; audit siap tunjuk GM.</td>
      </tr>
    </tbody>
  </table>

  <h2>5. Panduan Demo Live 5 Menit untuk Wawancara User (Manager &amp; GM)</h2>
  <ol>
    <li><strong>Buka Overview Simulator (Menit 1–2):</strong> Jalankan <em>Simulasi 1</em> (25 alert &rarr; 2 tiket) lalu <em>Simulasi 2</em>, dan buka laci tiket untuk memperlihatkan korelasi silang <strong>P1 SNOC</strong> serta tautan Runbook otomatis.</li>
    <li><strong>Tunjukkan Guardrail Keselamatan (Menit 3):</strong> Jalankan <em>Simulasi 3</em>, buka tab <strong>Guardrail &amp; Allowlist</strong> untuk menunjukkan penolakan blokir IP NAT <code>103.10.20.1</code> dan alur <em>Approve &rarr; Rollback 1-Klik</em> untuk IP penyerang.</li>
    <li><strong>Tunjukkan Watchdog, Audit &amp; Kepemimpinan (Menit 4–5):</strong> Jalankan <em>Simulasi 4 &amp; 5</em>, konfirmasi draf <em>shift handover</em> secara tertulis, lalu buka tab <strong>ISO 27001 &amp; Audit Trail</strong> untuk me-<em>replay</em> DLQ 1-klik, melihat notifikasi ChatOps, dan mengunduh laporan kepatuhan.</li>
  </ol>

  <div class="callout">
    <strong>Ringkasan Eksekutif (Kalimat Penutup ke Manager &amp; GM):</strong><br>
    &ldquo;Otomatisasi SNOC bukan berarti menyerahkan keputusan berbahaya ke skrip secara buta. Tujuan sistem ini adalah memangkas kebisingan berulang L1, menyatukan sinyal kinerja dan keamanan sebelum terlambat, melindungi bisnis dari salah blokir lewat guardrail, dan memastikan bukti audit ISO selalu siap.&rdquo;
  </div>
</body>
</html>
"""


def _overlay_headers_and_bookmarks(raw_pdf: Path, out_pdf: Path) -> int:
    reader = PdfReader(str(raw_pdf))
    writer = PdfWriter()
    total = len(reader.pages)
    w, h = A4

    for idx, page in enumerate(reader.pages, start=1):
        packet = io.BytesIO()
        c = canvas.Canvas(packet, pagesize=A4)
        c.setFont("Helvetica", 7.5)
        c.setFillColorRGB(0.38, 0.45, 0.54)
        c.drawString(40, h - 26, "Blueprint Otomatisasi NOC, SOC & SNOC — PT Transcosmos Indonesia")
        c.drawRightString(w - 40, h - 26, "Studi Kasus Eka Prasetyo")
        c.drawString(40, 22, "Dokumen Arsitektur & Demo Wawancara User (Manager / GM)")
        c.drawRightString(w - 40, 22, f"Halaman {idx} dari {total}")
        c.save()

        packet.seek(0)
        overlay = PdfReader(packet).pages[0]
        page.merge_page(overlay)
        writer.add_page(page)

    writer.add_outline_item("1. Masalah Manual & Arsitektur SNOC-Flow", 0)
    if total > 1:
        writer.add_outline_item("2. 4 Studi Kasus & Roadmap 30-60-90 Hari", 1)

    with open(out_pdf, "wb") as f:
        writer.write(f)
    return total


def build_pdf() -> int:
    html_file = DOCS_DIR / "_build_blueprint.html"
    raw_pdf = DOCS_DIR / "_build_blueprint_raw.pdf"

    html_file.write_text(HTML_TEMPLATE, encoding="utf-8")
    file_url = html_file.resolve().as_uri()
    cmd = [
        CHROME_EXE,
        "--headless",
        "--disable-gpu",
        "--no-sandbox",
        "--no-pdf-header-footer",
        f"--print-to-pdf={raw_pdf}",
        file_url,
    ]
    res = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if res.returncode != 0 or not raw_pdf.exists():
        print("Chrome headless gagal:", res.stderr)
        return 1

    pages = _overlay_headers_and_bookmarks(raw_pdf, OUT_PDF)
    for tmp in (html_file, raw_pdf):
        if tmp.exists():
            os.remove(tmp)

    print(f"SUKSES: {OUT_PDF.name} ({pages} halaman, {OUT_PDF.stat().st_size / 1024:.1f} KB)")
    return 0


if __name__ == "__main__":
    raise SystemExit(build_pdf())
