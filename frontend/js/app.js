(() => {
  "use strict";

  const DEMO_PASS_HINT = "SnocDemo!2026";
  const t = (key) => (window.SnocI18n ? window.SnocI18n.t(key) : key);
  const TAB_META = {
    overview: { titleKey: "tab_overview_title", subKey: "tab_overview_sub" },
    tickets: { titleKey: "tab_tickets_title", subKey: "tab_tickets_sub" },
    guardrails: { titleKey: "tab_guardrails_title", subKey: "tab_guardrails_sub" },
    ops: { titleKey: "tab_ops_title", subKey: "tab_ops_sub" },
    compliance: { titleKey: "tab_compliance_title", subKey: "tab_compliance_sub" },
    playbooks: { titleKey: "tab_playbooks_title", subKey: "tab_playbooks_sub" },
    fullstack: { titleKey: "tab_fullstack_title", subKey: "tab_fullstack_sub" },
    enterprise: { titleKey: "tab_enterprise_title", subKey: "tab_enterprise_sub" },
    connectors: { titleKey: "tab_connectors_title", subKey: "tab_connectors_sub" },
    admin: { titleKey: "tab_admin_title", subKey: "tab_admin_sub" },
    soc: { titleKey: "tab_soc_title", subKey: "tab_soc_sub" },
  };

  let liveEventSource = null;

  const state = {
    user: null,
    activeTab: "overview",
    siteFilter: "ALL",
    tickets: [],
    selectedTicketId: null,
    lastFocusedBeforeDrawer: null,
  };

  const el = (id) => document.getElementById(id);

  function getCookie(name) {
    const prefix = `${encodeURIComponent(name)}=`;
    for (const part of document.cookie.split(";")) {
      const trimmed = part.trim();
      if (trimmed.startsWith(prefix)) {
        return decodeURIComponent(trimmed.slice(prefix.length));
      }
    }
    return "";
  }

  function showToast(message, isError = false) {
    const region = el("toast-region");
    const toast = document.createElement("div");
    toast.className = isError ? "toast toast-error" : "toast";
    toast.textContent = message;
    region.appendChild(toast);
    window.setTimeout(() => {
      toast.remove();
    }, 4500);
  }

  function makeBadge(text, variant = "neutral") {
    const span = document.createElement("span");
    span.className = `badge badge-${variant}`;
    span.textContent = text;
    return span;
  }

  function severityVariant(sev) {
    if (sev === "P1") return "danger";
    if (sev === "P2") return "warn";
    if (sev === "P3") return "info";
    return "neutral";
  }

  function statusVariant(st) {
    if (st === "RESOLVED" || st === "CONFIRMED" || st === "ONLINE" || st === "COMPLIANT" || st === "SUCCESS" || st === "APPROVED_EXECUTED" || st === "REPLAYED" || st === "SENT" || st === "DRY_RUN_LOGGED") {
      return "success";
    }
    if (st === "PENDING_APPROVAL" || st === "PENDING_CONFIRMATION" || st === "ACKNOWLEDGED" || st === "MITIGATED" || st === "PENDING") {
      return "warn";
    }
    if (st === "EXPIRED_AUTO_REVERTED") {
      return "info";
    }
    if (st === "BLOCKED_BY_ALLOWLIST" || st === "OPEN" || st === "OFFLINE" || st === "DRIFT_DETECTED" || st === "DENIED" || st === "BLOCKED" || st === "FAILED_TO_DLQ") {
      return "danger";
    }
    return "neutral";
  }

  async function apiFetch(path, options = {}, retryAuth = true) {
    const method = (options.method || "GET").toUpperCase();
    const csrfHeaders = {};
    if (method !== "GET" && method !== "HEAD" && method !== "OPTIONS") {
      const csrf = getCookie("snoc_csrf_token");
      if (csrf) csrfHeaders["X-CSRF-Token"] = csrf;
    }

    const fetchOpts = {
      credentials: "same-origin",
      headers: {
        "Content-Type": "application/json",
        ...csrfHeaders,
        ...(options.headers || {}),
      },
      ...options,
    };

    const res = await fetch(path, fetchOpts);
    if (res.status === 401 && retryAuth && !path.startsWith("/api/v1/auth/")) {
      const refreshHeaders = {};
      const csrf = getCookie("snoc_csrf_token");
      if (csrf) refreshHeaders["X-CSRF-Token"] = csrf;
      const refreshRes = await fetch("/api/v1/auth/refresh", {
        method: "POST",
        credentials: "same-origin",
        headers: refreshHeaders,
      });
      if (refreshRes.ok) {
        return apiFetch(path, options, false);
      }
      handleSessionExpired();
      throw new Error("Sesi berakhir, silakan masuk kembali.");
    }

    const contentType = res.headers.get("content-type") || "";
    const payload = contentType.includes("application/json") ? await res.json() : await res.text();
    if (!res.ok) {
      const msg = typeof payload === "object" && payload && payload.error ? payload.error : `HTTP ${res.status}`;
      throw new Error(msg);
    }
    return payload;
  }

  function handleSessionExpired() {
    if (liveEventSource) {
      liveEventSource.close();
      liveEventSource = null;
    }
    document.body.classList.remove("wallboard-mode");
    el("live-stream-badge").textContent = "SSE: OFF";
    state.user = null;
    el("app-shell").classList.add("hidden");
    el("login-view").classList.remove("hidden");
    closeTicketDrawer();
  }

  function applyTheme(theme) {
    document.documentElement.setAttribute("data-theme", theme);
    localStorage.setItem("snoc_theme", theme);
    el("theme-toggle-btn").textContent = theme === "dark" ? t("theme_light") : t("theme_dark");
  }

  function switchTab(tabName) {
    state.activeTab = tabName;
    document.querySelectorAll(".nav-item").forEach((btn) => {
      const active = btn.dataset.tab === tabName;
      btn.classList.toggle("active", active);
      btn.setAttribute("aria-selected", active ? "true" : "false");
    });
    document.querySelectorAll(".tab-panel").forEach((panel) => {
      panel.classList.toggle("hidden", panel.id !== `tab-${tabName}`);
      panel.classList.toggle("active", panel.id === `tab-${tabName}`);
    });
    const meta = TAB_META[tabName] || TAB_META.overview;
    el("page-title").textContent = t(meta.titleKey);
    el("page-subtitle").textContent = t(meta.subKey);
    closeMobileNav();
  }

  function openMobileNav() {
    el("sidebar").classList.add("open");
    el("mobile-nav-backdrop").classList.remove("hidden");
  }

  function closeMobileNav() {
    el("sidebar").classList.remove("open");
    el("mobile-nav-backdrop").classList.add("hidden");
  }

  function siteQueryParam() {
    if (!state.user || state.user.site_code !== "ALL") return "";
    return `?site=${encodeURIComponent(state.siteFilter)}`;
  }

  function renderSummary(summary) {
    const isEn = window.SnocI18n && window.SnocI18n.getLang() === "en";
    el("exec-mode-badge").textContent = `MODE: ${summary.execution_mode || "DRY_RUN"}`;
    el("kpi-noise").textContent = `${summary.noise_reduction_pct}%`;
    el("kpi-noise-sub").textContent = isEn
      ? `${summary.deduplicated_alerts} of ${summary.total_alerts} alerts compressed`
      : `${summary.deduplicated_alerts} dari ${summary.total_alerts} alert dikompresi`;

    el("kpi-p1p2").textContent = String(summary.active_p1_p2);
    el("kpi-p1p2-sub").textContent = isEn
      ? `${summary.correlated_snoc_incidents} SNOC • ${summary.sla_breached_count || 0} SLA breached`
      : `${summary.correlated_snoc_incidents} SNOC • ${summary.sla_breached_count || 0} SLA breach`;

    el("kpi-guardrail").textContent = String(summary.pending_guardrails);
    el("kpi-guardrail-sub").textContent = isEn
      ? `${summary.blocked_allowlist_saves} allowlist saves • ${summary.dlq_pending_count || 0} DLQ`
      : `${summary.blocked_allowlist_saves} allowlist save • ${summary.dlq_pending_count || 0} DLQ`;

    el("kpi-audit").textContent = `${summary.audit_readiness_pct}%`;
    el("kpi-audit-sub").textContent = isEn
      ? `${summary.online_agents}/${summary.total_assets} agents online • handover ${summary.handover_compliance_pct}%`
      : `${summary.online_agents}/${summary.total_assets} agen online • handover ${summary.handover_compliance_pct}%`;

    el("nav-badge-tickets").textContent = String(summary.open_tickets);
    el("nav-badge-guardrails").textContent = String(summary.pending_guardrails);
    el("nav-badge-vulns").textContent = String(summary.vulns_critical_high || 0);
    el("nav-badge-shadow").textContent = String(summary.shadow_assets_unmanaged || 0);
    el("nav-badge-connectors").textContent = String(summary.connectors_active || 0);

    el("kpi-mtta-mttr").textContent = `${summary.mtta_minutes || 0} / ${summary.mttr_minutes || 0}`;
    el("kpi-mtta-mttr-sub").textContent = isEn
      ? `MTTD ${summary.mttd_minutes || 0}m • OLA ${summary.ola_compliance_pct || 100}%`
      : `MTTD ${summary.mttd_minutes || 0} mnt • OLA ${summary.ola_compliance_pct || 100}%`;

    el("kpi-sla-pct").textContent = `${summary.sla_compliance_pct || 100}%`;
    el("kpi-sla-sub").textContent = isEn
      ? `${summary.sla_breached_count || 0} tickets breached SLA`
      : `${summary.sla_breached_count || 0} tiket melewati SLA`;

    el("kpi-monitors").textContent = `${summary.monitors_healthy || 0}/${summary.monitors_total || 0}`;
    el("kpi-monitors-sub").textContent = isEn
      ? `${summary.monitors_down || 0} targets down/degraded`
      : `${summary.monitors_down || 0} target down/degraded`;

    el("kpi-vulns-capa").textContent = `${summary.vulns_critical_high || 0} / ${summary.capa_open || 0}`;
    el("kpi-vulns-capa-sub").textContent = isEn
      ? `${summary.capa_overdue || 0} CAPA overdue • ${summary.vulns_sla_breached || 0} CVEs past SLA`
      : `${summary.capa_overdue || 0} CAPA overdue • ${summary.vulns_sla_breached || 0} CVE lewat SLA`;
  }

  function renderTickets(tickets) {
    state.tickets = tickets;
    const tbody = el("tickets-tbody");
    tbody.replaceChildren();

    const emptyEl = el("tickets-empty");
    const wrapEl = el("tickets-table-wrap");
    if (!tickets.length) {
      emptyEl.classList.remove("hidden");
      wrapEl.classList.add("hidden");
      return;
    }
    emptyEl.classList.add("hidden");
    wrapEl.classList.remove("hidden");

    for (const ticket of tickets) {
      const tr = document.createElement("tr");

      const tdCode = document.createElement("td");
      tdCode.className = "tabular";
      const codeStrong = document.createElement("strong");
      codeStrong.textContent = ticket.ticket_code;
      const siteSub = document.createElement("span");
      siteSub.className = "cell-sub";
      siteSub.textContent = ticket.site_code;
      tdCode.append(codeStrong, siteSub);

      const tdCat = document.createElement("td");
      tdCat.appendChild(makeBadge(ticket.category, ticket.category === "SNOC_CORRELATED" ? "danger" : "info"));

      const tdSev = document.createElement("td");
      tdSev.appendChild(makeBadge(ticket.severity, severityVariant(ticket.severity)));

      const tdHost = document.createElement("td");
      const hostStrong = document.createElement("strong");
      hostStrong.textContent = ticket.host;
      const vlanSub = document.createElement("span");
      vlanSub.className = "cell-sub";
      vlanSub.textContent = ticket.client_vlan;
      tdHost.append(hostStrong, vlanSub);

      const tdTitle = document.createElement("td");
      const titleText = document.createElement("span");
      titleText.textContent = ticket.title;
      const rbSub = document.createElement("span");
      rbSub.className = "cell-sub";
      rbSub.textContent = `${ticket.runbook_ref} • Owner: ${ticket.asset_owner}`;
      tdTitle.append(titleText, rbSub);

      const tdCount = document.createElement("td");
      tdCount.className = "tabular";
      tdCount.textContent = `${ticket.event_count} ${t("js_events_unit")}`;

      const tdStatus = document.createElement("td");
      tdStatus.appendChild(makeBadge(ticket.status, statusVariant(ticket.status)));
      if (ticket.sla_breached) {
        const slaGap = document.createElement("span");
        slaGap.className = "cell-sub";
        slaGap.appendChild(makeBadge("SLA BREACHED", "danger"));
        tdStatus.appendChild(slaGap);
      }

      const tdAct = document.createElement("td");
      const openBtn = document.createElement("button");
      openBtn.type = "button";
      openBtn.className = "btn btn-secondary btn-sm";
      openBtn.textContent = t("js_btn_details");
      openBtn.addEventListener("click", () => openTicketDrawer(ticket.id));
      tdAct.appendChild(openBtn);

      tr.append(tdCode, tdCat, tdSev, tdHost, tdTitle, tdCount, tdStatus, tdAct);
      tbody.appendChild(tr);
    }
  }

  function renderGuardrails(actions, allowlist) {
    const tbody = el("guardrails-tbody");
    tbody.replaceChildren();
    const emptyEl = el("guardrails-empty");
    const wrapEl = el("guardrails-table-wrap");

    if (!actions.length) {
      emptyEl.classList.remove("hidden");
      wrapEl.classList.add("hidden");
    } else {
      emptyEl.classList.add("hidden");
      wrapEl.classList.remove("hidden");
      const canDecide = state.user && (state.user.role === "SUPERVISOR" || state.user.role === "MANAGER");

      for (const item of actions) {
        const tr = document.createElement("tr");

        const tdTarget = document.createElement("td");
        const actStrong = document.createElement("strong");
        actStrong.textContent = item.target;
        const typeSub = document.createElement("span");
        typeSub.className = "cell-sub";
        typeSub.textContent = `${item.action_type} — ${item.reason}`;
        tdTarget.append(actStrong, typeSub);

        const tdSite = document.createElement("td");
        tdSite.textContent = item.site_code;

        const tdTtl = document.createElement("td");
        tdTtl.className = "tabular";
        tdTtl.textContent = `${item.ttl_hours} ${t("js_hr_short")}`;

        const tdStatus = document.createElement("td");
        tdStatus.appendChild(makeBadge(item.status, statusVariant(item.status)));

        const tdDecision = document.createElement("td");
        const reqText = document.createElement("span");
        reqText.textContent = `${t("js_requested_by")}: ${item.requested_by}`;
        const decSub = document.createElement("span");
        decSub.className = "cell-sub";
        decSub.textContent = item.decided_by ? `${item.decided_by}: ${item.decision_note || "-"}` : t("js_awaiting_approval");
        tdDecision.append(reqText, decSub);

        const tdControl = document.createElement("td");
        if (!canDecide) {
          tdControl.appendChild(makeBadge(t("js_spv_only"), "neutral"));
        } else if (item.status === "PENDING_APPROVAL") {
          const btnWrap = document.createElement("div");
          btnWrap.className = "filter-group";
          const approveBtn = document.createElement("button");
          approveBtn.type = "button";
          approveBtn.className = "btn btn-primary btn-sm";
          approveBtn.textContent = t("js_btn_approve");
          approveBtn.addEventListener("click", () => decideGuardrail(item.id, "APPROVE", "Validated by Supervisor"));

          const rejectBtn = document.createElement("button");
          rejectBtn.type = "button";
          rejectBtn.className = "btn btn-secondary btn-sm";
          rejectBtn.textContent = t("js_btn_reject");
          rejectBtn.addEventListener("click", () => decideGuardrail(item.id, "REJECT", "Rejected after log review"));

          btnWrap.append(approveBtn, rejectBtn);
          tdControl.appendChild(btnWrap);
        } else if (item.status === "APPROVED_EXECUTED") {
          const rbBtn = document.createElement("button");
          rbBtn.type = "button";
          rbBtn.className = "btn btn-danger-outline btn-sm";
          rbBtn.textContent = t("js_btn_rollback");
          rbBtn.addEventListener("click", () => decideGuardrail(item.id, "ROLLBACK", "Authorized post-verification rollback"));
          tdControl.appendChild(rbBtn);
        } else {
          tdControl.textContent = "-";
        }

        tr.append(tdTarget, tdSite, tdTtl, tdStatus, tdDecision, tdControl);
        tbody.appendChild(tr);
      }
    }

    const allowBody = el("allowlist-tbody");
    allowBody.replaceChildren();
    const isManager = state.user && state.user.role === "MANAGER";
    for (const entry of allowlist) {
      const tr = document.createElement("tr");
      const tdType = document.createElement("td");
      tdType.appendChild(makeBadge(entry.entry_type, "info"));
      const tdVal = document.createElement("td");
      tdVal.className = "tabular";
      const valStrong = document.createElement("strong");
      valStrong.textContent = entry.value;
      tdVal.appendChild(valStrong);
      const tdDesc = document.createElement("td");
      tdDesc.textContent = entry.description;
      const tdAct = document.createElement("td");
      if (isManager) {
        const delBtn = document.createElement("button");
        delBtn.type = "button";
        delBtn.className = "btn btn-danger-outline btn-sm";
        delBtn.textContent = t("js_btn_del");
        delBtn.addEventListener("click", () => deleteAllowlistEntry(entry.id, entry.value));
        tdAct.appendChild(delBtn);
      } else {
        tdAct.textContent = "-";
      }
      tr.append(tdType, tdVal, tdDesc, tdAct);
      allowBody.appendChild(tr);
    }
  }

  function renderOps(assets, handovers) {
    const tbody = el("assets-tbody");
    tbody.replaceChildren();
    for (const asset of assets) {
      const tr = document.createElement("tr");

      const tdHost = document.createElement("td");
      const hStrong = document.createElement("strong");
      hStrong.textContent = asset.hostname;
      const critSub = document.createElement("span");
      critSub.className = "cell-sub";
      critSub.textContent = `Criticality: ${asset.criticality}`;
      tdHost.append(hStrong, critSub);

      const tdIp = document.createElement("td");
      tdIp.className = "tabular";
      tdIp.textContent = `${asset.ip_address} (${asset.site_code})`;

      const tdVlan = document.createElement("td");
      tdVlan.textContent = asset.client_vlan;

      const tdOwner = document.createElement("td");
      tdOwner.textContent = asset.asset_owner;

      const tdAgent = document.createElement("td");
      tdAgent.appendChild(makeBadge(asset.agent_status, statusVariant(asset.agent_status)));

      const tdDrift = document.createElement("td");
      tdDrift.appendChild(makeBadge(asset.drift_status, statusVariant(asset.drift_status)));

      const tdBackup = document.createElement("td");
      tdBackup.appendChild(makeBadge(asset.backup_last_restore_ok ? "RESTORE OK" : "PERLU UJI", asset.backup_last_restore_ok ? "success" : "danger"));

      tr.append(tdHost, tdIp, tdVlan, tdOwner, tdAgent, tdDrift, tdBackup);
      tbody.appendChild(tr);
    }

    const hoContainer = el("handovers-list");
    hoContainer.replaceChildren();
    for (const ho of handovers) {
      const card = document.createElement("div");
      card.className = "handover-item";

      const head = document.createElement("div");
      head.className = "handover-head";
      const title = document.createElement("strong");
      title.textContent = `${ho.site_code}: ${ho.shift_from} → ${ho.shift_to}`;
      head.append(title, makeBadge(ho.status, statusVariant(ho.status)));

      const p1 = document.createElement("div");
      p1.textContent = `Insiden: ${ho.active_incidents_summary}`;
      const p2 = document.createElement("div");
      p2.textContent = `SLA & Change: ${ho.sla_risk_summary} | ${ho.scheduled_changes}`;
      const p3 = document.createElement("div");
      p3.className = "cell-sub";
      p3.textContent = ho.confirmed_by
        ? `Dikonfirmasi tertulis oleh ${ho.confirmed_by}`
        : `Dibuat oleh ${ho.created_by} — menunggu konfirmasi shift penerima`;

      card.append(head, p1, p2, p3);

      if (ho.status === "PENDING_CONFIRMATION") {
        const confirmBtn = document.createElement("button");
        confirmBtn.type = "button";
        confirmBtn.className = "btn btn-primary btn-sm";
        confirmBtn.textContent = "Konfirmasi Terima Handover (Tertulis)";
        confirmBtn.addEventListener("click", () => confirmHandover(ho.id));
        card.appendChild(confirmBtn);
      }
      hoContainer.appendChild(card);
    }
  }

  function renderCompliance(report, audits) {
    el("compliance-markdown-preview").textContent = report.markdown_report;

    const tbody = el("audit-tbody");
    tbody.replaceChildren();
    for (const log of audits) {
      const tr = document.createElement("tr");

      const tdTime = document.createElement("td");
      tdTime.className = "tabular";
      tdTime.textContent = String(log.created_at).replace("T", " ").slice(0, 19);

      const tdActor = document.createElement("td");
      tdActor.textContent = `${log.actor_email} (${log.actor_role})`;

      const tdSite = document.createElement("td");
      tdSite.textContent = log.site_code;

      const tdAct = document.createElement("td");
      tdAct.textContent = log.action;

      const tdRes = document.createElement("td");
      tdRes.textContent = `${log.resource_type}: ${log.resource_id}`;

      const tdOutcome = document.createElement("td");
      tdOutcome.appendChild(makeBadge(log.outcome, statusVariant(log.outcome)));

      tr.append(tdTime, tdActor, tdSite, tdAct, tdRes, tdOutcome);
      tbody.appendChild(tr);
    }
  }

  function renderDlqAndNotifications(dlqs, notifs) {
    const dlqEmpty = el("dlq-empty");
    const dlqList = el("dlq-list");
    dlqList.replaceChildren();
    if (!dlqs.length) {
      dlqEmpty.classList.remove("hidden");
    } else {
      dlqEmpty.classList.add("hidden");
      const canReplay = state.user && (state.user.role === "SUPERVISOR" || state.user.role === "MANAGER");
      for (const item of dlqs) {
        const card = document.createElement("div");
        card.className = "handover-item";
        const head = document.createElement("div");
        head.className = "handover-head";
        const title = document.createElement("strong");
        title.textContent = `#${item.id} ${item.target_system} (${item.event_type})`;
        head.append(title, makeBadge(item.status, statusVariant(item.status)));

        const errLine = document.createElement("div");
        errLine.textContent = item.error_message;
        const meta = document.createElement("div");
        meta.className = "cell-sub";
        meta.textContent = `Site: ${item.site_code} • Percobaan: ${item.retry_count}`;
        card.append(head, errLine, meta);

        if (canReplay && item.status === "PENDING") {
          const btn = document.createElement("button");
          btn.type = "button";
          btn.className = "btn btn-primary btn-sm";
          btn.textContent = "Replay 1-Klik";
          btn.addEventListener("click", () => replayDlq(item.id));
          card.appendChild(btn);
        }
        dlqList.appendChild(card);
      }
    }

    const notifList = el("notif-list");
    notifList.replaceChildren();
    if (!notifs.length) {
      const emptyNote = document.createElement("div");
      emptyNote.className = "handover-item";
      emptyNote.textContent = "Belum ada notifikasi ChatOps keluar pada filter ini.";
      notifList.appendChild(emptyNote);
    } else {
      for (const n of notifs) {
        const card = document.createElement("div");
        card.className = "handover-item";
        const head = document.createElement("div");
        head.className = "handover-head";
        const title = document.createElement("strong");
        title.textContent = n.title;
        head.append(title, makeBadge(`${n.delivery_mode}: ${n.status}`, statusVariant(n.status)));
        const body = document.createElement("div");
        body.textContent = n.summary;
        const meta = document.createElement("div");
        meta.className = "cell-sub";
        meta.textContent = `${n.channel} • ${n.site_code} • ${String(n.created_at).replace("T", " ").slice(0, 19)}`;
        card.append(head, body, meta);
        notifList.appendChild(card);
      }
    }
  }

  async function refreshAllData() {
    const errBanner = el("global-error-banner");
    errBanner.classList.add("hidden");
    el("tickets-skeleton").classList.remove("hidden");

    const q = siteQueryParam();
    const sev = el("ticket-severity-filter").value;
    const cat = el("ticket-category-filter").value;
    const search = el("ticket-search").value.trim();

    const tParams = new URLSearchParams();
    if (state.user && state.user.site_code === "ALL") tParams.set("site", state.siteFilter);
    if (sev !== "ALL") tParams.set("severity", sev);
    if (cat !== "ALL") tParams.set("category", cat);
    if (search) tParams.set("search", search);
    const ticketUrl = `/api/v1/tickets${tParams.toString() ? `?${tParams.toString()}` : ""}`;

    try {
      const [summary, tickets, guardrails, allowlist, assets, handovers, report, audits, dlqs, notifs] = await Promise.all([
        apiFetch(`/api/v1/dashboard/summary${q}`),
        apiFetch(ticketUrl),
        apiFetch(`/api/v1/guardrails${q}`),
        apiFetch("/api/v1/allowlist"),
        apiFetch(`/api/v1/ops/assets${q}`),
        apiFetch(`/api/v1/ops/handovers${q}`),
        apiFetch(`/api/v1/ops/compliance-report${q}`),
        apiFetch(`/api/v1/audit-logs${q}`),
        apiFetch(`/api/v1/ops/dlq${q}`),
        apiFetch(`/api/v1/ops/notifications${q}`),
      ]);

      renderSummary(summary);
      renderTickets(tickets);
      renderGuardrails(guardrails, allowlist);
      renderOps(assets, handovers);
      renderCompliance(report, audits);
      renderDlqAndNotifications(dlqs, notifs);

      const [maintList, wfData, ledgerList] = await Promise.all([
        apiFetch(`/api/v1/ops/maintenance${q}`),
        apiFetch("/api/v1/workflows"),
        apiFetch(`/api/v1/ledger${q}`),
      ]);
      renderMaintenanceWindows(maintList);
      renderPlaybooksAndLedger(wfData, ledgerList);

      const [monitors, vulns, capas, roster] = await Promise.all([
        apiFetch(`/api/v1/monitors${q}`),
        apiFetch(`/api/v1/vulnerabilities${q}`),
        apiFetch(`/api/v1/capa${q}`),
        apiFetch(`/api/v1/ops/roster${q}`),
      ]);
      renderFullstackV4(monitors, vulns, capas, roster);

      const [changes, shadows, connectors, analytics, topo, policies, ssoMeta] = await Promise.all([
        apiFetch(`/api/v1/changes${q}`),
        apiFetch(`/api/v1/ops/shadow-assets${q}`),
        apiFetch(`/api/v1/connectors${q}`),
        apiFetch(`/api/v1/analytics/overview${q}`),
        apiFetch(`/api/v1/ops/topology${q}`),
        apiFetch("/api/v1/ops/escalation-policies"),
        apiFetch("/api/v1/auth/sso/providers"),
      ]);
      const isMgr = state.user && state.user.role === "MANAGER";
      const [apiKeys, users, sessions] = isMgr
        ? await Promise.all([
            apiFetch("/api/v1/auth/api-keys"),
            apiFetch("/api/v1/auth/users"),
            apiFetch("/api/v1/auth/sessions"),
          ])
        : [[], [], []];
      renderEnterpriseV5(changes, shadows, apiKeys);
      renderConnectorsV6(connectors);
      renderAnalyticsCharts(analytics);
      renderCmdbTopology(topo);
      renderAdminV7(policies, ssoMeta, users, sessions);

      const monthEl = el("soc-report-month");
      const monthParam = monthEl && monthEl.value ? `&month=${encodeURIComponent(monthEl.value)}` : "";
      const [mitreData, tuningData, pubAssets, callTree, serviceReqs, rawAlerts, monthlyRep] = await Promise.all([
        apiFetch(`/api/v1/soc/mitre-matrix${q}`),
        apiFetch(`/api/v1/soc/rule-tuning${q}`),
        apiFetch(`/api/v1/soc/public-assets${q}`),
        apiFetch(`/api/v1/soc/call-tree${q}`),
        apiFetch(`/api/v1/soc/service-requests${q}`),
        apiFetch(`/api/v1/soc/hunt/alerts${q ? `${q}&limit=40` : "?limit=40"}`),
        apiFetch(`/api/v1/soc/reports/monthly${q ? `${q}${monthParam}` : (monthParam ? `?${monthParam.slice(1)}` : "")}`),
      ]);
      renderSocMaturityV8(mitreData, tuningData, pubAssets, callTree, serviceReqs, rawAlerts, monthlyRep);
    } catch (err) {
      el("global-error-text").textContent = err.message;
      errBanner.classList.remove("hidden");
    } finally {
      el("tickets-skeleton").classList.add("hidden");
    }
  }

  async function openTicketDrawer(ticketId) {
    state.lastFocusedBeforeDrawer = document.activeElement;
    state.selectedTicketId = ticketId;
    try {
      const data = await apiFetch(`/api/v1/tickets/${ticketId}`);
      const tick = data.ticket;
      el("drawer-ticket-code").textContent = `${tick.ticket_code} • ${tick.severity} • ${tick.category}`;
      el("drawer-ticket-title").textContent = tick.title;
      el("drawer-host").textContent = `${tick.host} (${tick.client_vlan})`;
      el("drawer-owner").textContent = tick.asset_owner;
      el("drawer-status").textContent = `${tick.status} (SLA ${tick.sla_minutes} ${t("js_min_short")})`;
      el("drawer-events").textContent = `${tick.event_count} ${t("js_events_unit")}`;
      el("drawer-runbook").textContent = tick.runbook_ref;
      el("drawer-mitre-badge").textContent = `MITRE: ${tick.mitre_technique_id || "-"} (${tick.mitre_tactic || "-"})`;
      el("drawer-disp-badge").textContent = tick.triage_disposition || "PENDING";
      el("drawer-disp-badge").className = `badge badge-${tick.triage_disposition === "TRUE_POSITIVE" ? "danger" : (tick.triage_disposition === "FALSE_POSITIVE" ? "warn" : "neutral")}`;
      el("tr-disposition").value = tick.triage_disposition || "PENDING";
      el("tr-tuning-note").value = tick.tuning_note || "";
      el("tr-war-room").value = tick.war_room_url || "";
      el("drawer-copilot-panel").classList.add("hidden");
      el("drawer-copilot-body").replaceChildren();

      const corrBox = el("drawer-correlation-box");
      if (tick.correlation_summary) {
        corrBox.textContent = tick.correlation_summary;
        corrBox.classList.remove("hidden");
      } else {
        corrBox.classList.add("hidden");
      }

      const recallBox = el("drawer-recall-box");
      const changeBox = el("drawer-change-box");
      const enrichBox = el("drawer-enrichment-box");
      const enrichContent = el("drawer-enrichment-content");
      enrichContent.replaceChildren();
      recallBox.classList.add("hidden");
      changeBox.classList.add("hidden");
      enrichBox.classList.add("hidden");

      if (tick.enrichment_json) {
        try {
          const enr = JSON.parse(tick.enrichment_json);
          if (enr.suspected_change) {
            const sc = enr.suspected_change;
            changeBox.textContent = `Suspected Change (${sc.change_code}): ${sc.title} [${sc.commit_or_ref}] — Rollback: ${sc.rollback_plan}`;
            changeBox.classList.remove("hidden");
          }
          if (enr.historical_guidance) {
            const hg = enr.historical_guidance;
            recallBox.textContent = `Rekomendasi Historis Ledger (dari ${hg.from_ticket} • ${hg.rule_id}): ${hg.proven_resolution} [CAPA: ${hg.preventive_capa}]`;
            recallBox.classList.remove("hidden");
          }
          if (enr.matched_workflows && enr.matched_workflows.length) {
            const wfLine = document.createElement("div");
            wfLine.textContent = `${t("js_active_playbooks")}: ${enr.matched_workflows.join(", ")}`;
            enrichContent.appendChild(wfLine);
            enrichBox.classList.remove("hidden");
          }
          if (enr.threat_intel) {
            const ti = enr.threat_intel;
            const tiRow = document.createElement("div");
            const tiBadge = makeBadge(`${ti.ip}: Score ${ti.abuse_score}/100 (${ti.verdict})`, ti.abuse_score >= 80 ? "danger" : "info");
            const tiMeta = document.createElement("span");
            tiMeta.className = "cell-sub";
            tiMeta.textContent = `ASN: ${ti.asn} • ${t("js_reports_30d")}: ${ti.reports_30d} (${ti.source})`;
            tiRow.append(tiBadge, tiMeta);
            enrichContent.appendChild(tiRow);
            enrichBox.classList.remove("hidden");
          }
          if (enr.noc_diagnostics) {
            const nd = enr.noc_diagnostics;
            const ndRow = document.createElement("div");
            const ndTitle = document.createElement("strong");
            ndTitle.textContent = `Snapshot Diagnostik (${nd.mode}): `;
            const ndText = document.createElement("span");
            ndText.textContent = `${nd.findings} | Perintah cek: ${nd.check_command}`;
            const ndNext = document.createElement("span");
            ndNext.className = "cell-sub";
            ndNext.textContent = `Rekomendasi: ${nd.recommended_next_step}`;
            ndRow.append(ndTitle, ndText, ndNext);
            enrichContent.appendChild(ndRow);
            enrichBox.classList.remove("hidden");
          }
        } catch {
          // Ignore malformed enrichment
        }
      }

      const alertList = el("drawer-alerts-list");
      alertList.replaceChildren();
      for (const al of data.alerts) {
        const div = document.createElement("div");
        div.className = "alert-log-item";
        const head = document.createElement("strong");
        head.textContent = `[${al.source_type} / ${al.source_tool}] ${al.rule_id} — ${al.title}`;
        const meta = document.createElement("span");
        meta.className = "cell-sub";
        meta.textContent = `${al.raw_summary} (${al.is_duplicate ? "Deduped" : "Primary"})`;
        div.append(head, meta);
        alertList.appendChild(div);
      }

      el("drawer-backdrop").classList.remove("hidden");
      el("ticket-drawer").classList.remove("hidden");
      el("drawer-close-btn").focus();
    } catch (err) {
      showToast(err.message, true);
    }
  }

  function closeTicketDrawer() {
    el("drawer-backdrop").classList.add("hidden");
    el("ticket-drawer").classList.add("hidden");
    state.selectedTicketId = null;
    if (state.lastFocusedBeforeDrawer && typeof state.lastFocusedBeforeDrawer.focus === "function") {
      state.lastFocusedBeforeDrawer.focus();
    }
  }

  async function decideGuardrail(id, decision, note) {
    try {
      await apiFetch(`/api/v1/guardrails/${id}/decision`, {
        method: "POST",
        body: JSON.stringify({ decision, note }),
      });
      showToast(`Guardrail #${id} berhasil diproses (${decision}).`);
      await refreshAllData();
    } catch (err) {
      showToast(err.message, true);
    }
  }

  async function confirmHandover(id) {
    try {
      await apiFetch(`/api/v1/ops/handovers/${id}/confirm`, {
        method: "POST",
        body: JSON.stringify({ note: "Diterima dan dipahami oleh shift penerima" }),
      });
      showToast("Serah terima shift berhasil dikonfirmasi tertulis.");
      await refreshAllData();
    } catch (err) {
      showToast(err.message, true);
    }
  }

  async function replayDlq(dlqId) {
    try {
      await apiFetch(`/api/v1/ops/dlq/${dlqId}/replay`, { method: "POST" });
      showToast(`DLQ #${dlqId} berhasil di-replay.`);
      await refreshAllData();
    } catch (err) {
      showToast(err.message, true);
    }
  }

  function renderMaintenanceWindows(windows) {
    const container = el("maintenance-list");
    container.replaceChildren();
    if (!windows.length) {
      const empty = document.createElement("div");
      empty.className = "handover-item";
      empty.textContent = "Belum ada jendela maintenance/mute terdaftar.";
      container.appendChild(empty);
      return;
    }
    const canManage = state.user && (state.user.role === "SUPERVISOR" || state.user.role === "MANAGER");
    for (const w of windows) {
      const card = document.createElement("div");
      card.className = "handover-item";
      const head = document.createElement("div");
      head.className = "handover-head";
      const title = document.createElement("strong");
      title.textContent = `${w.site_code} • Target: ${w.target_scope}`;
      head.append(title, makeBadge(w.is_active ? "AKTIF MUTE" : "NONAKTIF", w.is_active ? "warn" : "neutral"));
      const reason = document.createElement("div");
      reason.textContent = w.reason;
      const meta = document.createElement("div");
      meta.className = "cell-sub";
      meta.textContent = `Berakhir: ${String(w.ends_at).replace("T", " ").slice(0, 19)} • Oleh: ${w.created_by}`;
      card.append(head, reason, meta);
      if (canManage && w.is_active) {
        const stopBtn = document.createElement("button");
        stopBtn.type = "button";
        stopBtn.className = "btn btn-danger-outline btn-sm";
        stopBtn.textContent = "Hentikan Mute";
        stopBtn.addEventListener("click", () => cancelMaintenanceWindow(w.id));
        card.appendChild(stopBtn);
      }
      container.appendChild(card);
    }
  }

  function renderPlaybooksAndLedger(wfData, ledgerList) {
    const wfBody = el("workflows-tbody");
    wfBody.replaceChildren();
    for (const wf of wfData.workflows || []) {
      const tr = document.createElement("tr");
      const tdId = document.createElement("td");
      const idStrong = document.createElement("strong");
      idStrong.textContent = wf.id;
      const nameSub = document.createElement("span");
      nameSub.className = "cell-sub";
      nameSub.textContent = wf.name;
      tdId.append(idStrong, nameSub);

      const trig = wf.trigger || {};
      const tdTrig = document.createElement("td");
      tdTrig.textContent = `${trig.source_type || "*"} • Rules: ${(trig.rule_ids || []).join(", ")} (Level ≥ ${trig.min_level || 1})`;

      const tdSteps = document.createElement("td");
      tdSteps.textContent = (wf.steps || []).join(" → ");

      const ga = wf.guarded_action || {};
      const tdAct = document.createElement("td");
      tdAct.appendChild(
        makeBadge(
          ga.propose_guardrail_block ? `Propose ${ga.action_type} (TTL ${ga.ttl_hours}h)` : "Enrich & Notify Only",
          ga.propose_guardrail_block ? "warn" : "info"
        )
      );
      tr.append(tdId, tdTrig, tdSteps, tdAct);
      wfBody.appendChild(tr);
    }
    const yamlEd = el("yaml-editor-input");
    if (yamlEd && document.activeElement !== yamlEd) {
      yamlEd.value = wfData.raw_yaml || "";
    }

    const ledgerBox = el("ledger-list");
    ledgerBox.replaceChildren();
    if (!ledgerList.length) {
      const empty = document.createElement("div");
      empty.className = "handover-item";
      empty.textContent = "Belum ada entri Decision Ledger.";
      ledgerBox.appendChild(empty);
      return;
    }
    for (const item of ledgerList) {
      const card = document.createElement("div");
      card.className = "handover-item";
      const head = document.createElement("div");
      head.className = "handover-head";
      const title = document.createElement("strong");
      title.textContent = `#${item.id} ${item.ticket_code} • ${item.host} (${item.rule_id})`;
      head.append(title, makeBadge(`Hash: ${item.entry_hash.slice(0, 12)}...`, "success"));

      const rca = document.createElement("div");
      rca.textContent = `RCA: ${item.root_cause_5whys}`;
      const res = document.createElement("div");
      res.textContent = `Resolusi: ${item.resolution_action}`;
      const capa = document.createElement("div");
      capa.className = "cell-sub";
      capa.textContent = `CAPA: ${item.preventive_capa} • Dicatat: ${item.recorded_by}`;
      card.append(head, rca, res, capa);
      ledgerBox.appendChild(card);
    }
  }

  async function cancelMaintenanceWindow(winId) {
    try {
      await apiFetch(`/api/v1/ops/maintenance/${winId}`, { method: "DELETE" });
      showToast(`Maintenance Window #${winId} dihentikan.`);
      await refreshAllData();
    } catch (err) {
      showToast(err.message, true);
    }
  }

  async function deleteAllowlistEntry(entryId, val) {
    try {
      await apiFetch(`/api/v1/allowlist/${entryId}`, { method: "DELETE" });
      showToast(`Entri Allowlist ${val} dihapus.`);
      await refreshAllData();
    } catch (err) {
      showToast(err.message, true);
    }
  }

  async function updateVulnStatus(vulnId, statusVal) {
    try {
      await apiFetch(`/api/v1/vulnerabilities/${vulnId}`, {
        method: "PATCH",
        body: JSON.stringify({ status: statusVal }),
      });
      showToast(`Status kerentanan #${vulnId} diperbarui menjadi ${statusVal}.`);
      await refreshAllData();
    } catch (err) {
      showToast(err.message, true);
    }
  }

  async function updateCapaStatus(capaId, nextStatus) {
    try {
      const payload = { status: nextStatus };
      if (nextStatus === "CLOSED") {
        payload.verification_evidence = "Diverifikasi independen oleh Manager via dashboard";
      }
      await apiFetch(`/api/v1/capa/${capaId}`, {
        method: "PATCH",
        body: JSON.stringify(payload),
      });
      showToast(`CAPA #${capaId} diperbarui menjadi ${nextStatus}.`);
      await refreshAllData();
    } catch (err) {
      showToast(err.message, true);
    }
  }

  function renderFullstackV4(monitors, vulns, capas, roster) {
    const monBody = el("monitors-tbody");
    monBody.replaceChildren();
    for (const m of monitors) {
      const tr = document.createElement("tr");
      const tdName = document.createElement("td");
      const nStrong = document.createElement("strong");
      nStrong.textContent = m.name;
      const nSub = document.createElement("span");
      nSub.className = "cell-sub";
      nSub.textContent = m.site_code;
      tdName.append(nStrong, nSub);

      const tdType = document.createElement("td");
      tdType.appendChild(makeBadge(m.target_type, "info"));

      const tdEp = document.createElement("td");
      tdEp.className = "tabular";
      tdEp.textContent = `${m.target_endpoint} (${m.host})`;

      const tdSt = document.createElement("td");
      tdSt.appendChild(makeBadge(m.last_status, m.last_status === "HEALTHY" ? "success" : "danger"));

      const tdLat = document.createElement("td");
      tdLat.className = "tabular";
      tdLat.textContent = m.ssl_days_remaining !== null && m.ssl_days_remaining !== undefined
        ? `${m.last_latency_ms || 0} ms • SSL ${m.ssl_days_remaining} hari`
        : `${m.last_latency_ms || 0} ms`;

      tr.append(tdName, tdType, tdEp, tdSt, tdLat);
      monBody.appendChild(tr);
    }

    const vBody = el("vulns-tbody");
    vBody.replaceChildren();
    const isSpvOrMgr = state.user && (state.user.role === "SUPERVISOR" || state.user.role === "MANAGER");
    const isManager = state.user && state.user.role === "MANAGER";
    for (const v of vulns) {
      const tr = document.createElement("tr");

      const tdCve = document.createElement("td");
      const cStrong = document.createElement("strong");
      cStrong.textContent = v.cve_id;
      const cSub = document.createElement("span");
      cSub.className = "cell-sub";
      cSub.textContent = v.site_code;
      tdCve.append(cStrong, cSub);

      const tdAsset = document.createElement("td");
      tdAsset.textContent = `${v.asset_host} (${v.target_layer})`;

      const tdPkg = document.createElement("td");
      tdPkg.textContent = `${v.scanner_source}: ${v.package_or_resource}`;

      const tdSev = document.createElement("td");
      const sevVar = v.severity === "CRITICAL" ? "danger" : (v.severity === "HIGH" ? "warn" : "info");
      tdSev.appendChild(makeBadge(`${v.severity} (${v.cvss_score})`, sevVar));

      const tdSt = document.createElement("td");
      const stVar = v.status === "VERIFIED_CLOSED" ? "success" : (v.sla_breached ? "danger" : "warn");
      tdSt.appendChild(makeBadge(v.sla_breached ? `${v.status} (SLA BREACH)` : v.status, stVar));

      const tdCtrl = document.createElement("td");
      if (v.status !== "VERIFIED_CLOSED" && isSpvOrMgr) {
        const wrap = document.createElement("div");
        wrap.className = "inline-btn-group";
        const closeBtn = document.createElement("button");
        closeBtn.type = "button";
        closeBtn.className = "btn btn-primary btn-sm";
        closeBtn.textContent = "Verified Closed";
        closeBtn.addEventListener("click", () => updateVulnStatus(v.id, "VERIFIED_CLOSED"));
        wrap.appendChild(closeBtn);
        if (isManager && v.status !== "RISK_ACCEPTED") {
          const raBtn = document.createElement("button");
          raBtn.type = "button";
          raBtn.className = "btn btn-secondary btn-sm";
          raBtn.textContent = "Risk Accept";
          raBtn.addEventListener("click", () => updateVulnStatus(v.id, "RISK_ACCEPTED"));
          wrap.appendChild(raBtn);
        }
        tdCtrl.appendChild(wrap);
      } else {
        tdCtrl.textContent = v.risk_approved_by ? `Approved: ${v.risk_approved_by}` : "-";
      }

      tr.append(tdCve, tdAsset, tdPkg, tdSev, tdSt, tdCtrl);
      vBody.appendChild(tr);
    }

    const capaBox = el("capa-list");
    capaBox.replaceChildren();
    for (const c of capas) {
      const card = document.createElement("div");
      card.className = "handover-item";
      const head = document.createElement("div");
      head.className = "handover-head";
      const t = document.createElement("strong");
      t.textContent = `${c.site_code} • ${c.title}`;
      const bVar = c.status === "CLOSED" ? "success" : (c.status === "OVERDUE" ? "danger" : "warn");
      head.append(t, makeBadge(c.status, bVar));
      const meta = document.createElement("div");
      meta.className = "cell-sub";
      meta.textContent = `PIC: ${c.pic_email} (${c.owner_team}) • Due: ${String(c.due_date).slice(0, 10)}`;
      card.append(head, meta);
      if (c.status !== "CLOSED" && isSpvOrMgr) {
        const capaActions = document.createElement("div");
        capaActions.className = "inline-btn-group";
        if (c.status === "OPEN") {
          const progBtn = document.createElement("button");
          progBtn.type = "button";
          progBtn.className = "btn btn-secondary btn-sm";
          progBtn.textContent = "Mulai Progres";
          progBtn.addEventListener("click", () => updateCapaStatus(c.id, "IN_PROGRESS"));
          capaActions.appendChild(progBtn);
        }
        if (isManager) {
          const btn = document.createElement("button");
          btn.type = "button";
          btn.className = "btn btn-primary btn-sm";
          btn.textContent = "Tandai Closed";
          btn.addEventListener("click", () => updateCapaStatus(c.id, "CLOSED"));
          capaActions.appendChild(btn);
        } else {
          const note = document.createElement("span");
          note.className = "cell-sub";
          note.textContent = "Penutupan butuh verifikasi Manager";
          capaActions.appendChild(note);
        }
        card.appendChild(capaActions);
      }
      capaBox.appendChild(card);
    }

    const rosterBody = el("roster-tbody");
    rosterBody.replaceChildren();
    for (const r of roster) {
      const tr = document.createElement("tr");
      const tdShift = document.createElement("td");
      tdShift.textContent = `${r.site_code} (${r.shift_name})`;
      const tdLeads = document.createElement("td");
      tdLeads.textContent = `L1: ${r.l1_lead} | L2: ${r.l2_specialist}`;
      const tdSpv = document.createElement("td");
      tdSpv.textContent = r.supervisor_oncall;
      const tdChan = document.createElement("td");
      tdChan.textContent = r.escalation_channel;
      tr.append(tdShift, tdLeads, tdSpv, tdChan);
      rosterBody.appendChild(tr);
    }
  }

  async function onboardShadow(shadowId) {
    try {
      const res = await apiFetch(`/api/v1/ops/shadow-assets/${shadowId}/onboard`, {
        method: "POST",
        body: JSON.stringify({
          client_vlan: "VLAN-10-ClientA",
          asset_owner: "Platform & Infra Lead",
          criticality: "HIGH",
        }),
      });
      showToast(`Shadow asset '${res.hostname}' berhasil di-onboard ke CMDB.`);
      await refreshAllData();
    } catch (err) {
      showToast(err.message, true);
    }
  }

  async function revokeApiKey(keyId) {
    try {
      await apiFetch(`/api/v1/auth/api-keys/${keyId}`, { method: "DELETE" });
      showToast(`Service API Key #${keyId} dicabut.`);
      await refreshAllData();
    } catch (err) {
      showToast(err.message, true);
    }
  }

  function renderEnterpriseV5(changes, shadows, apiKeys) {
    const cBody = el("changes-tbody");
    cBody.replaceChildren();
    for (const c of changes) {
      const tr = document.createElement("tr");
      const tdCode = document.createElement("td");
      tdCode.textContent = `${c.change_code} (${c.site_code})`;
      const tdHost = document.createElement("td");
      tdHost.textContent = `${c.change_type} • ${c.target_host}`;
      const tdTitle = document.createElement("td");
      tdTitle.textContent = `${c.title} [${c.commit_or_ref}]`;
      const tdRisk = document.createElement("td");
      tdRisk.appendChild(makeBadge(c.risk_level, c.risk_level === "HIGH" ? "danger" : "info"));
      const tdSt = document.createElement("td");
      tdSt.appendChild(makeBadge(c.status, c.status === "DEPLOYED" ? "success" : "warn"));
      const tdRb = document.createElement("td");
      tdRb.textContent = c.rollback_plan;
      tr.append(tdCode, tdHost, tdTitle, tdRisk, tdSt, tdRb);
      cBody.appendChild(tr);
    }

    const isSpvOrMgr = state.user && (state.user.role === "SUPERVISOR" || state.user.role === "MANAGER");
    const sBody = el("shadow-tbody");
    sBody.replaceChildren();
    for (const s of shadows) {
      const tr = document.createElement("tr");
      const tdHost = document.createElement("td");
      tdHost.textContent = `${s.hostname} (${s.ip_address})`;
      const tdSrc = document.createElement("td");
      tdSrc.textContent = `${s.detected_from_tool} (${s.detection_count}x)`;
      const tdSt = document.createElement("td");
      tdSt.appendChild(makeBadge(s.status, s.status === "UNMANAGED" ? "danger" : "success"));
      const tdAct = document.createElement("td");
      if (s.status === "UNMANAGED" && isSpvOrMgr) {
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "btn btn-primary btn-sm";
        btn.textContent = t("js_btn_onboard");
        btn.addEventListener("click", () => onboardShadow(s.id));
        tdAct.appendChild(btn);
      } else {
        tdAct.textContent = s.resolved_by || "-";
      }
      tr.append(tdHost, tdSrc, tdSt, tdAct);
      sBody.appendChild(tr);
    }

    const akList = el("apikeys-list");
    akList.replaceChildren();
    for (const k of apiKeys) {
      const card = document.createElement("div");
      card.className = "handover-item";
      const head = document.createElement("div");
      head.className = "handover-head";
      const title = document.createElement("strong");
      title.textContent = `${k.name} (${k.key_prefix}...)`;
      const isRevoked = Boolean(k.revoked_at);
      head.append(title, makeBadge(isRevoked ? "REVOKED" : k.scopes, isRevoked ? "danger" : "success"));
      card.appendChild(head);
      if (!isRevoked) {
        const revBtn = document.createElement("button");
        revBtn.type = "button";
        revBtn.className = "btn btn-danger-outline btn-sm";
        revBtn.textContent = "Cabut Key";
        revBtn.addEventListener("click", () => revokeApiKey(k.id));
        card.appendChild(revBtn);
      }
      akList.appendChild(card);
    }
  }

  async function testConnector(connId) {
    try {
      const res = await apiFetch(`/api/v1/connectors/${connId}/test`, { method: "POST" });
      showToast(`Test konektor '${res.slug}': ${res.last_health_status} — ${res.last_health_message || ""}`);
      await refreshAllData();
    } catch (err) {
      showToast(err.message, true);
    }
  }

  async function toggleConnector(connId, nextEnabled) {
    try {
      const res = await apiFetch(`/api/v1/connectors/${connId}`, {
        method: "PATCH",
        body: JSON.stringify({ is_enabled: nextEnabled }),
      });
      showToast(`Konektor '${res.slug}' ${res.is_enabled ? "diaktifkan" : "dinonaktifkan"}.`);
      await refreshAllData();
    } catch (err) {
      showToast(err.message, true);
    }
  }

  async function deleteConnectorItem(connId, slug) {
    try {
      await apiFetch(`/api/v1/connectors/${connId}`, { method: "DELETE" });
      showToast(`Konektor '${slug}' dihapus.`);
      await refreshAllData();
    } catch (err) {
      showToast(err.message, true);
    }
  }

  function renderConnectorsV6(connectors) {
    const body = el("connectors-tbody");
    body.replaceChildren();
    const isSpvOrMgr = state.user && (state.user.role === "SUPERVISOR" || state.user.role === "MANAGER");
    const isManager = state.user && state.user.role === "MANAGER";

    for (const c of connectors) {
      const tr = document.createElement("tr");

      const tdSlug = document.createElement("td");
      const slugStrong = document.createElement("strong");
      slugStrong.textContent = c.slug;
      const nameSub = document.createElement("span");
      nameSub.className = "cell-sub";
      nameSub.textContent = c.name;
      tdSlug.append(slugStrong, nameSub);

      const tdDrv = document.createElement("td");
      tdDrv.appendChild(makeBadge(c.vendor_driver, "info"));
      const catSub = document.createElement("span");
      catSub.className = "cell-sub";
      catSub.textContent = c.category;
      tdDrv.appendChild(catSub);

      const tdDir = document.createElement("td");
      tdDir.textContent = `${c.direction} • ${c.site_code}`;

      const tdEp = document.createElement("td");
      tdEp.textContent = `${c.endpoint_url || "(Inbound / Webhook)"} • Auth: ${c.auth_type}${c.has_secret ? " (Encrypted)" : ""}`;

      const tdHealth = document.createElement("td");
      const hVar = c.last_health_status === "HEALTHY" || c.last_health_status === "DRY_RUN_OK"
        ? "success"
        : (c.last_health_status === "ERROR" ? "danger" : "warn");
      tdHealth.appendChild(makeBadge(c.is_enabled ? c.last_health_status : "DISABLED", c.is_enabled ? hVar : "neutral"));
      if (c.last_health_message) {
        const msgSub = document.createElement("span");
        msgSub.className = "cell-sub";
        msgSub.textContent = c.last_health_message;
        tdHealth.appendChild(msgSub);
      }

      const tdCtrl = document.createElement("td");
      if (isSpvOrMgr) {
        const wrap = document.createElement("div");
        wrap.className = "inline-btn-group";
        const testBtn = document.createElement("button");
        testBtn.type = "button";
        testBtn.className = "btn btn-secondary btn-sm";
        testBtn.textContent = t("js_btn_test");
        testBtn.addEventListener("click", () => testConnector(c.id));
        wrap.appendChild(testBtn);

        const togBtn = document.createElement("button");
        togBtn.type = "button";
        togBtn.className = "btn btn-secondary btn-sm";
        togBtn.textContent = c.is_enabled ? t("js_btn_disable") : t("js_btn_enable");
        togBtn.addEventListener("click", () => toggleConnector(c.id, !c.is_enabled));
        wrap.appendChild(togBtn);

        if (isManager) {
          const delBtn = document.createElement("button");
          delBtn.type = "button";
          delBtn.className = "btn btn-danger-outline btn-sm";
          delBtn.textContent = t("js_btn_del");
          delBtn.addEventListener("click", () => deleteConnectorItem(c.id, c.slug));
          wrap.appendChild(delBtn);
        }
        tdCtrl.appendChild(wrap);
      } else {
        tdCtrl.textContent = t("js_readonly");
      }

      tr.append(tdSlug, tdDrv, tdDir, tdEp, tdHealth, tdCtrl);
      body.appendChild(tr);
    }
  }

  function startSseStream() {
    if (liveEventSource) liveEventSource.close();
    if (typeof EventSource === "undefined") return;
    const badge = el("live-stream-badge");
    badge.textContent = "SSE: CONNECTING";
    liveEventSource = new EventSource("/api/v1/events/stream");
    liveEventSource.addEventListener("connected", () => {
      badge.textContent = "SSE: LIVE";
      badge.className = "badge badge-success";
    });
    const onLiveUpdate = () => {
      if (state.user) refreshAllData();
    };
    liveEventSource.addEventListener("ticket_created", onLiveUpdate);
    liveEventSource.addEventListener("ticket_correlated", onLiveUpdate);
    liveEventSource.addEventListener("ticket_updated", onLiveUpdate);
    liveEventSource.addEventListener("change_event", onLiveUpdate);
    liveEventSource.onerror = () => {
      badge.textContent = "SSE: RECONNECT";
      badge.className = "badge badge-warn";
    };
  }

  function _svgEl(tag, attrs = {}, textContent = null) {
    const node = document.createElementNS("http://www.w3.org/2000/svg", tag);
    for (const [k, v] of Object.entries(attrs)) {
      node.setAttribute(k, String(v));
    }
    if (textContent !== null) node.textContent = textContent;
    return node;
  }

  function renderAnalyticsCharts(analytics) {
    const box = el("analytics-charts-box");
    if (!box || !analytics) return;
    box.replaceChildren();

    const dedup = analytics.dedup_comparison || {};
    const byDom = analytics.by_domain || {};
    const bySev = analytics.by_severity || {};
    const byStat = analytics.by_status || {};

    const svg = _svgEl("svg", {
      viewBox: "0 0 540 218",
      class: "analytics-svg",
      role: "img",
      "aria-label": "SNOC telemetry analytics",
    });

    // Section 1: Alert Noise Compression Horizontal Bar
    const totalAlerts = Math.max(Number(dedup.total_alerts || 0), 1);
    const dedupAlerts = Number(dedup.deduplicated_alerts || 0);
    const ticketsCreated = Number(dedup.tickets_created || 0);

    svg.appendChild(_svgEl("text", { x: 10, y: 18, class: "svg-title" }, `Alert Compression (${dedup.noise_reduction_pct || 0}% reduced)`));
    svg.appendChild(_svgEl("rect", { x: 10, y: 26, width: 520, height: 18, rx: 4, class: "svg-track" }));
    const keptW = Math.max(Math.round((Math.max(totalAlerts - dedupAlerts, 0) / totalAlerts) * 520), 6);
    svg.appendChild(_svgEl("rect", { x: 10, y: 26, width: keptW, height: 18, rx: 4, class: "svg-bar-primary" }));
    svg.appendChild(
      _svgEl(
        "text",
        { x: 10, y: 58, class: "svg-sub" },
        `Total Alerts: ${dedup.total_alerts || 0}  •  Suppressed/Deduped: ${dedupAlerts}  •  Tickets Opened: ${ticketsCreated}`
      )
    );

    // Section 2: Domain & Severity Bar Breakdown
    const series = [
      { label: "NOC", val: Number(byDom.NOC || 0), cls: "svg-bar-info" },
      { label: "SOC", val: Number(byDom.SOC || 0), cls: "svg-bar-warn" },
      { label: "SNOC", val: Number(byDom.SNOC_CORRELATED || 0), cls: "svg-bar-danger" },
      { label: "P1", val: Number(bySev.P1 || 0), cls: "svg-bar-danger" },
      { label: "P2", val: Number(bySev.P2 || 0), cls: "svg-bar-warn" },
      { label: "P3", val: Number(bySev.P3 || 0), cls: "svg-bar-info" },
      { label: "OPEN", val: Number(byStat.OPEN || 0), cls: "svg-bar-primary" },
      { label: "RESOLVED", val: Number(byStat.RESOLVED || 0), cls: "svg-bar-success" },
    ];
    const maxVal = Math.max(...series.map((s) => s.val), 1);
    const baseY = 178;
    const maxH = 82;
    const stepX = 65;

    svg.appendChild(_svgEl("line", { x1: 10, y1: baseY, x2: 530, y2: baseY, class: "svg-axis" }));
    series.forEach((s, idx) => {
      const x = 18 + idx * stepX;
      const barH = Math.max(Math.round((s.val / maxVal) * maxH), s.val > 0 ? 8 : 2);
      const y = baseY - barH;
      svg.appendChild(_svgEl("rect", { x, y, width: 34, height: barH, rx: 4, class: s.cls }));
      svg.appendChild(_svgEl("text", { x: x + 17, y: y - 5, "text-anchor": "middle", class: "svg-val" }, String(s.val)));
      svg.appendChild(_svgEl("text", { x: x + 17, y: baseY + 16, "text-anchor": "middle", class: "svg-label" }, s.label));
    });

    box.appendChild(svg);
  }

  function renderCmdbTopology(topo) {
    const box = el("topology-graph-box");
    const inspector = el("topology-inspector");
    const badge = el("topo-summary-badge");
    if (!box || !topo) return;

    const nodes = topo.nodes || [];
    const edges = topo.edges || [];
    if (badge) badge.textContent = `${nodes.length} nodes • ${edges.length} links`;
    box.replaceChildren();

    if (!nodes.length) {
      box.textContent = "-";
      return;
    }

    const layerOrder = ["GATEWAY", "APP", "DATABASE", "ENDPOINT"];
    const layerX = { GATEWAY: 75, APP: 215, DATABASE: 355, ENDPOINT: 475 };
    const pos = {};
    const byLayer = { GATEWAY: [], APP: [], DATABASE: [], ENDPOINT: [] };
    for (const n of nodes) {
      (byLayer[n.layer] || byLayer.ENDPOINT).push(n);
    }

    let maxRows = 1;
    for (const lyr of layerOrder) {
      maxRows = Math.max(maxRows, byLayer[lyr].length);
    }
    const height = Math.max(210, maxRows * 58 + 38);

    for (const lyr of layerOrder) {
      const col = byLayer[lyr];
      col.forEach((node, idx) => {
        const yGap = (height - 40) / Math.max(col.length, 1);
        pos[node.id] = { x: layerX[lyr], y: 36 + yGap * (idx + 0.5) };
      });
    }

    const svg = _svgEl("svg", {
      viewBox: `0 0 550 ${height}`,
      class: "topology-svg",
      role: "img",
      "aria-label": "CMDB dependency topology",
    });

    // Layer headers
    for (const lyr of layerOrder) {
      svg.appendChild(_svgEl("text", { x: layerX[lyr], y: 16, "text-anchor": "middle", class: "svg-label" }, lyr));
    }

    // Dependency edges
    for (const e of edges) {
      const p1 = pos[e.source];
      const p2 = pos[e.target];
      if (!p1 || !p2) continue;
      svg.appendChild(
        _svgEl("line", {
          x1: p1.x,
          y1: p1.y,
          x2: p2.x,
          y2: p2.y,
          class: e.relation === "IPSEC_WAN_BACKBONE" ? "topo-edge-wan" : "topo-edge",
        })
      );
    }

    // Asset nodes
    for (const n of nodes) {
      const p = pos[n.id];
      const g = _svgEl("g", { class: "topo-node", tabindex: "0", role: "button", "aria-label": n.id });
      const statusCls =
        n.health_state === "CRITICAL"
          ? "topo-node-crit"
          : n.health_state === "WARNING"
          ? "topo-node-warn"
          : "topo-node-ok";

      g.appendChild(_svgEl("rect", { x: p.x - 52, y: p.y - 20, width: 104, height: 40, rx: 8, class: `topo-box ${statusCls}` }));
      g.appendChild(_svgEl("circle", { cx: p.x - 39, cy: p.y - 5, r: 4.5, class: `topo-dot-${n.health_state.toLowerCase()}` }));
      const shortName = n.id.length > 13 ? `${n.id.slice(0, 12)}…` : n.id;
      g.appendChild(_svgEl("text", { x: p.x - 30, y: p.y - 2, class: "topo-name" }, shortName));
      g.appendChild(
        _svgEl(
          "text",
          { x: p.x - 30, y: p.y + 12, class: "topo-meta" },
          `${n.site_code === "HQ_JAKARTA" ? "HQ" : "SMG"} • T:${n.open_tickets} V:${n.open_critical_vulns}`
        )
      );

      const inspectFn = () => {
        if (!inspector) return;
        inspector.textContent =
          `${n.id} (${n.ip_address} • ${n.site_code}/${n.client_vlan}) | Owner: ${n.asset_owner} | ` +
          `Agent: ${n.agent_status}, Drift: ${n.drift_status}, Open Tickets: ${n.open_tickets} (${n.max_severity}), ` +
          `Crit/High CVEs: ${n.open_critical_vulns} | Blast Radius Score: ${n.blast_radius_score}/100`;
      };
      g.addEventListener("click", inspectFn);
      g.addEventListener("keydown", (ev) => {
        if (ev.key === "Enter" || ev.key === " ") {
          ev.preventDefault();
          inspectFn();
        }
      });
      svg.appendChild(g);
    }

    box.appendChild(svg);
  }

  async function deleteEscalationPolicy(policyId) {
    try {
      await apiFetch(`/api/v1/ops/escalation-policies/${policyId}`, { method: "DELETE" });
      showToast(`Escalation policy #${policyId} deleted.`);
      await refreshAllData();
    } catch (err) {
      showToast(err.message, true);
    }
  }

  function renderSocReportKpis(rep) {
    const strip = el("soc-report-kpis");
    if (!strip || !rep) return;
    strip.replaceChildren();
    const m = rep.metrics || {};
    const items = [
      ["Alerts", `${m.total_alerts ?? 0}`],
      ["Noise Cut", `${m.noise_cut_pct ?? 0}%`],
      ["SLA OK", `${m.sla_compliance_pct ?? 100}%`],
      ["TP / FP", `${m.true_positive ?? 0} / ${m.false_positive ?? 0}`],
      ["FP Rate", `${m.fp_rate_pct ?? 0}%`],
      ["MTTA/MTTR", `${m.avg_mtta_minutes ?? 0}/${m.avg_mttr_minutes ?? 0}m`],
    ];
    for (const [k, v] of items) {
      const box = document.createElement("div");
      box.className = "soc-kpi-mini";
      const lbl = document.createElement("span");
      lbl.className = "cell-sub";
      lbl.textContent = k;
      const val = document.createElement("strong");
      val.className = "tabular";
      val.textContent = v;
      box.append(lbl, val);
      strip.appendChild(box);
    }
  }

  function renderHuntAlertsTable(rows) {
    const body = el("soc-hunt-tbody");
    if (!body) return;
    body.replaceChildren();
    for (const a of (rows || []).slice(0, 35)) {
      const tr = document.createElement("tr");
      const tdTime = document.createElement("td");
      tdTime.textContent = `${String(a.created_at).replace("T", " ").slice(0, 19)}`;
      const srcSub = document.createElement("span");
      srcSub.className = "cell-sub";
      srcSub.textContent = `${a.source_type}/${a.source_tool} • ${a.site_code}`;
      tdTime.appendChild(srcSub);

      const tdHost = document.createElement("td");
      const hSt = document.createElement("strong");
      hSt.textContent = a.host;
      const ipSub = document.createElement("span");
      ipSub.className = "cell-sub";
      ipSub.textContent = a.src_ip || "-";
      tdHost.append(hSt, ipSub);

      const tdRule = document.createElement("td");
      tdRule.appendChild(makeBadge(a.rule_id, "info"));
      const mSub = document.createElement("span");
      mSub.className = "cell-sub";
      mSub.textContent = `${a.mitre_technique_id || "-"} (${a.mitre_tactic || "-"})`;
      tdRule.appendChild(mSub);

      const tdSum = document.createElement("td");
      tdSum.textContent = a.title;
      const stSub = document.createElement("span");
      stSub.className = "cell-sub";
      stSub.textContent = a.suppressed_reason ? `SUPPRESSED: ${a.suppressed_reason}` : (a.is_duplicate ? "DEDUPLICATED" : "PRIMARY");
      tdSum.appendChild(stSub);

      tr.append(tdTime, tdHost, tdRule, tdSum);
      body.appendChild(tr);
    }
  }

  function renderSocMaturityV8(mitreData, tuningData, pubAssets, callTree, serviceReqs, rawAlerts, monthlyRep) {
    const isSpvOrMgr = state.user && (state.user.role === "SUPERVISOR" || state.user.role === "MANAGER");
    const monthEl = el("soc-report-month");
    if (monthEl && !monthEl.value && monthlyRep && monthlyRep.month) {
      monthEl.value = monthlyRep.month;
    }
    renderSocReportKpis(monthlyRep);

    const badge = el("soc-mitre-summary-badge");
    if (badge && mitreData) {
      badge.textContent = `${mitreData.techniques_with_hits}/${mitreData.catalog_size} (${mitreData.active_hit_ratio_pct}%)`;
    }
    const grid = el("soc-mitre-grid");
    if (grid && mitreData) {
      grid.replaceChildren();
      for (const item of mitreData.matrix || []) {
        const cell = document.createElement("div");
        cell.className = `mitre-cell ${item.status === "ACTIVE" ? "mitre-active" : "mitre-ready"}`;
        const top = document.createElement("div");
        top.className = "mitre-top";
        const idEl = document.createElement("strong");
        idEl.textContent = item.technique_id;
        const cntEl = makeBadge(`${item.total_hits} hits`, item.status === "ACTIVE" ? "danger" : "neutral");
        top.append(idEl, cntEl);
        const nameEl = document.createElement("div");
        nameEl.textContent = item.technique_name;
        const tacEl = document.createElement("span");
        tacEl.className = "cell-sub";
        tacEl.textContent = item.tactic;
        cell.append(top, nameEl, tacEl);
        grid.appendChild(cell);
      }
    }

    const tuningBadge = el("nav-badge-tuning");
    if (tuningBadge && tuningData) {
      tuningBadge.textContent = String(tuningData.rules_needing_tuning || 0);
    }
    const tBody = el("soc-tuning-tbody");
    if (tBody && tuningData) {
      tBody.replaceChildren();
      for (const r of tuningData.rules || []) {
        const tr = document.createElement("tr");
        const tdR = document.createElement("td");
        const rs = document.createElement("strong");
        rs.textContent = r.rule_id;
        const ms = document.createElement("span");
        ms.className = "cell-sub";
        ms.textContent = r.mitre;
        tdR.append(rs, ms);

        const tdD = document.createElement("td");
        tdD.className = "tabular";
        tdD.textContent = `${r.true_positive} / ${r.benign_positive} / ${r.false_positive}`;

        const tdRec = document.createElement("td");
        tdRec.appendChild(makeBadge(`${r.fp_rate_pct}% FP${r.needs_tuning ? " • TUNE" : ""}`, r.needs_tuning ? "danger" : "success"));
        const rc = document.createElement("span");
        rc.className = "cell-sub";
        rc.textContent = r.recommendation;
        tdRec.appendChild(rc);
        tr.append(tdR, tdD, tdRec);
        tBody.appendChild(tr);
      }
    }

    renderHuntAlertsTable(rawAlerts);

    const pBody = el("soc-pub-tbody");
    if (pBody) {
      pBody.replaceChildren();
      for (const p of pubAssets || []) {
        const tr = document.createElement("tr");
        const tdN = document.createElement("td");
        const ns = document.createElement("strong");
        ns.textContent = p.name;
        const ds = document.createElement("span");
        ds.className = "cell-sub";
        ds.textContent = `${p.domain} • ${p.site_code}`;
        tdN.append(ns, ds);

        const tdS = document.createElement("td");
        tdS.appendChild(makeBadge(p.last_status, p.last_status === "BASELINE_OK" ? "success" : "danger"));
        if (p.last_diff_summary) {
          const df = document.createElement("span");
          df.className = "cell-sub";
          df.textContent = p.last_diff_summary;
          tdS.appendChild(df);
        }

        const tdC = document.createElement("td");
        if (isSpvOrMgr) {
          const accBtn = document.createElement("button");
          accBtn.type = "button";
          accBtn.className = "btn btn-secondary btn-sm";
          accBtn.textContent = "Accept Baseline";
          accBtn.addEventListener("click", async () => {
            try {
              await apiFetch(`/api/v1/soc/public-assets/${p.id}/accept-baseline`, { method: "POST" });
              showToast(`Baseline ${p.domain} updated.`);
              await refreshAllData();
            } catch (err) {
              showToast(err.message, true);
            }
          });
          tdC.appendChild(accBtn);
        } else {
          tdC.appendChild(makeBadge(t("js_readonly"), "neutral"));
        }
        tr.append(tdN, tdS, tdC);
        pBody.appendChild(tr);
      }
    }

    const cBody = el("soc-call-tbody");
    if (cBody) {
      cBody.replaceChildren();
      for (const c of callTree || []) {
        const tr = document.createElement("tr");
        const tdP = document.createElement("td");
        tdP.append(makeBadge(`#${c.priority_order}`, "info"), document.createTextNode(` ${c.site_code}`));

        const tdN = document.createElement("td");
        const cs = document.createElement("strong");
        cs.textContent = c.full_name;
        const cr = document.createElement("span");
        cr.className = "cell-sub";
        cr.textContent = c.role_title;
        tdN.append(cs, cr);

        const tdM = document.createElement("td");
        tdM.textContent = `${c.phone} • ${c.email}`;
        const ms = document.createElement("span");
        ms.className = "cell-sub";
        ms.textContent = c.notify_method;
        tdM.appendChild(ms);

        const tdCtrl = document.createElement("td");
        if (isSpvOrMgr) {
          const dBtn = document.createElement("button");
          dBtn.type = "button";
          dBtn.className = "btn btn-danger-outline btn-sm";
          dBtn.textContent = t("js_btn_del");
          dBtn.addEventListener("click", async () => {
            try {
              await apiFetch(`/api/v1/soc/call-tree/${c.id}`, { method: "DELETE" });
              showToast(`Contact ${c.full_name} removed.`);
              await refreshAllData();
            } catch (err) {
              showToast(err.message, true);
            }
          });
          tdCtrl.appendChild(dBtn);
        }
        tr.append(tdP, tdN, tdM, tdCtrl);
        cBody.appendChild(tr);
      }
    }

    const srBody = el("soc-sr-tbody");
    if (srBody) {
      srBody.replaceChildren();
      for (const s of serviceReqs || []) {
        const tr = document.createElement("tr");
        const tdReq = document.createElement("td");
        const rc = document.createElement("strong");
        rc.textContent = s.request_code;
        const rt = document.createElement("span");
        rt.className = "cell-sub";
        rt.textContent = `${s.request_type} • ${s.site_code}`;
        tdReq.append(rc, rt);

        const tdT = document.createElement("td");
        tdT.textContent = s.title;
        const ts = document.createElement("span");
        ts.className = "cell-sub";
        ts.textContent = `SLA FR ${s.first_response_sla_hours}h / Done ${s.completion_sla_hours}h • ${s.requester_email}`;
        tdT.appendChild(ts);

        const tdC = document.createElement("td");
        tdC.appendChild(makeBadge(s.status, s.status === "COMPLETED" ? "success" : (s.status === "IN_PROGRESS" ? "warn" : "info")));
        if (isSpvOrMgr && s.status !== "COMPLETED") {
          const nextSt = s.status === "OPEN" ? "IN_PROGRESS" : "COMPLETED";
          const btn = document.createElement("button");
          btn.type = "button";
          btn.className = "btn btn-secondary btn-sm";
          btn.textContent = nextSt === "IN_PROGRESS" ? "Start" : "Complete";
          btn.addEventListener("click", async () => {
            try {
              await apiFetch(`/api/v1/soc/service-requests/${s.id}`, {
                method: "PATCH",
                body: JSON.stringify({ status: nextSt, assigned_to: state.user.email }),
              });
              showToast(`${s.request_code} -> ${nextSt}`);
              await refreshAllData();
            } catch (err) {
              showToast(err.message, true);
            }
          });
          tdC.appendChild(document.createTextNode(" "));
          tdC.appendChild(btn);
        }
        tr.append(tdReq, tdT, tdC);
        srBody.appendChild(tr);
      }
    }
  }

  async function toggleUserActive(userId, nextActive) {
    try {
      await apiFetch(`/api/v1/auth/users/${userId}`, {
        method: "PATCH",
        body: JSON.stringify({ is_active: nextActive }),
      });
      showToast(`User #${userId} status updated.`);
      await refreshAllData();
    } catch (err) {
      showToast(err.message, true);
    }
  }

  async function revokeUserSessions(userId) {
    try {
      await apiFetch(`/api/v1/auth/users/${userId}/revoke-sessions`, { method: "POST" });
      showToast(`All active sessions for user #${userId} revoked.`);
      await refreshAllData();
    } catch (err) {
      showToast(err.message, true);
    }
  }

  function renderAdminV7(policies, ssoMeta, users, sessions) {
    const isManager = state.user && state.user.role === "MANAGER";

    const escBody = el("escalation-tbody");
    if (escBody) {
      escBody.replaceChildren();
      for (const p of policies || []) {
        const tr = document.createElement("tr");
        const tdName = document.createElement("td");
        const st = document.createElement("strong");
        st.textContent = p.name;
        tdName.appendChild(st);

        const tdScope = document.createElement("td");
        tdScope.append(makeBadge(p.site_code, "info"), document.createTextNode(" "), makeBadge(p.severity, severityVariant(p.severity)));

        const tdTiers = document.createElement("td");
        tdTiers.className = "tabular";
        tdTiers.textContent = `${p.tier1_minutes} / ${p.tier2_minutes} / ${p.tier3_minutes} ${t("js_min_short")}`;

        const tdChan = document.createElement("td");
        tdChan.textContent = p.notify_channels;

        const tdCtrl = document.createElement("td");
        if (isManager) {
          const delBtn = document.createElement("button");
          delBtn.type = "button";
          delBtn.className = "btn btn-danger-outline btn-sm";
          delBtn.textContent = t("js_btn_del");
          delBtn.addEventListener("click", () => deleteEscalationPolicy(p.id));
          tdCtrl.appendChild(delBtn);
        } else {
          tdCtrl.appendChild(makeBadge(p.is_enabled ? "ENABLED" : "OFF", p.is_enabled ? "success" : "neutral"));
        }
        tr.append(tdName, tdScope, tdTiers, tdChan, tdCtrl);
        escBody.appendChild(tr);
      }
    }

    const ssoBox = el("oidc-status-box");
    if (ssoBox && ssoMeta) {
      ssoBox.replaceChildren();
      const statusRow = document.createElement("div");
      statusRow.className = "handover-item";
      const hd = document.createElement("div");
      hd.className = "handover-head";
      hd.append(
        document.createTextNode("OIDC Status: "),
        makeBadge(ssoMeta.oidc_enabled ? "ENABLED" : "STANDBY (LOCAL AUTH)", ssoMeta.oidc_enabled ? "success" : "info")
      );
      const iss = document.createElement("div");
      iss.className = "cell-sub";
      iss.textContent = `Issuer: ${ssoMeta.issuer_url || "(configure SNOC_OIDC_ISSUER_URL)"} • Claim: ${ssoMeta.role_claim || "groups"}`;
      const grpMap = document.createElement("pre");
      grpMap.className = "code-preview";
      grpMap.textContent = JSON.stringify(ssoMeta.group_role_mapping || {}, null, 2);
      statusRow.append(hd, iss, grpMap);
      ssoBox.appendChild(statusRow);
    }

    const uBody = el("users-tbody");
    if (uBody && isManager) {
      uBody.replaceChildren();
      for (const u of users || []) {
        const tr = document.createElement("tr");
        const tdUser = document.createElement("td");
        const nm = document.createElement("strong");
        nm.textContent = u.full_name;
        const em = document.createElement("span");
        em.className = "cell-sub";
        em.textContent = u.email;
        tdUser.append(nm, em);

        const tdRole = document.createElement("td");
        tdRole.append(makeBadge(u.role, "info"), document.createTextNode(" "), makeBadge(u.site_code, "neutral"));

        const tdMfa = document.createElement("td");
        tdMfa.append(
          makeBadge(u.is_active ? "ACTIVE" : "DISABLED", u.is_active ? "success" : "danger"),
          document.createTextNode(" "),
          makeBadge(u.mfa_enabled ? "MFA ON" : "MFA OFF", u.mfa_enabled ? "success" : "warn")
        );

        const tdCtrl = document.createElement("td");
        const wrap = document.createElement("div");
        wrap.className = "filter-group";
        if (state.user && u.id !== state.user.id) {
          const togBtn = document.createElement("button");
          togBtn.type = "button";
          togBtn.className = "btn btn-secondary btn-sm";
          togBtn.textContent = u.is_active ? t("js_toggle_disable") : t("js_toggle_enable");
          togBtn.addEventListener("click", () => toggleUserActive(u.id, !u.is_active));
          wrap.appendChild(togBtn);
        }
        const revBtn = document.createElement("button");
        revBtn.type = "button";
        revBtn.className = "btn btn-danger-outline btn-sm";
        revBtn.textContent = t("js_revoke_sessions");
        revBtn.addEventListener("click", () => revokeUserSessions(u.id));
        wrap.appendChild(revBtn);
        tdCtrl.appendChild(wrap);

        tr.append(tdUser, tdRole, tdMfa, tdCtrl);
        uBody.appendChild(tr);
      }
    }

    const sBody = el("sessions-tbody");
    if (sBody && isManager) {
      sBody.replaceChildren();
      if (!(sessions || []).length) {
        const tr = document.createElement("tr");
        const td = document.createElement("td");
        td.colSpan = 3;
        td.textContent = "No active refresh sessions.";
        tr.appendChild(td);
        sBody.appendChild(tr);
      } else {
        for (const s of sessions) {
          const tr = document.createElement("tr");
          const tdActor = document.createElement("td");
          const em = document.createElement("strong");
          em.textContent = s.email;
          const rl = document.createElement("span");
          rl.className = "cell-sub";
          rl.textContent = `${s.role} • ${s.site_code}`;
          tdActor.append(em, rl);

          const tdExp = document.createElement("td");
          tdExp.className = "tabular";
          tdExp.textContent = String(s.expires_at).slice(0, 16).replace("T", " ");

          const tdAct = document.createElement("td");
          const btn = document.createElement("button");
          btn.type = "button";
          btn.className = "btn btn-danger-outline btn-sm";
          btn.textContent = t("js_revoke_sessions");
          btn.addEventListener("click", () => revokeUserSessions(s.user_id));
          tdAct.appendChild(btn);

          tr.append(tdActor, tdExp, tdAct);
          sBody.appendChild(tr);
        }
      }
    }
  }

  function enterAuthenticatedUI(user) {
    state.user = user;
    el("login-view").classList.add("hidden");
    el("app-shell").classList.remove("hidden");
    el("user-name-label").textContent = user.full_name;
    el("user-role-badge").textContent = user.role;
    el("user-site-badge").textContent = user.site_code;

    const isAllSite = user.site_code === "ALL";
    el("site-filter-wrap").classList.toggle("hidden", !isAllSite);
    const hoSite = el("ho-site");
    const caSite = el("ca-site");
    const mwSite = el("mw-site");
    if (!isAllSite) {
      hoSite.value = user.site_code;
      hoSite.disabled = true;
      caSite.value = user.site_code;
      caSite.disabled = true;
      mwSite.value = user.site_code;
      mwSite.disabled = true;
    } else {
      hoSite.disabled = false;
      caSite.disabled = false;
      mwSite.disabled = false;
    }
    const isSupervisorOrManager = user.role === "SUPERVISOR" || user.role === "MANAGER";
    el("reset-demo-btn").classList.toggle("hidden", !isSupervisorOrManager);
    el("run-watchdog-btn").classList.toggle("hidden", !isSupervisorOrManager);
    el("custom-playground-card").classList.toggle("hidden", !isSupervisorOrManager);
    el("run-probes-btn").classList.toggle("hidden", !isSupervisorOrManager);
    el("supervisor-monitor-box").classList.toggle("hidden", !isSupervisorOrManager);
    el("supervisor-change-box").classList.toggle("hidden", !isSupervisorOrManager);
    el("supervisor-connector-box").classList.toggle("hidden", !isSupervisorOrManager);
    el("verify-audit-btn").classList.toggle("hidden", !isSupervisorOrManager);
    el("manager-allowlist-box").classList.toggle("hidden", user.role !== "MANAGER");
    el("manager-enterprise-box").classList.toggle("hidden", user.role !== "MANAGER");
    el("save-yaml-btn").classList.toggle("hidden", user.role !== "MANAGER");
    el("dryrun-yaml-btn").classList.toggle("hidden", !isSupervisorOrManager);
    el("manager-escalation-box").classList.toggle("hidden", user.role !== "MANAGER");
    el("manager-admin-panel").classList.toggle("hidden", user.role !== "MANAGER");
    const boot = el("boot-loader");
    if (boot) boot.classList.add("hidden");

    switchTab(state.activeTab || "overview");
    startSseStream();
    refreshAllData();
  }

  async function loadPublicConfig() {
    try {
      const cfg = await apiFetch("/api/v1/system/public-config", {}, false);
      const envBadge = el("env-mode-badge");
      if (envBadge) {
        envBadge.textContent = `PT Transcosmos Indonesia — ${String(cfg.app_env || "production").toUpperCase()} (${cfg.execution_mode})`;
      }
      const demoBox = el("demo-accounts-box");
      if (demoBox) {
        if (cfg.demo_mode) {
          demoBox.classList.remove("hidden");
          const hint = el("demo-pass-hint-label");
          if (hint) hint.textContent = `${t("login_demo_hint_prefix")}: ${DEMO_PASS_HINT}`;
        } else {
          demoBox.remove();
        }
      }
    } catch {
      const demoBox = el("demo-accounts-box");
      if (demoBox) demoBox.remove();
    }
  }

  function openPasswordModal() {
    el("password-modal-error").classList.add("hidden");
    el("change-password-form").reset();
    el("password-modal-backdrop").classList.remove("hidden");
    el("password-modal").classList.remove("hidden");
    el("cp-current").focus();
  }

  function closePasswordModal() {
    el("password-modal-backdrop").classList.add("hidden");
    el("password-modal").classList.add("hidden");
  }

  function openMfaModal() {
    const enabled = Boolean(state.user && state.user.mfa_enabled);
    const badge = el("mfa-status-badge");
    badge.textContent = enabled ? "MFA ON" : "MFA OFF";
    badge.className = enabled ? "badge badge-success" : "badge badge-warn";
    el("mfa-secret-box").classList.add("hidden");
    el("mfa-enable-form").reset();
    el("mfa-disable-form").reset();
    el("mfa-modal-backdrop").classList.remove("hidden");
    el("mfa-modal").classList.remove("hidden");
  }

  function closeMfaModal() {
    el("mfa-modal-backdrop").classList.add("hidden");
    el("mfa-modal").classList.add("hidden");
  }

  async function initSession() {
    if (window.SnocI18n) window.SnocI18n.applyTranslations();
    const savedTheme = localStorage.getItem("snoc_theme") || "light";
    applyTheme(savedTheme);
    await loadPublicConfig();
    const boot = el("boot-loader");
    try {
      const me = await apiFetch("/api/v1/auth/me", {}, true);
      enterAuthenticatedUI(me);
    } catch {
      el("login-view").classList.remove("hidden");
      el("app-shell").classList.add("hidden");
    } finally {
      if (boot) boot.classList.add("hidden");
    }
  }

  function wireEvents() {
    document.querySelectorAll(".lang-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        if (!window.SnocI18n) return;
        const nextLang = btn.getAttribute("data-lang") || "id";
        window.SnocI18n.setLang(nextLang);
        window.SnocI18n.applyTranslations();
        applyTheme(document.documentElement.getAttribute("data-theme") || "light");
        switchTab(state.activeTab || "overview");
        const hint = el("demo-pass-hint-label");
        if (hint) hint.textContent = `${t("login_demo_hint_prefix")}: ${DEMO_PASS_HINT}`;
        if (state.user) refreshAllData();
        showToast(t("js_lang_switched"));
      });
    });
    document.querySelectorAll(".demo-fill-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        el("login-email").value = btn.dataset.email || "";
        el("login-password").value = DEMO_PASS_HINT;
        el("login-error").classList.add("hidden");
        el("login-submit-btn").focus();
      });
    });

    el("login-form").addEventListener("submit", async (evt) => {
      evt.preventDefault();
      const submitBtn = el("login-submit-btn");
      const errBox = el("login-error");
      errBox.classList.add("hidden");
      submitBtn.disabled = true;
      submitBtn.textContent = t("login_submitting");
      try {
        const bodyPayload = {
          email: el("login-email").value.trim(),
          password: el("login-password").value,
        };
        const totpVal = el("login-totp").value.trim();
        if (totpVal) {
          bodyPayload.totp_code = totpVal;
        }
        const res = await apiFetch(
          "/api/v1/auth/login",
          {
            method: "POST",
            body: JSON.stringify(bodyPayload),
          },
          false
        );
        el("login-totp").value = "";
        el("login-totp-group").classList.add("hidden");
        enterAuthenticatedUI(res.user);
        showToast(`Welcome, ${res.user.full_name}`);
      } catch (err) {
        if (String(err.message).toUpperCase().includes("MFA")) {
          el("login-totp-group").classList.remove("hidden");
          el("login-totp").focus();
        }
        el("login-error-text").textContent = err.message;
        errBox.classList.remove("hidden");
      } finally {
        submitBtn.disabled = false;
        submitBtn.textContent = t("login_submit");
      }
    });

    el("change-pass-open-btn").addEventListener("click", openPasswordModal);
    el("password-modal-close").addEventListener("click", closePasswordModal);
    el("password-modal-cancel").addEventListener("click", closePasswordModal);
    el("password-modal-backdrop").addEventListener("click", closePasswordModal);

    el("mfa-modal-open-btn").addEventListener("click", openMfaModal);
    el("mfa-modal-close").addEventListener("click", closeMfaModal);
    el("mfa-modal-backdrop").addEventListener("click", closeMfaModal);
    el("mfa-setup-btn").addEventListener("click", async () => {
      try {
        const res = await apiFetch("/api/v1/auth/mfa/setup", { method: "POST" });
        el("mfa-secret-code").textContent = `Secret: ${res.secret}`;
        el("mfa-uri-box").textContent = res.otpauth_uri;
        el("mfa-secret-box").classList.remove("hidden");
      } catch (err) {
        showToast(err.message, true);
      }
    });
    el("mfa-enable-form").addEventListener("submit", async (evt) => {
      evt.preventDefault();
      try {
        const updated = await apiFetch("/api/v1/auth/mfa/enable", {
          method: "POST",
          body: JSON.stringify({ totp_code: el("mfa-code-input").value.trim() }),
        });
        state.user = updated;
        openMfaModal();
        showToast("MFA (2FA) enabled.");
        await refreshAllData();
      } catch (err) {
        showToast(err.message, true);
      }
    });
    el("mfa-disable-form").addEventListener("submit", async (evt) => {
      evt.preventDefault();
      try {
        const updated = await apiFetch("/api/v1/auth/mfa/disable", {
          method: "POST",
          body: JSON.stringify({ current_password: el("mfa-disable-pw").value }),
        });
        state.user = updated;
        openMfaModal();
        showToast("MFA (2FA) disabled.");
        await refreshAllData();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    el("export-tickets-csv-btn").addEventListener("click", () => {
      window.location.href = `/api/v1/export/tickets.csv${siteQueryParam()}`;
    });
    el("export-assets-csv-btn").addEventListener("click", () => {
      window.location.href = `/api/v1/export/assets.csv${siteQueryParam()}`;
    });
    el("export-vulns-csv-btn").addEventListener("click", () => {
      window.location.href = `/api/v1/export/vulnerabilities.csv${siteQueryParam()}`;
    });

    el("change-password-form").addEventListener("submit", async (evt) => {
      evt.preventDefault();
      const errBox = el("password-modal-error");
      errBox.classList.add("hidden");
      const currentPassword = el("cp-current").value;
      const newPassword = el("cp-new").value;
      const confirmPassword = el("cp-confirm").value;
      if (newPassword !== confirmPassword) {
        el("password-modal-error-text").textContent = "Konfirmasi kata sandi baru tidak cocok.";
        errBox.classList.remove("hidden");
        return;
      }
      const btn = el("password-modal-submit");
      btn.disabled = true;
      try {
        await apiFetch("/api/v1/auth/change-password", {
          method: "POST",
          body: JSON.stringify({ current_password: currentPassword, new_password: newPassword }),
        });
        closePasswordModal();
        showToast("Kata sandi berhasil diperbarui.");
      } catch (err) {
        el("password-modal-error-text").textContent = err.message;
        errBox.classList.remove("hidden");
      } finally {
        btn.disabled = false;
      }
    });

    el("logout-btn").addEventListener("click", async () => {
      try {
        await apiFetch("/api/v1/auth/logout", { method: "POST" }, false);
      } catch {
        // ignore logout error
      }
      handleSessionExpired();
    });

    el("theme-toggle-btn").addEventListener("click", () => {
      const current = document.documentElement.getAttribute("data-theme") || "light";
      applyTheme(current === "dark" ? "light" : "dark");
    });

    document.querySelectorAll(".nav-item").forEach((btn) => {
      btn.addEventListener("click", () => switchTab(btn.dataset.tab));
    });

    el("mobile-nav-open").addEventListener("click", openMobileNav);
    el("mobile-nav-close").addEventListener("click", closeMobileNav);
    el("mobile-nav-backdrop").addEventListener("click", closeMobileNav);

    el("refresh-data-btn").addEventListener("click", refreshAllData);
    el("retry-load-btn").addEventListener("click", refreshAllData);

    el("site-filter-select").addEventListener("change", (evt) => {
      state.siteFilter = evt.target.value;
      refreshAllData();
    });

    el("reset-demo-btn").addEventListener("click", async () => {
      try {
        await apiFetch("/api/v1/simulator/reset", { method: "POST" });
        el("last-sim-result").classList.add("hidden");
        showToast("Data simulasi demo berhasil dikembalikan ke kondisi awal.");
        await refreshAllData();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    document.querySelectorAll(".sim-run-btn").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const caseId = btn.dataset.case;
        const origLabel = btn.textContent;
        btn.disabled = true;
        btn.textContent = "Menjalankan...";
        try {
          const result = await apiFetch(`/api/v1/simulator/run/${encodeURIComponent(caseId)}`, {
            method: "POST",
          });
          el("last-sim-title").textContent = result.title;
          el("last-sim-before").textContent = `Sebelum (Manual): ${result.before_manual}`;
          el("last-sim-after").textContent = `Sesudah (Otomasi): ${result.after_automated}`;
          el("last-sim-result").classList.remove("hidden");
          showToast(`${result.title} selesai dijalankan.`);
          await refreshAllData();
        } catch (err) {
          showToast(err.message, true);
        } finally {
          btn.disabled = false;
          btn.textContent = origLabel;
        }
      });
    });

    el("ticket-search").addEventListener("input", () => refreshAllData());
    el("ticket-severity-filter").addEventListener("change", () => refreshAllData());
    el("ticket-category-filter").addEventListener("change", () => refreshAllData());
    el("clear-ticket-filter-btn").addEventListener("click", () => {
      el("ticket-search").value = "";
      el("ticket-severity-filter").value = "ALL";
      el("ticket-category-filter").value = "ALL";
      refreshAllData();
    });

    el("drawer-close-btn").addEventListener("click", closeTicketDrawer);
    el("drawer-backdrop").addEventListener("click", closeTicketDrawer);

    el("drawer-ack-btn").addEventListener("click", async () => {
      if (!state.selectedTicketId) return;
      try {
        await apiFetch(`/api/v1/tickets/${state.selectedTicketId}/status`, {
          method: "PATCH",
          body: JSON.stringify({ status: "ACKNOWLEDGED" }),
        });
        showToast("Tiket di-acknowledge.");
        await openTicketDrawer(state.selectedTicketId);
        await refreshAllData();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    el("drawer-resolve-btn").addEventListener("click", async () => {
      if (!state.selectedTicketId) return;
      try {
        await apiFetch(`/api/v1/tickets/${state.selectedTicketId}/status`, {
          method: "PATCH",
          body: JSON.stringify({ status: "RESOLVED" }),
        });
        showToast("Tiket ditandai RESOLVED.");
        await openTicketDrawer(state.selectedTicketId);
        await refreshAllData();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    el("drawer-guardrail-form").addEventListener("submit", async (evt) => {
      evt.preventDefault();
      if (!state.selectedTicketId) return;
      try {
        const res = await apiFetch("/api/v1/guardrails/request", {
          method: "POST",
          body: JSON.stringify({
            ticket_id: state.selectedTicketId,
            action_type: el("gr-action-type").value,
            target: el("gr-target").value.trim(),
            reason: el("gr-reason").value.trim(),
            ttl_hours: Number(el("gr-ttl").value),
          }),
        });
        el("drawer-guardrail-form").reset();
        showToast(`Status permintaan guardrail: ${res.status}`);
        await refreshAllData();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    el("handover-form").addEventListener("submit", async (evt) => {
      evt.preventDefault();
      try {
        await apiFetch("/api/v1/ops/handovers", {
          method: "POST",
          body: JSON.stringify({
            site_code: el("ho-site").value,
            shift_from: el("ho-from").value,
            shift_to: el("ho-to").value,
            active_incidents_summary: el("ho-incidents").value.trim(),
            sla_risk_summary: el("ho-sla").value.trim(),
            scheduled_changes: el("ho-changes").value.trim(),
            watchlist_hosts: el("ho-watch").value.trim(),
          }),
        });
        el("handover-form").reset();
        showToast("Handover shift berhasil disimpan (menunggu konfirmasi penerima).");
        await refreshAllData();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    el("download-report-btn").addEventListener("click", () => {
      window.location.href = `/api/v1/ops/compliance-report/download${siteQueryParam()}`;
    });

    el("run-watchdog-btn").addEventListener("click", async () => {
      try {
        const wd = await apiFetch("/api/v1/ops/watchdog/run", { method: "POST" });
        showToast(
          `Watchdog selesai: ${wd.auto_reverted_guardrails} TTL revert, ${wd.sla_escalated_tickets} SLA breach, ${wd.silent_agents_detected} agen diam.`
        );
        await refreshAllData();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    el("custom-alert-form").addEventListener("submit", async (evt) => {
      evt.preventDefault();
      try {
        const res = await apiFetch("/api/v1/simulator/custom-alert", {
          method: "POST",
          body: JSON.stringify({
            source_type: el("ca-source-type").value,
            source_tool: el("ca-tool").value,
            site_code: el("ca-site").value,
            host: el("ca-host").value.trim(),
            rule_id: el("ca-rule").value.trim(),
            rule_level: Number(el("ca-level").value),
            title: el("ca-title").value.trim(),
            raw_summary: el("ca-summary").value.trim(),
          }),
        });
        showToast(`Engine SNOC: ${res.action} (${res.ticket_code || "Muted"}, ${res.severity})`);
        await refreshAllData();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    el("maintenance-form").addEventListener("submit", async (evt) => {
      evt.preventDefault();
      try {
        const win = await apiFetch("/api/v1/ops/maintenance", {
          method: "POST",
          body: JSON.stringify({
            site_code: el("mw-site").value,
            target_scope: el("mw-scope").value.trim(),
            reason: el("mw-reason").value.trim(),
            duration_minutes: Number(el("mw-duration").value),
          }),
        });
        el("maintenance-form").reset();
        showToast(`Mute Window #${win.id} aktif untuk ${win.target_scope}.`);
        await refreshAllData();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    el("drawer-ledger-form").addEventListener("submit", async (evt) => {
      evt.preventDefault();
      if (!state.selectedTicketId) return;
      try {
        const entry = await apiFetch("/api/v1/ledger", {
          method: "POST",
          body: JSON.stringify({
            ticket_id: state.selectedTicketId,
            root_cause_5whys: el("dl-rca").value.trim(),
            resolution_action: el("dl-res").value.trim(),
            preventive_capa: el("dl-capa").value.trim(),
          }),
        });
        el("drawer-ledger-form").reset();
        showToast(`RCA dicatat ke Append-Only Ledger (#${entry.id}, hash ${entry.entry_hash.slice(0, 10)}).`);
        await refreshAllData();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    el("verify-ledger-btn").addEventListener("click", async () => {
      try {
        const res = await apiFetch("/api/v1/ledger/verify-chain");
        const banner = el("ledger-verify-banner");
        banner.textContent = res.valid
          ? `TERVERIFIKASI UTUH: Seluruh ${res.entries_checked} entri Decision Ledger lolos pemeriksaan rantai hash SHA-256 (Head: ${String(res.head_hash).slice(0, 16)}...).`
          : `PERINGATAN INTEGRITAS: Rantai terputus pada entri #${res.broken_entry_id} (${res.reason}).`;
        banner.classList.remove("hidden");
        showToast(res.valid ? "Integritas SHA-256 Hash Chain valid!" : "Ditemukan anomali chain!", !res.valid);
      } catch (err) {
        showToast(err.message, true);
      }
    });

    el("verify-audit-btn").addEventListener("click", async () => {
      try {
        const res = await apiFetch("/api/v1/ops/audit-integrity");
        const banner = el("audit-verify-banner");
        banner.textContent = res.valid
          ? `TERVERIFIKASI UTUH: Seluruh ${res.entries_checked} entri Audit Trail lolos verifikasi SHA-256 (Head: ${String(res.head_hash).slice(0, 16)}...).`
          : `PERINGATAN INTEGRITAS AUDIT: Rantai terputus pada entri #${res.broken_entry_id} (${res.reason}).`;
        banner.classList.remove("hidden");
        showToast(res.valid ? "Integritas Audit Trail valid!" : "Anomali rantai audit ditemukan!", !res.valid);
      } catch (err) {
        showToast(err.message, true);
      }
    });

    el("allowlist-form").addEventListener("submit", async (evt) => {
      evt.preventDefault();
      try {
        const created = await apiFetch("/api/v1/allowlist", {
          method: "POST",
          body: JSON.stringify({
            entry_type: el("al-type").value,
            value: el("al-value").value.trim(),
            description: el("al-desc").value.trim(),
          }),
        });
        el("allowlist-form").reset();
        showToast(`Allowlist ditambahkan: ${created.value}`);
        await refreshAllData();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    el("run-probes-btn").addEventListener("click", async () => {
      try {
        const res = await apiFetch(`/api/v1/monitors/run${siteQueryParam()}`, { method: "POST" });
        showToast(`Probe selesai: ${res.monitors_checked} target dicek, ${res.failures_detected} insiden dipicu.`);
        await refreshAllData();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    el("monitor-create-form").addEventListener("submit", async (evt) => {
      evt.preventDefault();
      try {
        const created = await apiFetch("/api/v1/monitors", {
          method: "POST",
          body: JSON.stringify({
            name: el("mon-name").value.trim(),
            site_code: el("mon-site").value,
            target_type: el("mon-type").value,
            target_endpoint: el("mon-endpoint").value.trim(),
            host: el("mon-host").value.trim(),
          }),
        });
        el("monitor-create-form").reset();
        showToast(`Monitor '${created.name}' ditambahkan.`);
        await refreshAllData();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    el("wallboard-toggle-btn").addEventListener("click", () => {
      const enabled = document.body.classList.toggle("wallboard-mode");
      if (enabled) applyTheme("dark");
      showToast(enabled ? t("js_wallboard_on") : t("js_wallboard_off"));
    });

    el("drawer-pir-btn").addEventListener("click", () => {
      if (!state.selectedTicketId) return;
      window.location.href = `/api/v1/tickets/${state.selectedTicketId}/pir/download`;
    });

    el("change-create-form").addEventListener("submit", async (evt) => {
      evt.preventDefault();
      try {
        const created = await apiFetch("/api/v1/changes", {
          method: "POST",
          body: JSON.stringify({
            site_code: el("chg-site").value,
            title: el("chg-title").value.trim(),
            change_type: el("chg-type").value,
            target_host: el("chg-host").value.trim(),
            commit_or_ref: el("chg-ref").value.trim(),
            rollback_plan: el("chg-rollback").value.trim(),
            risk_level: el("chg-risk").value,
            deploy_immediately: el("chg-risk").value !== "HIGH" || (state.user && state.user.role === "MANAGER"),
          }),
        });
        el("change-create-form").reset();
        showToast(`Change ${created.change_code} (${created.status}) dicatat.`);
        await refreshAllData();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    el("apikey-create-form").addEventListener("submit", async (evt) => {
      evt.preventDefault();
      try {
        const res = await apiFetch("/api/v1/auth/api-keys", {
          method: "POST",
          body: JSON.stringify({
            name: el("ak-name").value.trim(),
            scopes: [el("ak-scope").value],
            site_code: "ALL",
            expires_days: 90,
          }),
        });
        el("apikey-create-form").reset();
        const banner = el("new-apikey-banner");
        banner.textContent = `TOKEN BARU (simpan sekarang, tampil hanya 1x): ${res.plaintext_token}`;
        banner.classList.remove("hidden");
        showToast("Service API Key berhasil dibuat.");
        await refreshAllData();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    el("export-worm-btn").addEventListener("click", async () => {
      try {
        const res = await apiFetch("/api/v1/ops/audit-archive/export");
        const blob = new Blob([res.jsonl_content], { type: "application/x-ndjson" });
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = `snoc_audit_worm_${res.exported_at_utc}.jsonl`;
        document.body.appendChild(a);
        a.click();
        a.remove();
        URL.revokeObjectURL(url);
        showToast(`Arsip WORM (${res.records_count} entri, SHA-256: ${String(res.archive_sha256).slice(0, 12)}...) diunduh.`);
      } catch (err) {
        showToast(err.message, true);
      }
    });

    el("connector-create-form").addEventListener("submit", async (evt) => {
      evt.preventDefault();
      let mappingObj = {};
      const rawMap = el("conn-mapping").value.trim();
      if (rawMap) {
        try {
          mappingObj = JSON.parse(rawMap);
        } catch {
          showToast("Format JSONPath Mapping tidak valid (harus JSON object).", true);
          return;
        }
      }
      try {
        const created = await apiFetch("/api/v1/connectors", {
          method: "POST",
          body: JSON.stringify({
            slug: el("conn-slug").value.trim().toLowerCase(),
            name: el("conn-name").value.trim(),
            category: el("conn-category").value,
            vendor_driver: el("conn-driver").value,
            direction: "BIDIRECTIONAL",
            site_code: el("conn-site").value,
            endpoint_url: el("conn-url").value.trim(),
            auth_type: el("conn-auth").value,
            secret_value: el("conn-secret").value.trim() || null,
            mapping: mappingObj,
            is_enabled: true,
          }),
        });
        el("connector-create-form").reset();
        showToast(`Konektor '${created.slug}' berhasil didaftarkan.`);
        await refreshAllData();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    el("save-yaml-btn").addEventListener("click", async () => {
      try {
        const res = await apiFetch("/api/v1/workflows", {
          method: "PUT",
          body: JSON.stringify({ raw_yaml: el("yaml-editor-input").value }),
        });
        showToast(`YAML Playbook saved (${(res.workflows || []).length} workflows active).`);
        await refreshAllData();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    el("dryrun-yaml-btn").addEventListener("click", async () => {
      try {
        const sampleSite = state.user && state.user.site_code !== "ALL" ? state.user.site_code : "SEMARANG";
        const res = await apiFetch("/api/v1/workflows/dry-run", {
          method: "POST",
          body: JSON.stringify({
            raw_yaml: el("yaml-editor-input").value,
            alert: {
              source_type: "SOC",
              source_tool: "Wazuh",
              site_code: sampleSite,
              host: sampleSite === "HQ_JAKARTA" ? "app-hq-01" : "app-cx-smg-01",
              src_ip: "198.51.100.77",
              rule_id: "WAZUH-100105",
              rule_level: 13,
              title: "Dry-Run Sample SSH Brute-Force Alert",
              raw_summary: "Dry-run test against YAML workflows.",
            },
          }),
        });
        const out = el("yaml-dryrun-output");
        out.textContent =
          `Dry-Run Matched: [${(res.matched_workflows || []).join(", ") || "none"}]` +
          (res.threat_intel ? ` | ThreatIntel: ${res.threat_intel.ip} (${res.threat_intel.abuse_score}/100)` : "") +
          (res.guardrail_proposal_spec ? ` | Guardrail Proposed: ${res.guardrail_proposal_spec.action_type}` : "");
        out.classList.remove("hidden");
      } catch (err) {
        showToast(err.message, true);
      }
    });

    el("drawer-copilot-btn").addEventListener("click", async () => {
      if (!state.selectedTicketId) return;
      try {
        const res = await apiFetch(`/api/v1/tickets/${state.selectedTicketId}/copilot-triage`, { method: "POST" });
        const panel = el("drawer-copilot-panel");
        const body = el("drawer-copilot-body");
        el("drawer-copilot-badge").textContent = `${res.engine === "BYO_LLM_ADVISORY" ? "BYO-LLM" : "ADVISORY"}`;
        body.replaceChildren();
        const sumP = document.createElement("div");
        sumP.textContent = res.executive_summary;
        const chgP = document.createElement("div");
        chgP.className = "cell-sub";
        chgP.textContent = res.change_correlation_note;
        const ul = document.createElement("ul");
        ul.className = "copilot-steps";
        for (const step of res.recommended_steps || []) {
          const li = document.createElement("li");
          li.textContent = step;
          ul.appendChild(li);
        }
        body.append(sumP, chgP, ul);
        if (res.suggested_guardrail) {
          const grHint = document.createElement("div");
          grHint.className = "cell-sub";
          grHint.textContent = `Advisory Guardrail: ${res.suggested_guardrail.recommended_action_type} -> ${res.suggested_guardrail.target} (TTL ${res.suggested_guardrail.ttl_hours}h, Human Approval Required)`;
          body.appendChild(grHint);
        }
        panel.classList.remove("hidden");
      } catch (err) {
        showToast(err.message, true);
      }
    });

    el("escalation-form").addEventListener("submit", async (evt) => {
      evt.preventDefault();
      try {
        const created = await apiFetch("/api/v1/ops/escalation-policies", {
          method: "POST",
          body: JSON.stringify({
            name: el("esc-name").value.trim(),
            site_code: el("esc-site").value,
            severity: el("esc-sev").value,
            tier1_minutes: Number(el("esc-t1").value),
            tier2_minutes: Number(el("esc-t2").value),
            tier3_minutes: Number(el("esc-t3").value),
            notify_channels: el("esc-channels").value.trim(),
            is_enabled: true,
          }),
        });
        el("escalation-form").reset();
        showToast(`Escalation policy '${created.name}' saved.`);
        await refreshAllData();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    el("user-create-form").addEventListener("submit", async (evt) => {
      evt.preventDefault();
      try {
        const u = await apiFetch("/api/v1/auth/users", {
          method: "POST",
          body: JSON.stringify({
            email: el("nu-email").value.trim(),
            full_name: el("nu-name").value.trim(),
            password: el("nu-pass").value,
            role: el("nu-role").value,
            site_code: el("nu-site").value,
          }),
        });
        el("user-create-form").reset();
        showToast(`Account ${u.email} (${u.role}) created.`);
        await refreshAllData();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    el("drawer-triage-form").addEventListener("submit", async (evt) => {
      evt.preventDefault();
      if (!state.selectedTicketId) return;
      try {
        const updated = await apiFetch(`/api/v1/tickets/${state.selectedTicketId}/triage`, {
          method: "PATCH",
          body: JSON.stringify({
            triage_disposition: el("tr-disposition").value,
            tuning_note: el("tr-tuning-note").value.trim() || null,
            war_room_url: el("tr-war-room").value.trim() || null,
          }),
        });
        el("drawer-disp-badge").textContent = updated.triage_disposition;
        showToast(`Triage ${updated.ticket_code} saved: ${updated.triage_disposition}.`);
        await refreshAllData();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    el("soc-hunt-form").addEventListener("submit", async (evt) => {
      evt.preventDefault();
      const params = new URLSearchParams();
      if (state.user && state.user.site_code === "ALL" && state.siteFilter !== "ALL") params.set("site", state.siteFilter);
      if (el("hunt-q").value.trim()) params.set("q", el("hunt-q").value.trim());
      if (el("hunt-ip").value.trim()) params.set("src_ip", el("hunt-ip").value.trim());
      if (el("hunt-host").value.trim()) params.set("host", el("hunt-host").value.trim());
      if (el("hunt-mitre").value.trim()) params.set("mitre", el("hunt-mitre").value.trim());
      try {
        const rows = await apiFetch(`/api/v1/soc/hunt/alerts?${params.toString()}`);
        renderHuntAlertsTable(rows);
        showToast(`Found ${rows.length} raw alert(s).`);
      } catch (err) {
        showToast(err.message, true);
      }
    });

    el("soc-purple-run-btn").addEventListener("click", async () => {
      try {
        const res = await apiFetch("/api/v1/soc/detection-test", { method: "POST", body: JSON.stringify({}) });
        const body = el("soc-purple-tbody");
        body.replaceChildren();
        for (const r of res.results || []) {
          const tr = document.createElement("tr");
          const tdH = document.createElement("td");
          tdH.textContent = r.label;
          const tdM = document.createElement("td");
          tdM.textContent = `${r.mitre_mapped} • [${(r.matched_workflows || []).join(", ")}]`;
          const tdS = document.createElement("td");
          tdS.appendChild(makeBadge(r.status, r.status === "PASS" ? "success" : "danger"));
          tr.append(tdH, tdM, tdS);
          body.appendChild(tr);
        }
        showToast(`Detection test: ${res.passed}/${res.total_hypotheses} PASS.`);
      } catch (err) {
        showToast(err.message, true);
      }
    });

    el("soc-report-refresh-btn").addEventListener("click", async () => {
      const m = el("soc-report-month").value;
      const params = new URLSearchParams();
      if (state.user && state.user.site_code === "ALL" && state.siteFilter !== "ALL") params.set("site", state.siteFilter);
      if (m) params.set("month", m);
      try {
        const rep = await apiFetch(`/api/v1/soc/reports/monthly?${params.toString()}`);
        renderSocReportKpis(rep);
        showToast(`Monthly SOC Report ${rep.month} loaded.`);
      } catch (err) {
        showToast(err.message, true);
      }
    });

    el("soc-report-dl-btn").addEventListener("click", async () => {
      const m = el("soc-report-month").value;
      const params = new URLSearchParams({ format: "markdown" });
      if (state.user && state.user.site_code === "ALL" && state.siteFilter !== "ALL") params.set("site", state.siteFilter);
      if (m) params.set("month", m);
      try {
        const md = await apiFetch(`/api/v1/soc/reports/monthly?${params.toString()}`);
        const blob = new Blob([typeof md === "string" ? md : JSON.stringify(md)], { type: "text/markdown;charset=utf-8" });
        const url = URL.createObjectURL(blob);
        const link = document.createElement("a");
        link.href = url;
        link.download = `snoc-monthly-soc-report-${m || "current"}.md`;
        document.body.appendChild(link);
        link.click();
        link.remove();
        URL.revokeObjectURL(url);
        showToast("Monthly SOC Report downloaded.");
      } catch (err) {
        showToast(err.message, true);
      }
    });

    el("soc-pub-scan-btn").addEventListener("click", async () => {
      try {
        const res = await apiFetch("/api/v1/soc/public-assets/scan", { method: "POST", body: JSON.stringify({}) });
        showToast(`Public asset scan: ${res.assets_checked} checked, ${res.drifts_detected} drift(s).`);
        await refreshAllData();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    el("soc-pub-form").addEventListener("submit", async (evt) => {
      evt.preventDefault();
      try {
        await apiFetch("/api/v1/soc/public-assets", {
          method: "POST",
          body: JSON.stringify({
            name: el("pub-name").value.trim(),
            domain: el("pub-domain").value.trim(),
            site_code: el("pub-site").value,
            url: el("pub-url").value.trim(),
          }),
        });
        el("soc-pub-form").reset();
        showToast("Public asset monitor added.");
        await refreshAllData();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    el("soc-call-form").addEventListener("submit", async (evt) => {
      evt.preventDefault();
      try {
        await apiFetch("/api/v1/soc/call-tree", {
          method: "POST",
          body: JSON.stringify({
            full_name: el("ct-name").value.trim(),
            role_title: el("ct-role").value.trim(),
            priority_order: Number(el("ct-prio").value) || 1,
            phone: el("ct-phone").value.trim(),
            email: el("ct-email").value.trim(),
            site_code: el("ct-site").value,
            notify_method: "PHONE_AND_EMAIL",
          }),
        });
        el("soc-call-form").reset();
        showToast("Call-tree contact saved.");
        await refreshAllData();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    el("soc-sr-form").addEventListener("submit", async (evt) => {
      evt.preventDefault();
      try {
        const sr = await apiFetch("/api/v1/soc/service-requests", {
          method: "POST",
          body: JSON.stringify({
            request_type: el("sr-type").value,
            site_code: el("sr-site").value,
            title: el("sr-title").value.trim(),
            description: el("sr-desc").value.trim(),
          }),
        });
        el("soc-sr-form").reset();
        showToast(`Service request ${sr.request_code} created.`);
        await refreshAllData();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    document.addEventListener("keydown", (evt) => {
      if (evt.key === "Escape") {
        document.body.classList.remove("wallboard-mode");
        if (!el("password-modal").classList.contains("hidden")) closePasswordModal();
        if (!el("mfa-modal").classList.contains("hidden")) closeMfaModal();
        if (!el("ticket-drawer").classList.contains("hidden")) closeTicketDrawer();
        closeMobileNav();
      }
      if ((evt.ctrlKey || evt.metaKey) && evt.key.toLowerCase() === "k") {
        if (state.user) {
          evt.preventDefault();
          switchTab("tickets");
          el("ticket-search").focus();
        }
      }
    });
  }

  wireEvents();
  initSession();
})();
