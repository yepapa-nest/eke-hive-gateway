(() => {
  const state = {
    tab: "overview",
    hours: 24,
    timer: null,
    selectedAccount: null,
  };

  const $ = (id) => document.getElementById(id);
  const fmtNum = (n) => Number(n || 0).toLocaleString("en-US");
  const fmtCompact = (n) => {
    const v = Number(n || 0);
    if (v >= 1e9) return (v / 1e9).toFixed(2) + "B";
    if (v >= 1e6) return (v / 1e6).toFixed(2) + "M";
    if (v >= 1e3) return (v / 1e3).toFixed(1) + "K";
    return String(v);
  };
  const fmtTime = (iso) => {
    if (!iso) return "—";
    const d = new Date(iso);
    const mm = String(d.getMonth() + 1).padStart(2, "0");
    const dd = String(d.getDate()).padStart(2, "0");
    const hh = String(d.getHours()).padStart(2, "0");
    const mi = String(d.getMinutes()).padStart(2, "0");
    const ss = String(d.getSeconds()).padStart(2, "0");
    return `${mm}-${dd} ${hh}:${mi}:${ss}`;
  };
  const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

  function toast(msg, isErr = false) {
    const el = document.createElement("div");
    el.className = "toast" + (isErr ? " err" : "");
    el.textContent = msg;
    $("toast-region").appendChild(el);
    setTimeout(() => el.remove(), 3200);
  }

  async function api(path, opts = {}) {
    const res = await fetch(path, {
      headers: { "Content-Type": "application/json", ...(opts.headers || {}) },
      ...opts,
    });
    if (res.status === 401 || res.status === 403) {
      toast("Admin authorization required", true);
      throw new Error("unauthorized");
    }
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      const msg = data?.detail?.error?.message || data?.detail || data?.error?.message || `HTTP ${res.status}`;
      toast(msg, true);
      throw new Error(msg);
    }
    return data;
  }

  function statusBadge(st) {
    if (["ok", "active", "ready"].includes(st)) return `<span class="badge badge-ok">${esc(st)}</span>`;
    if (["cancelled", "suspended", "disabled", "rate_limited"].includes(st)) return `<span class="badge badge-warn">${esc(st)}</span>`;
    if (["quota_exceeded", "context_exceeded", "banned", "revoked", "error"].includes(st)) return `<span class="badge badge-err">${esc(st)}</span>`;
    return `<span class="badge badge-neutral">${esc(st)}</span>`;
  }

  // ---------- Navigation & History URL Routing ----------
  const TAB_TITLES = {
    overview: "Overview",
    policy: "Policy & Limits",
    identities: "Identities & Keys",
    workers: "Workers & Nodes",
    ledger: "Request Ledger",
  };
  const VALID_HOURS = [1, 6, 24, 168, 720];

  function buildUrl(tab, accountId = null, hours = null) {
    let path = `/admin/${tab}`;
    if (tab === "identities" && accountId) {
      path = `/admin/identities/${encodeURIComponent(accountId)}`;
    }
    if (tab === "overview" && hours && hours !== 24) {
      return `${path}?hours=${hours}`;
    }
    return path;
  }

  function parseRoute(pathname, search) {
    const clean = (pathname || "/admin").replace(/\/+$/, "") || "/admin";
    const params = new URLSearchParams(search || "");
    const hRaw = Number(params.get("hours"));
    const hours = VALID_HOURS.includes(hRaw) ? hRaw : state.hours;

    const idMatch = clean.match(/^\/admin\/identities\/([^/]+)$/);
    if (idMatch) {
      return { tab: "identities", accountId: decodeURIComponent(idMatch[1]), hours };
    }
    const tabMatch = clean.match(/^\/admin\/([^/]+)$/);
    if (tabMatch && TAB_TITLES[tabMatch[1]]) {
      return { tab: tabMatch[1], accountId: null, hours };
    }
    return { tab: "overview", accountId: null, hours };
  }

  function syncUrl(tab, accountId = null, mode = "push") {
    const target = buildUrl(tab, accountId, state.hours);
    const current = window.location.pathname + window.location.search;
    if (current === target) return;
    if (mode === "replace") {
      window.history.replaceState({ tab, accountId, hours: state.hours }, "", target);
    } else if (mode === "push") {
      window.history.pushState({ tab, accountId, hours: state.hours }, "", target);
    }
  }

  function setActiveTabUI(tab) {
    state.tab = tab;
    document.querySelectorAll("#nav-tabs .nav-item").forEach((el) => {
      el.classList.toggle("active", el.dataset.tab === tab);
    });
    document.querySelectorAll(".tab-panel").forEach((p) => {
      p.classList.toggle("active", p.id === `tab-${tab}`);
    });
    const title = TAB_TITLES[tab] || tab;
    $("page-title").textContent = title;
    document.title = `${title} — Eke Hive Gateway`;
  }

  function setWindowUI(hours) {
    state.hours = hours;
    document.querySelectorAll("#window-selector button").forEach((b) => {
      b.classList.toggle("active", Number(b.dataset.hours) === hours);
    });
  }

  async function applyRoute(route, { historyMode = "none" } = {}) {
    if (route.hours && VALID_HOURS.includes(route.hours)) {
      setWindowUI(route.hours);
    }
    setActiveTabUI(route.tab);
    if (historyMode !== "none") {
      syncUrl(route.tab, route.accountId, historyMode);
    }
    if (!route.accountId) {
      closeDrawer({ syncHistory: false });
    }
    await refreshCurrentTab();
    if (route.tab === "identities" && route.accountId) {
      try {
        await openIdentityDrawer(route.accountId, { syncHistory: false });
      } catch (_) {
        closeDrawer({ syncHistory: false });
        syncUrl("identities", null, "replace");
      }
    }
  }

  document.querySelectorAll("#nav-tabs .nav-item").forEach((link) => {
    link.addEventListener("click", (e) => {
      // Allow Cmd/Ctrl/Shift/middle click to open in a new tab natively
      if (e.metaKey || e.ctrlKey || e.shiftKey || e.altKey || e.button !== 0) return;
      e.preventDefault();
      const targetTab = link.dataset.tab;
      applyRoute({ tab: targetTab, accountId: null, hours: state.hours }, { historyMode: "push" });
    });
  });

  window.addEventListener("popstate", () => {
    const route = parseRoute(window.location.pathname, window.location.search);
    applyRoute(route, { historyMode: "none" });
  });

  document.querySelectorAll("#window-selector button").forEach((btn) => {
    btn.addEventListener("click", () => {
      setWindowUI(Number(btn.dataset.hours));
      if (state.tab === "overview") {
        syncUrl("overview", null, "replace");
      }
      loadOverview();
    });
  });

  $("btn-refresh").addEventListener("click", () => refreshCurrentTab());
  $("auto-refresh").addEventListener("change", setupAutoRefresh);

  function setupAutoRefresh() {
    if (state.timer) clearInterval(state.timer);
    if ($("auto-refresh").checked) {
      state.timer = setInterval(() => {
        if (state.tab === "overview" || state.tab === "workers") loadOverview();
      }, 10000);
    }
  }

  async function refreshCurrentTab() {
    if (state.tab === "overview") await loadOverview();
    else if (state.tab === "policy") await loadPolicy();
    else if (state.tab === "identities") await loadIdentities();
    else if (state.tab === "workers") await loadOverview();
    else if (state.tab === "ledger") await loadLedger();
  }

  // ---------- Overview & Workers ----------
  async function loadMe() {
    try {
      const me = await api("/admin/api/me");
      $("admin-email").textContent = me.email || "—";
      $("node-meta").textContent = `${me.node_id} · ${me.role}`;
    } catch (_) {}
  }

  function renderTimeseriesSVG(series) {
    const wrap = $("timeseries-chart");
    if (!series || series.length === 0) {
      wrap.innerHTML = `<div class="chart-empty">No traffic recorded in this time window.</div>`;
      return;
    }
    const W = 680, H = 190, padL = 44, padR = 12, padT = 10, padB = 26;
    const plotW = W - padL - padR;
    const plotH = H - padT - padB;
    const totals = series.map((d) => (d.uncached_input || 0) + (d.cached_input || 0) + (d.output_tokens || 0));
    const maxVal = Math.max(1, ...totals);
    const barStep = plotW / Math.max(1, series.length);
    const barW = Math.max(4, Math.min(28, barStep * 0.68));

    let grid = "";
    for (let i = 0; i <= 4; i++) {
      const y = padT + (plotH * i) / 4;
      const val = Math.round(maxVal * (1 - i / 4));
      grid += `<line x1="${padL}" y1="${y}" x2="${W - padR}" y2="${y}" stroke="#edf0f4" stroke-width="1"/>`;
      grid += `<text x="${padL - 6}" y="${y + 3}" text-anchor="end" font-size="9.5" fill="#6b7280" font-family="monospace">${fmtCompact(val)}</text>`;
    }

    let bars = "";
    const labelEvery = Math.max(1, Math.ceil(series.length / 8));
    series.forEach((d, idx) => {
      const x = padL + idx * barStep + (barStep - barW) / 2;
      const hIn = ((d.uncached_input || 0) / maxVal) * plotH;
      const hCa = ((d.cached_input || 0) / maxVal) * plotH;
      const hOut = ((d.output_tokens || 0) / maxVal) * plotH;

      let yCur = padT + plotH;
      if (hIn > 0) {
        yCur -= hIn;
        bars += `<rect x="${x}" y="${yCur}" width="${barW}" height="${hIn}" fill="#111827"><title>${esc(d.ts)}\nUncached In: ${fmtNum(d.uncached_input)}</title></rect>`;
      }
      if (hOut > 0) {
        yCur -= hOut;
        bars += `<rect x="${x}" y="${yCur}" width="${barW}" height="${hOut}" fill="#059669"><title>${esc(d.ts)}\nOutput: ${fmtNum(d.output_tokens)}</title></rect>`;
      }
      if (hCa > 0) {
        yCur -= hCa;
        bars += `<rect x="${x}" y="${yCur}" width="${barW}" height="${hCa}" fill="#93c5fd"><title>${esc(d.ts)}\nCached: ${fmtNum(d.cached_input)}</title></rect>`;
      }
      if (idx % labelEvery === 0 || idx === series.length - 1) {
        const dt = new Date(d.ts);
        const lbl = state.hours <= 72
          ? `${String(dt.getHours()).padStart(2, "0")}:00`
          : `${dt.getMonth() + 1}/${dt.getDate()}`;
        bars += `<text x="${x + barW / 2}" y="${H - 7}" text-anchor="middle" font-size="9.5" fill="#6b7280" font-family="monospace">${lbl}</text>`;
      }
    });

    wrap.innerHTML = `<svg viewBox="0 0 ${W} ${H}" width="100%" height="190" preserveAspectRatio="none">${grid}${bars}</svg>`;
  }

  function renderWorkerCard(w, editable = false) {
    const tel = w.telemetry || {};
    const healthy = tel.healthy === true;
    const concPct = Math.min(100, Math.round(((w.active_requests || 0) / Math.max(1, w.max_concurrent)) * 100));
    const ctxPct = Math.min(100, Math.round(((w.active_ctx_tokens || 0) / Math.max(1, w.max_active_ctx)) * 100));
    const vramUsed = tel.vram_used_mib || 0;
    const vramTotal = tel.vram_total_mib || 0;
    const vramPct = vramTotal > 0 ? Math.min(100, Math.round((vramUsed / vramTotal) * 100)) : 0;
    const expTxt = tel.experts_total ? `${fmtNum(tel.experts_resident)}/${fmtNum(tel.experts_total)}` : "—";
    const statusHtml = !w.enabled
      ? `<span class="badge badge-neutral">disabled</span>`
      : healthy
      ? `<span class="badge badge-ok">ready · ${tel.ping_ms ?? 0}ms</span>`
      : `<span class="badge badge-err">${esc(tel.error || tel.state || "offline")}</span>`;

    const actionsHtml = editable
      ? `<div style="display:flex;gap:6px;margin-top:10px;justify-content:flex-end;">
           <button class="btn btn-xs" data-worker-action="edit" data-worker-id="${esc(w.worker_id)}">Edit</button>
           <button class="btn btn-xs btn-danger" data-worker-action="delete" data-worker-id="${esc(w.worker_id)}">Delete</button>
         </div>`
      : "";

    return `
      <div class="worker-card">
        <div class="worker-top">
          <div>
            <div class="worker-name">${esc(w.name)} <span class="mono muted" style="font-weight:400;">(${esc(w.worker_id)})</span></div>
            <div class="mono muted" style="font-size:11px;">${esc(w.upstream_url)} · region=${esc(w.region)} · weight=${w.weight} · experts=${expTxt}</div>
          </div>
          ${statusHtml}
        </div>
        <div class="meter-grid">
          <div>
            <div class="meter-label"><span>Concurrency</span><span class="mono">${w.active_requests} / ${w.max_concurrent}</span></div>
            <div class="bar"><div class="bar-fill ${concPct > 85 ? "red" : concPct > 65 ? "amber" : ""}" style="width:${concPct}%"></div></div>
          </div>
          <div>
            <div class="meter-label"><span>Active Context</span><span class="mono">${fmtCompact(w.active_ctx_tokens)} / ${fmtCompact(w.max_active_ctx)}</span></div>
            <div class="bar"><div class="bar-fill ${ctxPct > 85 ? "red" : ctxPct > 65 ? "amber" : ""}" style="width:${ctxPct}%"></div></div>
          </div>
          <div>
            <div class="meter-label"><span>GPU VRAM</span><span class="mono">${vramTotal ? (vramUsed / 1024).toFixed(1) + " / " + (vramTotal / 1024).toFixed(0) + " GiB" : "—"}</span></div>
            <div class="bar"><div class="bar-fill green" style="width:${vramPct}%"></div></div>
          </div>
        </div>
        ${actionsHtml}
      </div>
    `;
  }

  let cachedWorkers = [];
  function editWorker(wid) {
    const w = cachedWorkers.find((x) => x.worker_id === wid);
    if (!w) return;
    $("wf-id").value = w.worker_id;
    $("wf-name").value = w.name;
    $("wf-url").value = w.upstream_url;
    $("wf-conc").value = w.max_concurrent;
    $("wf-ctx").value = w.max_active_ctx;
    $("wf-weight").value = w.weight;
    $("wf-region").value = w.region;
    $("wf-enabled").checked = !!w.enabled;
  }
  async function deleteWorker(wid) {
    if (!confirm(`Delete worker '${wid}'?`)) return;
    await api(`/admin/api/workers/${encodeURIComponent(wid)}`, { method: "DELETE" });
    toast(`Worker ${wid} removed`);
    await loadOverview();
  }
  $("workers-manage-list").addEventListener("click", (e) => {
    const btn = e.target.closest("[data-worker-action]");
    if (!btn) return;
    const wid = btn.dataset.workerId;
    if (btn.dataset.workerAction === "edit") editWorker(wid);
    else if (btn.dataset.workerAction === "delete") deleteWorker(wid);
  });

  async function loadOverview() {
    const data = await api(`/admin/api/overview?hours=${state.hours}`);
    const s = data.summary;
    const inv = data.inventory;
    const live = data.live;
    const rates = data.runtime_settings?.credit_rates || {};

    $("dot-pg").className = "dot " + (live.db_ok ? "ok" : "err");
    $("txt-pg").textContent = live.db_ok ? "connected" : "down";
    $("dot-redis").className = "dot " + (live.redis_ok ? "ok" : "err");
    $("txt-redis").textContent = live.redis_ok ? "connected" : "down";

    $("live-inflight-pill").textContent = `Inflight: ${live.global_inflight} / ${live.max_concurrent_requests}`;
    $("live-ctx-pill").textContent = `Active Ctx: ${fmtCompact(live.total_active_ctx_tokens)} / ${fmtCompact(live.max_active_ctx_tokens)}`;

    $("kpi-reqs").textContent = fmtNum(s.total_requests);
    $("kpi-reqs-sub").textContent = `ok ${fmtNum(s.ok_requests)} (${s.success_rate_pct ?? 0}%) · 402 ${fmtNum(s.quota_rejected)} · 429 ${fmtNum(s.rate_limited)} · err ${fmtNum(s.error_requests)}`;
    $("kpi-credits").textContent = fmtCompact(s.credits_charged);
    $("kpi-credits-sub").textContent = `rates in:${rates.uncached_input ?? 1} / cache:${rates.cached_input ?? 0} / out:${rates.output ?? 1}`;
    $("kpi-cache").textContent = `${s.cache_hit_pct}%`;
    $("kpi-cache-sub").textContent = `${fmtCompact(s.cached_tokens)} cached / ${fmtCompact(s.prompt_tokens)} prompt`;
    $("kpi-out").textContent = fmtCompact(s.completion_tokens);
    $("kpi-out-sub").textContent = `${fmtCompact(s.uncached_input_tokens)} uncached input`;
    $("kpi-ttft").textContent = `${Math.round(s.avg_ttft_ms)} ms`;
    $("kpi-ttft-sub").textContent = `p50 ${Math.round(s.p50_ttft_ms ?? 0)} · p95 ${Math.round(s.p95_ttft_ms)} ms · lat avg ${Math.round(s.avg_latency_ms)} / p95 ${Math.round(s.p95_latency_ms ?? 0)} ms`;
    $("kpi-accts").textContent = fmtNum(inv.active_accounts);
    $("kpi-accts-sub").textContent = `${fmtNum(inv.total_accounts)} total · ${fmtNum(inv.active_devices)} devices · ${fmtNum(inv.active_keys)} keys`;

    $("kpi-decode-tps").textContent = `${(s.avg_decode_tps ?? 0).toFixed(1)} tok/s`;
    $("kpi-decode-tps-sub").textContent = `p50 ${(s.p50_decode_tps ?? 0).toFixed(1)} · p95 ${(s.p95_decode_tps ?? 0).toFixed(1)} · E2E ${(s.avg_e2e_tps ?? 0).toFixed(1)} tok/s`;
    $("kpi-prefill-tps").textContent = `${fmtCompact(Math.round(s.avg_prefill_tps ?? 0))} tok/s`;
    $("kpi-prefill-tps-sub").textContent = `uncached in / TTFT · p50 TTFT ${Math.round(s.p50_ttft_ms ?? 0)} ms`;
    $("kpi-avg-in").textContent = `${fmtNum(Math.round(s.avg_prompt_tokens ?? 0))} tok`;
    $("kpi-avg-in-sub").textContent = `p50 ${fmtNum(Math.round(s.p50_prompt_tokens ?? 0))} · p95 ${fmtNum(Math.round(s.p95_prompt_tokens ?? 0))} · uncached ${fmtNum(Math.round(s.avg_uncached_input_tokens ?? 0))}`;
    $("kpi-avg-out").textContent = `${fmtNum(Math.round(s.avg_completion_tokens ?? 0))} tok`;
    $("kpi-avg-out-sub").textContent = `p50 ${fmtNum(Math.round(s.p50_completion_tokens ?? 0))} · p95 ${fmtNum(Math.round(s.p95_completion_tokens ?? 0))} · max ${fmtNum(s.max_completion_tokens ?? 0)}`;

    renderTimeseriesSVG(data.timeseries);

    cachedWorkers = live.workers || [];
    $("overview-workers").innerHTML = live.workers.map((w) => renderWorkerCard(w, false)).join("") || `<div class="muted">No workers registered.</div>`;
    $("workers-manage-list").innerHTML = live.workers.map((w) => renderWorkerCard(w, true)).join("") || `<div class="muted">No workers registered.</div>`;

    $("active-nodes-list").innerHTML = (live.nodes || []).map((n) => `
      <div class="node-row">
        <div><span class="mono" style="font-weight:600;">${esc(n.node_id)}</span> <span class="badge badge-info">${esc(n.role)}</span></div>
        <div class="mono muted" style="font-size:11px;">${esc(n.public_url)}</div>
      </div>
    `).join("") || `<div class="muted">No active nodes.</div>`;

    $("profile-stats-body").innerHTML = (data.by_profile || []).map((r) => `
      <tr>
        <td class="mono" style="font-weight:600;">${esc(r.profile_id)}</td>
        <td class="num">${fmtNum(r.requests)}</td>
        <td class="num">${fmtNum(r.prompt_tokens)}</td>
        <td class="num">${(r.cache_hit_pct ?? 0).toFixed(1)}%</td>
        <td class="num">${fmtNum(r.completion_tokens)}</td>
        <td class="num mono">${fmtNum(Math.round(r.avg_prompt_tokens ?? 0))} / ${fmtNum(Math.round(r.avg_completion_tokens ?? 0))}</td>
        <td class="num mono">${(r.avg_decode_tps ?? 0).toFixed(1)}</td>
        <td class="num mono">${Math.round(r.avg_ttft_ms)} / ${Math.round(r.p95_ttft_ms ?? 0)} ms</td>
        <td class="num">${fmtNum(r.credits)}</td>
      </tr>
    `).join("") || `<tr><td colspan="9" class="muted" style="text-align:center;padding:18px;">No requests in selected window.</td></tr>`;
  }

  // ---------- Policy & Profiles ----------
  document.querySelectorAll("[data-quota-preset]").forEach((btn) => {
    btn.addEventListener("click", () => { $("pol-default-quota").value = btn.dataset.quotaPreset; });
  });
  document.querySelectorAll("[data-ctx-preset]").forEach((btn) => {
    btn.addEventListener("click", () => { $("pol-max-ctx").value = btn.dataset.ctxPreset; });
  });

  async function loadPolicy() {
    const data = await api("/admin/api/policy");
    const rs = data.runtime_settings;
    const conc = rs.concurrency_limits || {};
    const rates = rs.credit_rates || {};

    $("pol-default-quota").value = rs.default_quota_credits ?? 30000000;
    $("pol-default-key-status").value = rs.default_key_status || "active";
    $("pol-default-profile").value = rs.default_profile_id || "qwen4-assistant";
    $("pol-max-keys-dev").value = rs.max_keys_per_device ?? 5;
    $("pol-max-devs-acct").value = rs.max_devices_per_account ?? 10;
    $("pol-issue-enabled").checked = rs.key_issue_enabled !== false;
    $("pol-require-google").checked = !!rs.require_google_id;

    $("pol-max-ctx").value = rs.max_context_length ?? 262144;
    $("pol-max-thinking").value = rs.max_thinking_level || "high";
    $("pol-max-conc").value = conc.max_concurrent_requests ?? 10;
    $("pol-max-active-ctx").value = conc.max_active_ctx_tokens ?? 280000;
    $("pol-per-key-conc").value = conc.per_key_concurrency ?? 2;
    $("pol-min-reserve").value = conc.min_reserve_output_tokens ?? 128;

    $("pol-rate-in").value = rates.uncached_input ?? 1.0;
    $("pol-rate-cached").value = rates.cached_input ?? 0.0;
    $("pol-rate-out").value = rates.output ?? 1.0;

    const lvOpts = (sel) => ["off", "low", "medium", "high", "xhigh"].map((v) => `<option value="${v}" ${v === sel ? "selected" : ""}>${v}</option>`).join("");
    $("profiles-edit-body").innerHTML = (data.profiles || []).map((p) => `
      <tr data-pid="${esc(p.profile_id)}">
        <td class="mono" style="font-weight:600;">${esc(p.profile_id)}</td>
        <td><input type="text" class="pf-up" value="${esc(p.upstream_model)}" style="width:130px;" /></td>
        <td><input type="number" class="pf-ctx" value="${p.max_context_length}" step="4096" style="width:92px;" /></td>
        <td><input type="number" class="pf-mt" value="${p.max_tokens}" step="512" style="width:80px;" /></td>
        <td><input type="number" class="pf-mtt" value="${p.max_thinking_tokens}" step="512" style="width:80px;" /></td>
        <td>
          <div style="display:flex;gap:4px;">
            <select class="pf-def-lv">${lvOpts(p.default_thinking_level)}</select>
            <select class="pf-max-lv">${lvOpts(p.max_thinking_level)}</select>
          </div>
        </td>
        <td><input type="number" class="pf-prio" value="${p.priority}" style="width:54px;" /></td>
        <td><input type="number" class="pf-conc" value="${p.max_concurrent}" style="width:54px;" /></td>
        <td><input type="checkbox" class="pf-hanja" ${p.hanja_filter ? "checked" : ""} /></td>
        <td><input type="checkbox" class="pf-en" ${p.enabled ? "checked" : ""} /></td>
        <td><button class="btn btn-xs btn-primary pf-save">Save</button></td>
      </tr>
    `).join("");

    document.querySelectorAll("#profiles-edit-body .pf-save").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const tr = btn.closest("tr");
        const pid = tr.dataset.pid;
        await api(`/admin/api/profiles/${encodeURIComponent(pid)}`, {
          method: "PUT",
          body: JSON.stringify({
            upstream_model: tr.querySelector(".pf-up").value.trim(),
            max_context_length: Number(tr.querySelector(".pf-ctx").value),
            max_tokens: Number(tr.querySelector(".pf-mt").value),
            max_thinking_tokens: Number(tr.querySelector(".pf-mtt").value),
            default_thinking_level: tr.querySelector(".pf-def-lv").value,
            max_thinking_level: tr.querySelector(".pf-max-lv").value,
            priority: Number(tr.querySelector(".pf-prio").value),
            max_concurrent: Number(tr.querySelector(".pf-conc").value),
            hanja_filter: tr.querySelector(".pf-hanja").checked,
            enabled: tr.querySelector(".pf-en").checked,
          }),
        });
        toast(`Profile '${pid}' updated`);
      });
    });
  }

  $("btn-save-global-policy").addEventListener("click", async () => {
    const payload = {
      default_quota_credits: Number($("pol-default-quota").value),
      default_key_status: $("pol-default-key-status").value,
      default_profile_id: $("pol-default-profile").value.trim() || "qwen4-assistant",
      max_keys_per_device: Number($("pol-max-keys-dev").value),
      max_devices_per_account: Number($("pol-max-devs-acct").value),
      key_issue_enabled: $("pol-issue-enabled").checked,
      require_google_id: $("pol-require-google").checked,
      max_context_length: Number($("pol-max-ctx").value),
      max_thinking_level: $("pol-max-thinking").value,
      credit_rates: {
        uncached_input: Number($("pol-rate-in").value),
        cached_input: Number($("pol-rate-cached").value),
        output: Number($("pol-rate-out").value),
      },
      concurrency_limits: {
        max_concurrent_requests: Number($("pol-max-conc").value),
        max_active_ctx_tokens: Number($("pol-max-active-ctx").value),
        per_key_concurrency: Number($("pol-per-key-conc").value),
        min_reserve_output_tokens: Number($("pol-min-reserve").value),
      },
    };
    await api("/admin/api/policy", { method: "PUT", body: JSON.stringify(payload) });
    toast("Global policy saved and broadcast to all gateway nodes");
  });

  // ---------- Worker Form ----------
  $("worker-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const wid = $("wf-id").value.trim();
    if (!wid) return;
    await api(`/admin/api/workers/${encodeURIComponent(wid)}`, {
      method: "PUT",
      body: JSON.stringify({
        name: $("wf-name").value.trim(),
        upstream_url: $("wf-url").value.trim(),
        max_concurrent: Number($("wf-conc").value),
        max_active_ctx: Number($("wf-ctx").value),
        weight: Number($("wf-weight").value),
        region: $("wf-region").value.trim() || "remote",
        enabled: $("wf-enabled").checked,
      }),
    });
    toast(`Worker '${wid}' saved`);
    await loadOverview();
  });

  // ---------- Identities & Drawer ----------
  async function loadIdentities() {
    const q = encodeURIComponent($("id-search").value.trim());
    const st = encodeURIComponent($("id-status-filter").value);
    const data = await api(`/admin/api/identities?q=${q}&status=${st}&limit=100`);
    const tbody = $("identities-body");
    tbody.innerHTML = (data.items || []).map((a) => {
      const pct = a.quota_credits > 0 ? Math.min(100, Math.round((a.used_credits / a.quota_credits) * 100)) : 100;
      const barCls = a.quota_credits === 0 ? "red" : pct > 90 ? "red" : pct > 70 ? "amber" : "green";
      return `
        <tr data-acct="${esc(a.account_id)}">
          <td class="mono" style="font-weight:600;">${esc(a.account_id)}</td>
          <td><span class="badge badge-neutral">${esc(a.auth_provider)}</span> ${a.provider_sub_hint ? `<span class="mono muted">${esc(a.provider_sub_hint)}…</span>` : ""}</td>
          <td>${a.device_count} dev <span class="muted">${esc(a.platforms)}</span> · ${a.active_key_count} key</td>
          <td style="min-width:170px;">
            <div class="meter-label"><span class="mono">${fmtCompact(a.used_credits)} / ${fmtCompact(a.quota_credits)}</span><span class="mono">${a.quota_credits === 0 ? "0" : pct + "%"}</span></div>
            <div class="bar"><div class="bar-fill ${barCls}" style="width:${pct}%"></div></div>
          </td>
          <td class="num">${fmtNum(a.reqs_24h)}</td>
          <td>${statusBadge(a.status)}</td>
          <td class="mono muted">${fmtTime(a.last_used_at)}</td>
          <td class="muted">${esc(a.note)}</td>
        </tr>
      `;
    }).join("") || `<tr><td colspan="8" class="muted" style="text-align:center;padding:24px;">No identities found.</td></tr>`;

    tbody.querySelectorAll("tr[data-acct]").forEach((tr) => {
      tr.addEventListener("click", () => openIdentityDrawer(tr.dataset.acct));
    });
  }

  $("btn-id-search").addEventListener("click", loadIdentities);
  $("id-search").addEventListener("keydown", (e) => { if (e.key === "Enter") loadIdentities(); });
  $("id-status-filter").addEventListener("change", loadIdentities);

  function closeDrawer({ syncHistory = true } = {}) {
    $("drawer-backdrop").classList.add("hidden");
    $("identity-drawer").classList.add("hidden");
    state.selectedAccount = null;
    if (syncHistory && state.tab === "identities") {
      syncUrl("identities", null, "push");
    }
  }
  $("btn-close-drawer").addEventListener("click", () => closeDrawer({ syncHistory: true }));
  $("drawer-backdrop").addEventListener("click", () => closeDrawer({ syncHistory: true }));

  async function openIdentityDrawer(accountId, { syncHistory = true } = {}) {
    state.selectedAccount = accountId;
    if (syncHistory) {
      syncUrl("identities", accountId, "push");
    }
    const d = await api(`/admin/api/identities/${encodeURIComponent(accountId)}`);
    const a = d.account;
    const ov = a.override_json || {};

    $("drw-account-id").textContent = a.account_id;
    $("drw-account-meta").textContent = `provider=${a.auth_provider} · sub=${a.provider_sub_hint || "none"} · created=${fmtTime(a.created_at)}`;

    $("drawer-body").innerHTML = `
      <div class="drawer-section">
        <h3>Quota &amp; Account Controls</h3>
        <div class="form-grid">
          <div class="field">
            <label>Quota Credits</label>
            <input type="number" id="drw-quota" value="${a.quota_credits}" min="0" step="1000000" />
          </div>
          <div class="field">
            <label>Used Credits (Reserved: ${fmtNum(a.reserved_credits)})</label>
            <input type="number" id="drw-used" value="${a.used_credits}" min="0" />
          </div>
          <div class="field">
            <label>Account Status</label>
            <select id="drw-status">
              <option value="active" ${a.status === "active" ? "selected" : ""}>active</option>
              <option value="suspended" ${a.status === "suspended" ? "selected" : ""}>suspended</option>
              <option value="banned" ${a.status === "banned" ? "selected" : ""}>banned</option>
            </select>
          </div>
          <div class="field">
            <label>Anonymous Tag / Note (non-PII)</label>
            <input type="text" id="drw-note" value="${esc(a.note)}" maxlength="120" />
          </div>
          <div class="field">
            <label>Override Max Context (blank = global)</label>
            <input type="number" id="drw-ov-ctx" value="${ov.max_context_length || ""}" placeholder="262144" />
          </div>
          <div class="field">
            <label>Override Max Thinking Level</label>
            <select id="drw-ov-lv">
              <option value="">(Use Policy)</option>
              ${["off", "low", "medium", "high", "xhigh"].map((v) => `<option value="${v}" ${ov.max_thinking_level === v ? "selected" : ""}>${v}</option>`).join("")}
            </select>
          </div>
          <div class="field">
            <label>Override Max Output Tokens</label>
            <input type="number" id="drw-ov-mt" value="${ov.max_tokens || ""}" placeholder="32768" />
          </div>
          <div class="field">
            <label>Override RPM Limit (0 = off)</label>
            <input type="number" id="drw-ov-rpm" value="${ov.rpm_limit || ""}" placeholder="0" />
          </div>
        </div>
        <div class="toolbar" style="margin-top:12px;">
          <button class="btn btn-primary" id="drw-save">Save Changes</button>
          <button class="btn btn-xs" id="drw-reset-used">Reset Used → 0</button>
          <button class="btn btn-xs" id="drw-add-30m">+30M Credits</button>
          <button class="btn btn-xs" id="drw-grant-ticket">Grant Reset Ticket</button>
        </div>
      </div>

      <div class="drawer-section">
        <h3>Devices (${d.devices.length})</h3>
        ${d.devices.map((dev) => `
          <div class="node-row" style="margin-bottom:6px;">
            <div>
              <span class="mono" style="font-weight:600;">${esc(dev.device_hint)}…</span>
              <span class="muted">${esc(dev.platform)} ${esc(dev.app_version)}</span>
              ${statusBadge(dev.status)}
            </div>
            <div style="display:flex;gap:4px;">
              ${dev.status !== "active" ? `<button class="btn btn-xs" data-dev-hash="${esc(dev.device_id_hash)}" data-dev-status="active">Activate</button>` : ""}
              ${dev.status !== "banned" ? `<button class="btn btn-xs btn-danger" data-dev-hash="${esc(dev.device_id_hash)}" data-dev-status="banned">Ban</button>` : ""}
            </div>
          </div>
        `).join("") || `<div class="muted">No bound devices.</div>`}
      </div>

      <div class="drawer-section">
        <h3>API Keys (${d.keys.length})</h3>
        ${d.keys.map((k) => `
          <div class="node-row" style="margin-bottom:6px;">
            <div>
              <span class="mono" style="font-weight:600;">${esc(k.key_prefix)}…</span>
              <span class="muted">${esc(k.label)}</span>
              ${statusBadge(k.status)}
            </div>
            <div style="display:flex;gap:4px;">
              ${k.status === "disabled" ? `<button class="btn btn-xs" data-key-id="${esc(k.key_id)}" data-key-status="active">Enable</button>` : ""}
              ${k.status === "active" ? `<button class="btn btn-xs" data-key-id="${esc(k.key_id)}" data-key-status="disabled">Disable</button>` : ""}
              ${k.status !== "revoked" ? `<button class="btn btn-xs btn-danger" data-key-id="${esc(k.key_id)}" data-key-status="revoked">Revoke</button>` : ""}
            </div>
          </div>
        `).join("") || `<div class="muted">No keys.</div>`}
      </div>

      <div class="drawer-section">
        <h3>Recent Usage (${d.recent_usage.length})</h3>
        <div class="table-wrap">
          <table class="data-table">
            <thead><tr><th>Time</th><th>Profile</th><th class="num">In/Cache/Out</th><th class="num">Credits</th><th>Status</th></tr></thead>
            <tbody>
              ${d.recent_usage.slice(0, 15).map((u) => `
                <tr>
                  <td class="mono muted">${fmtTime(u.created_at)}</td>
                  <td class="mono">${esc(u.profile_id)}</td>
                  <td class="num mono">${fmtCompact(u.prompt_tokens)}/${fmtCompact(u.cached_tokens)}/${fmtCompact(u.completion_tokens)}</td>
                  <td class="num mono">${fmtCompact(u.credits_charged)}</td>
                  <td>${statusBadge(u.status)}</td>
                </tr>
              `).join("") || `<tr><td colspan="5" class="muted" style="text-align:center;">No usage yet.</td></tr>`}
            </tbody>
          </table>
        </div>
      </div>
    `;

    $("drw-save").addEventListener("click", async () => {
      const ovOut = {};
      if ($("drw-ov-ctx").value) ovOut.max_context_length = Number($("drw-ov-ctx").value);
      if ($("drw-ov-lv").value) ovOut.max_thinking_level = $("drw-ov-lv").value;
      if ($("drw-ov-mt").value) ovOut.max_tokens = Number($("drw-ov-mt").value);
      if ($("drw-ov-rpm").value) ovOut.rpm_limit = Number($("drw-ov-rpm").value);
      await api(`/admin/api/identities/${encodeURIComponent(accountId)}`, {
        method: "PATCH",
        body: JSON.stringify({
          quota_credits: Number($("drw-quota").value),
          used_credits: Number($("drw-used").value),
          status: $("drw-status").value,
          note: $("drw-note").value.trim(),
          override_json: ovOut,
        }),
      });
      toast("Identity updated");
      await openIdentityDrawer(accountId, { syncHistory: false });
      await loadIdentities();
    });

    $("drw-reset-used").addEventListener("click", async () => {
      await api(`/admin/api/identities/${encodeURIComponent(accountId)}`, {
        method: "PATCH",
        body: JSON.stringify({ reset_used: true }),
      });
      toast("Used credits reset to 0");
      await openIdentityDrawer(accountId, { syncHistory: false });
      await loadIdentities();
    });

    $("drw-add-30m").addEventListener("click", async () => {
      await api(`/admin/api/identities/${encodeURIComponent(accountId)}`, {
        method: "PATCH",
        body: JSON.stringify({ add_credits: 30000000 }),
      });
      toast("Added +30,000,000 credits");
      await openIdentityDrawer(accountId, { syncHistory: false });
      await loadIdentities();
    });

    $("drw-grant-ticket").addEventListener("click", async () => {
      const res = await api(`/admin/api/identities/${encodeURIComponent(accountId)}/tickets`, {
        method: "POST",
        body: JSON.stringify({ credit_amount: 0 }),
      });
      toast(`Granted reset ticket ${res.ticket.ticket_id}`);
      await openIdentityDrawer(accountId, { syncHistory: false });
    });

    $("drawer-backdrop").classList.remove("hidden");
    $("identity-drawer").classList.remove("hidden");
  }

  $("drawer-body").addEventListener("click", async (e) => {
    const devBtn = e.target.closest("[data-dev-hash]");
    if (devBtn) {
      const hash = devBtn.dataset.devHash;
      const st = devBtn.dataset.devStatus;
      await api(`/admin/api/devices/${encodeURIComponent(hash)}`, { method: "PATCH", body: JSON.stringify({ status: st }) });
      toast(`Device set to ${st}`);
      if (state.selectedAccount) await openIdentityDrawer(state.selectedAccount, { syncHistory: false });
      await loadIdentities();
      return;
    }
    const keyBtn = e.target.closest("[data-key-id]");
    if (keyBtn) {
      const kid = keyBtn.dataset.keyId;
      const st = keyBtn.dataset.keyStatus;
      await api(`/admin/api/keys/${encodeURIComponent(kid)}`, { method: "PATCH", body: JSON.stringify({ status: st }) });
      toast(`Key set to ${st}`);
      if (state.selectedAccount) await openIdentityDrawer(state.selectedAccount, { syncHistory: false });
      await loadIdentities();
    }
  });

  // ---------- Manual Key Modal ----------
  const toggleModal = (open) => $("modal-manual-key").classList.toggle("hidden", !open);
  $("btn-open-manual-key").addEventListener("click", () => toggleModal(true));
  $("btn-close-modal").addEventListener("click", () => toggleModal(false));
  $("btn-cancel-modal").addEventListener("click", () => toggleModal(false));

  $("manual-key-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const res = await api("/admin/api/identities/manual-key", {
      method: "POST",
      body: JSON.stringify({
        quota_credits: Number($("mk-quota").value),
        label: $("mk-label").value.trim() || "admin-issued",
        note: $("mk-note").value.trim(),
      }),
    });
    toggleModal(false);
    const banner = $("manual-key-banner");
    banner.innerHTML = `
      <div><strong>Issued Key (shown once):</strong> <code>${esc(res.api_key)}</code> <span class="muted">account=${esc(res.account_id)} · quota=${fmtNum(res.quota_credits)}</span></div>
      <div style="display:flex;gap:6px;">
        <button class="btn btn-xs" id="btn-copy-key">Copy</button>
        <button class="btn btn-xs" onclick="this.closest('.key-banner').classList.add('hidden')">Dismiss</button>
      </div>
    `;
    banner.classList.remove("hidden");
    $("btn-copy-key").addEventListener("click", () => {
      navigator.clipboard?.writeText(res.api_key);
      toast("API key copied");
    });
    await loadIdentities();
  });

  // ---------- Ledger ----------
  async function loadLedger() {
    const st = encodeURIComponent($("led-status").value);
    const pf = encodeURIComponent($("led-profile").value);
    const ac = encodeURIComponent($("led-account").value.trim());
    const data = await api(`/admin/api/ledger?status=${st}&profile_id=${pf}&account_id=${ac}&limit=100`);
    $("ledger-body").innerHTML = (data.items || []).map((r) => {
      const thinkTxt = r.thinking_requested && r.thinking_requested !== r.thinking_applied
        ? `<span class="badge badge-warn">${esc(r.thinking_requested)}→${esc(r.thinking_applied)}</span>`
        : `<span class="mono">${esc(r.thinking_applied || "—")}</span>`;
      const errDetail = r.error_code || r.error_message
        ? `<div class="muted mono" style="font-size:10.5px;max-width:220px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;" title="${esc((r.error_code ? r.error_code + ': ' : '') + (r.error_message || ''))}">${esc(r.error_code || r.error_message)}</div>`
        : "";
      return `
        <tr>
          <td class="mono muted">${fmtTime(r.created_at)}<div style="font-size:10px;">${esc(r.request_id || "")}</div></td>
          <td class="mono">${esc(r.account_id)}${r.device_hint ? `<div class="muted" style="font-size:10.5px;">dev ${esc(r.device_hint)}…</div>` : ""}</td>
          <td><span class="mono">${esc(r.profile_id || r.requested_model || "—")}</span><div class="mono muted" style="font-size:10.5px;">${esc(r.worker_id || "—")} · max=${fmtCompact(r.max_tokens_applied)}</div></td>
          <td>${thinkTxt}</td>
          <td class="num mono">${fmtNum(r.prompt_tokens)} <span class="muted">(${fmtNum(r.cached_tokens)})</span></td>
          <td class="num mono">${fmtNum(r.completion_tokens)}</td>
          <td class="num mono" style="font-weight:600;">${fmtNum(r.credits_charged)}</td>
          <td class="num mono">${r.ttft_ms} / ${r.latency_ms} ms</td>
          <td>${statusBadge(r.status)} <span class="mono muted" style="font-size:10.5px;">${r.http_status}</span>${errDetail}</td>
        </tr>
      `;
    }).join("") || `<tr><td colspan="9" class="muted" style="text-align:center;padding:24px;">No ledger entries found.</td></tr>`;
  }

  $("btn-led-search").addEventListener("click", loadLedger);
  $("led-status").addEventListener("change", loadLedger);
  $("led-profile").addEventListener("change", loadLedger);

  // Boot: restore tab/drawer from URL (normalize bare /admin -> /admin/overview)
  loadMe();
  const initialRoute = parseRoute(window.location.pathname, window.location.search);
  const needsNormalize = /^\/admin\/?$/.test(window.location.pathname);
  applyRoute(initialRoute, { historyMode: needsNormalize ? "replace" : "none" });
  if (initialRoute.tab !== "overview" && initialRoute.tab !== "workers") {
    // Populate sidebar infra status & topbar live pills even when landing directly on another tab
    loadOverview().catch(() => {});
  }
  setupAutoRefresh();
})();
