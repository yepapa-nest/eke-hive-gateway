(() => {
  const i18n = window.EHG_I18N || {
    t: (k) => k,
    getLang: () => "en",
    setLang: (l) => l,
    applyStatic: () => {},
  };
  const t = (key, vars) => i18n.t(key, vars);

  const state = {
    tab: "overview",
    hours: 24,
    chartMode: "tokens",
    lastTimeseries: [],
    lastOverview: null,
    lastPolicy: null,
    lastIdentities: null,
    lastDrawerDetail: null,
    lastLedger: null,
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
  const fmtWindowLabel = (hours) => {
    if (hours === 1) return t("win_1h");
    if (hours === 6) return t("win_6h");
    if (hours === 24) return t("win_24h");
    if (hours === 168) return t("win_7d");
    if (hours === 720) return t("win_30d");
    return hours >= 24 ? `${Math.round(hours / 24)}d` : `${hours}h`;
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
      toast(t("err_admin_auth"), true);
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
  const TAB_TITLE_KEYS = {
    overview: "nav_overview",
    policy: "nav_policy",
    identities: "nav_identities",
    workers: "nav_workers",
    ledger: "nav_ledger",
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
    if (tabMatch && TAB_TITLE_KEYS[tabMatch[1]]) {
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
    const key = TAB_TITLE_KEYS[tab];
    const title = key ? t(key) : tab;
    $("page-title").textContent = title;
    document.title = `${title} — ${t("app_title_suffix")}`;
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

  document.querySelectorAll("#ts-mode-selector button").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.chartMode = btn.dataset.chartMode || "tokens";
      document.querySelectorAll("#ts-mode-selector button").forEach((b) => {
        b.classList.toggle("active", b.dataset.chartMode === state.chartMode);
      });
      renderTimeseriesSVG(state.lastTimeseries);
    });
  });

  // Language switcher (auto-detected from browser; manual click persists to localStorage)
  function rerenderForLanguage() {
    setActiveTabUI(state.tab);
    if (state.lastOverview) {
      renderOverviewData(state.lastOverview);
    } else {
      $("live-inflight-pill").textContent = t("pill_inflight", { cur: 0, max: 10 });
      $("live-ctx-pill").textContent = t("pill_active_ctx", { cur: 0, max: "280K" });
    }
    if (state.lastPolicy) renderPolicyData(state.lastPolicy);
    if (state.lastIdentities) renderIdentitiesData(state.lastIdentities);
    if (state.selectedAccount && state.lastDrawerDetail) {
      renderIdentityDrawer(state.selectedAccount, state.lastDrawerDetail);
    }
    if (state.lastLedger) renderLedgerData(state.lastLedger);
  }

  document.querySelectorAll("#lang-switcher button[data-lang]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const next = btn.dataset.lang;
      if (!next || next === i18n.getLang()) return;
      i18n.setLang(next, { persist: true });
      rerenderForLanguage();
    });
  });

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

  function fmtDurationMs(ms) {
    const v = Number(ms || 0);
    if (v >= 10000) return `${(v / 1000).toFixed(1)}s`;
    if (v >= 1000) return `${(v / 1000).toFixed(2)}s`;
    return `${Math.round(v)}ms`;
  }

  function ttftHeatClass(p95Ms, avgMs) {
    const ref = Number(p95Ms || avgMs || 0);
    if (ref <= 0) return "heat-neutral";
    if (ref >= 5000) return "heat-risk";
    if (ref >= 2000) return "heat-warn";
    return "heat-ok";
  }

  function renderHealthRadar(data) {
    const el = $("health-radar");
    if (!el) return;
    const s = data.summary || {};
    const live = data.live || {};
    const workers = live.workers || [];
    const byConc = data.by_concurrency || [];

    const risks = [];
    const watches = [];
    const goods = [];

    if (!live.db_ok) risks.push(t("sig_pg_down"));
    if (!live.redis_ok) risks.push(t("sig_redis_down"));

    const enabledWorkers = workers.filter((w) => w.enabled);
    const healthyWorkers = enabledWorkers.filter((w) => w.telemetry && w.telemetry.healthy === true);
    if (enabledWorkers.length === 0) {
      risks.push(t("sig_no_workers"));
    } else if (healthyWorkers.length < enabledWorkers.length) {
      risks.push(t("sig_worker_offline", { ok: healthyWorkers.length, total: enabledWorkers.length }));
    } else {
      goods.push(t("sig_workers_ready", { ok: healthyWorkers.length, total: enabledWorkers.length }));
    }

    enabledWorkers.forEach((w) => {
      const tel = w.telemetry || {};
      if (tel.healthy && tel.vram_total_mib > 0) {
        const freeMib = Number(tel.vram_free_mib ?? Math.max(0, tel.vram_total_mib - (tel.vram_used_mib || 0)));
        const usedPct = Math.round(((tel.vram_used_mib || 0) / tel.vram_total_mib) * 100);
        if (freeMib < 2048 || usedPct >= 95) {
          risks.push(t("sig_vram_critical", { id: w.worker_id, gib: (freeMib / 1024).toFixed(1) }));
        } else if (freeMib < 4096) {
          watches.push(t("sig_vram_tight", { id: w.worker_id, gib: (freeMib / 1024).toFixed(1) }));
        }
      }
      if (tel.healthy && tel.experts_total > 0 && tel.experts_resident < tel.experts_total) {
        watches.push(t("sig_partial_residency", { id: w.worker_id, res: fmtNum(tel.experts_resident), tot: fmtNum(tel.experts_total) }));
      }
    });

    const maxConc = Math.max(1, Number(live.max_concurrent_requests || 10));
    const maxCtx = Number(live.max_active_ctx_tokens || 0);
    const liveConcPct = Math.round(((live.global_inflight || 0) / maxConc) * 100);
    const liveCtxPct = maxCtx > 0 ? Math.round(((live.total_active_ctx_tokens || 0) / maxCtx) * 100) : null;
    if (liveConcPct >= 90) risks.push(t("sig_live_conc_sat", { cur: live.global_inflight, max: maxConc }));
    else if (liveConcPct >= 75) watches.push(t("sig_live_conc_high", { cur: live.global_inflight, max: maxConc }));
    if (liveCtxPct !== null) {
      if (liveCtxPct >= 90) risks.push(t("sig_ctx_sat", { pct: liveCtxPct }));
      else if (liveCtxPct >= 75) watches.push(t("sig_ctx_high", { pct: liveCtxPct }));
    }

    const peakConc = Number(s.peak_concurrency || 0);
    if (peakConc >= Math.ceil(maxConc * 0.8)) {
      watches.push(t("sig_peak_hit", { peak: peakConc, max: maxConc }));
    } else if (peakConc > 0) {
      goods.push(t("sig_peak_ok", { peak: peakConc, max: maxConc }));
    }

    const totalReqs = Number(s.total_requests || 0);
    if (totalReqs > 0) {
      const errReqs = Number(s.error_requests || 0);
      const rlReqs = Number(s.rate_limited || 0);
      const qReqs = Number(s.quota_rejected || 0);
      const errRate = errReqs / totalReqs;
      if ((totalReqs >= 5 && errRate >= 0.05) || (totalReqs >= 10 && Number(s.success_rate_pct || 0) < 90)) {
        risks.push(t("sig_high_fail", { pct: s.success_rate_pct, err: errReqs }));
      } else if (errReqs > 0 || rlReqs > 0 || qReqs > 0) {
        const parts = [];
        if (errReqs > 0) parts.push(t("sig_part_err", { n: errReqs }));
        if (rlReqs > 0) parts.push(t("sig_part_429", { n: rlReqs }));
        if (qReqs > 0) parts.push(t("sig_part_402", { n: qReqs }));
        watches.push(t("sig_rejections", { parts: parts.join(", ") }));
      } else {
        goods.push(t("sig_success_ok", { pct: s.success_rate_pct, n: fmtNum(totalReqs) }));
      }

      const p95Ttft = Number(s.p95_ttft_ms || 0);
      const avgPrefillTps = Number(s.avg_prefill_tps || 0);
      const prefillHealthy = avgPrefillTps >= 8000;
      if (p95Ttft >= 10000 || (p95Ttft >= 5000 && !prefillHealthy)) {
        risks.push(t("sig_ttft_degraded", { dur: fmtDurationMs(p95Ttft) }));
      } else if (p95Ttft >= 5000 || (p95Ttft >= 2000 && !prefillHealthy)) {
        watches.push(t("sig_ttft_elevated", { dur: fmtDurationMs(p95Ttft) }));
      } else if (p95Ttft > 0) {
        if (p95Ttft >= 2000 && avgPrefillTps > 0) {
          goods.push(t("sig_ttft_ok_pf", { dur: fmtDurationMs(p95Ttft), pf: (avgPrefillTps / 1000).toFixed(1) }));
        } else {
          goods.push(t("sig_ttft_ok", { dur: fmtDurationMs(p95Ttft) }));
        }
      }

      if (Number(s.p95_latency_ms || 0) >= 30000) {
        watches.push(t("sig_p95_lat", { dur: fmtDurationMs(s.p95_latency_ms) }));
      }

      if (Number(s.prompt_tokens || 0) >= 100000) {
        if (Number(s.cache_hit_pct || 0) < 50) {
          watches.push(t("sig_low_cache", { pct: s.cache_hit_pct }));
        } else {
          goods.push(t("sig_cache_ok", { pct: s.cache_hit_pct }));
        }
      }

      const c1 = byConc.find((r) => r.bucket === "c=1");
      if (c1 && c1.avg_decode_tps > 0) {
        const degraded = byConc.find(
          (r) => r.bucket !== "c=1" && r.requests >= 3 && r.avg_decode_tps > 0 && r.avg_decode_tps / c1.avg_decode_tps < 0.6
        );
        if (degraded) {
          const pct = Math.round((degraded.avg_decode_tps / c1.avg_decode_tps) * 100);
          watches.push(t("sig_decode_drop", { bucket: degraded.bucket, pct }));
        }
      }
    } else {
      goods.push(t("sig_no_reqs"));
    }

    const level = risks.length > 0 ? "risk" : watches.length > 0 ? "warn" : "ok";
    const headline =
      level === "risk"
        ? t("radar_risk_headline", { n: risks.length, s: risks.length > 1 ? "s" : "" })
        : level === "warn"
        ? t("radar_warn_headline", { n: watches.length, s: watches.length > 1 ? "s" : "" })
        : t("radar_ok_headline");

    el.className = `health-radar state-${level}`;
    const chips = [
      ...risks.map((m) => `<span class="sig-chip sig-risk"><span class="sig-tag">${esc(t("radar_tag_risk"))}</span>${esc(m)}</span>`),
      ...watches.map((m) => `<span class="sig-chip sig-warn"><span class="sig-tag">${esc(t("radar_tag_warn"))}</span>${esc(m)}</span>`),
      ...goods.map((m) => `<span class="sig-chip sig-ok"><span class="sig-tag">${esc(t("radar_tag_ok"))}</span>${esc(m)}</span>`),
    ].join("");

    const metaBits = [
      t("radar_meta_window", { w: fmtWindowLabel(state.hours) }),
      t("radar_meta_load", { cur: live.global_inflight || 0, max: maxConc, pct: liveConcPct }),
      liveCtxPct !== null
        ? t("radar_meta_ctx", { pct: liveCtxPct })
        : t("radar_meta_ctx_unbounded", { cur: fmtCompact(live.total_active_ctx_tokens || 0) }),
      t("radar_meta_decode", { tps: (s.avg_decode_tps ?? 0).toFixed(1) }),
    ];

    el.innerHTML = `
      <div class="radar-top">
        <div class="radar-title-wrap">
          <span class="radar-dot ${level}"></span>
          <span class="radar-title">${esc(headline)}</span>
        </div>
        <div class="radar-meta">${metaBits.map((b) => `<span>${esc(b)}</span>`).join("")}</div>
      </div>
      <div class="radar-signals">${chips}</div>
    `;
  }

  function renderTimeseriesSVG(series) {
    const wrap = $("timeseries-chart");
    const isPerf = state.chartMode === "perf";
    if ($("ts-title")) {
      $("ts-title").textContent = isPerf ? t("ts_title_perf") : t("ts_title_tokens");
    }
    if ($("ts-sub")) {
      $("ts-sub").textContent = isPerf ? t("ts_sub_perf") : t("ts_sub_tokens");
    }
    if ($("ts-legend")) {
      $("ts-legend").innerHTML = isPerf
        ? `<span><i class="swatch sw-out"></i>${esc(t("leg_decode"))}</span><span><i class="swatch sw-ttft"></i>${esc(t("leg_ttft"))}</span><span><i class="swatch sw-err"></i>${esc(t("leg_errors"))}</span>`
        : `<span><i class="swatch sw-in"></i>${esc(t("leg_uncached"))}</span><span><i class="swatch sw-cached"></i>${esc(t("leg_cached"))}</span><span><i class="swatch sw-out"></i>${esc(t("leg_output"))}</span>`;
    }

    if (!series || series.length === 0) {
      wrap.innerHTML = `<div class="chart-empty">${esc(t("chart_empty"))}</div>`;
      return;
    }

    const W = 680, H = 190, padL = 46, padR = isPerf ? 48 : 12, padT = 12, padB = 26;
    const plotW = W - padL - padR;
    const plotH = H - padT - padB;
    const labelEvery = Math.max(1, Math.ceil(series.length / 8));
    const fmtBucketLabel = (ts) => {
      const dt = new Date(ts);
      return state.hours <= 72
        ? `${String(dt.getHours()).padStart(2, "0")}:00`
        : `${dt.getMonth() + 1}/${dt.getDate()}`;
    };

    if (isPerf) {
      const maxTps = Math.max(10, ...series.map((d) => Number(d.avg_decode_tps || 0))) * 1.12;
      const maxTtft = Math.max(100, ...series.map((d) => Number(d.avg_ttft_ms || 0))) * 1.15;
      let grid = "";
      for (let i = 0; i <= 4; i++) {
        const y = padT + (plotH * i) / 4;
        const tpsVal = Math.round(maxTps * (1 - i / 4));
        const ttftVal = Math.round(maxTtft * (1 - i / 4));
        grid += `<line x1="${padL}" y1="${y}" x2="${W - padR}" y2="${y}" stroke="#edf0f4" stroke-width="1"/>`;
        grid += `<text x="${padL - 6}" y="${y + 3}" text-anchor="end" font-size="9.5" fill="#047857" font-family="monospace">${tpsVal}</text>`;
        grid += `<text x="${W - padR + 6}" y="${y + 3}" text-anchor="start" font-size="9.5" fill="#b45309" font-family="monospace">${fmtDurationMs(ttftVal)}</text>`;
      }

      const xFor = (idx) =>
        series.length === 1 ? padL + plotW / 2 : padL + (plotW * idx) / (series.length - 1);
      const yTps = (v) => padT + plotH - (Math.max(0, Number(v || 0)) / maxTps) * plotH;
      const yTtft = (v) => padT + plotH - (Math.max(0, Number(v || 0)) / maxTtft) * plotH;

      const tpsPts = series.map((d, i) => `${xFor(i).toFixed(1)},${yTps(d.avg_decode_tps).toFixed(1)}`);
      const ttftPts = series.map((d, i) => `${xFor(i).toFixed(1)},${yTtft(d.avg_ttft_ms).toFixed(1)}`);

      let shapes = "";
      if (series.length > 1) {
        const areaPts = `${xFor(0).toFixed(1)},${(padT + plotH).toFixed(1)} ${tpsPts.join(" ")} ${xFor(series.length - 1).toFixed(1)},${(padT + plotH).toFixed(1)}`;
        shapes += `<polygon points="${areaPts}" fill="#059669" fill-opacity="0.10" />`;
        shapes += `<polyline points="${tpsPts.join(" ")}" fill="none" stroke="#059669" stroke-width="2" />`;
        shapes += `<polyline points="${ttftPts.join(" ")}" fill="none" stroke="#d97706" stroke-width="1.8" stroke-dasharray="4 3" />`;
      }

      series.forEach((d, idx) => {
        const x = xFor(idx);
        const tip = `${esc(d.ts)}\n${esc(t("tip_requests", { n: fmtNum(d.requests), nonok: fmtNum(d.non_ok_requests) }))}\n${esc(t("tip_decode", { tps: (d.avg_decode_tps ?? 0).toFixed(1) }))}\n${esc(t("tip_avg_ttft", { ms: Math.round(d.avg_ttft_ms || 0) }))}`;
        shapes += `<circle cx="${x.toFixed(1)}" cy="${yTps(d.avg_decode_tps).toFixed(1)}" r="3.2" fill="#059669"><title>${tip}</title></circle>`;
        shapes += `<circle cx="${x.toFixed(1)}" cy="${yTtft(d.avg_ttft_ms).toFixed(1)}" r="3" fill="#d97706"><title>${tip}</title></circle>`;
        if ((d.non_ok_requests || 0) > 0) {
          shapes += `<circle cx="${x.toFixed(1)}" cy="${(padT + plotH - 4).toFixed(1)}" r="3.5" fill="#dc2626"><title>${esc(d.ts)}\n${esc(t("tip_non_ok", { n: fmtNum(d.non_ok_requests) }))}</title></circle>`;
        }
        if (idx % labelEvery === 0 || idx === series.length - 1) {
          shapes += `<text x="${x.toFixed(1)}" y="${H - 7}" text-anchor="middle" font-size="9.5" fill="#6b7280" font-family="monospace">${fmtBucketLabel(d.ts)}</text>`;
        }
      });

      wrap.innerHTML = `<svg viewBox="0 0 ${W} ${H}" width="100%" height="190" preserveAspectRatio="none">${grid}${shapes}</svg>`;
      return;
    }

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
    series.forEach((d, idx) => {
      const x = padL + idx * barStep + (barStep - barW) / 2;
      const hIn = ((d.uncached_input || 0) / maxVal) * plotH;
      const hCa = ((d.cached_input || 0) / maxVal) * plotH;
      const hOut = ((d.output_tokens || 0) / maxVal) * plotH;
      const extra = `\n${esc(t("tip_extra", { n: fmtNum(d.requests), tps: (d.avg_decode_tps ?? 0).toFixed(1), ms: Math.round(d.avg_ttft_ms || 0) }))}`;

      let yCur = padT + plotH;
      if (hIn > 0) {
        yCur -= hIn;
        bars += `<rect x="${x}" y="${yCur}" width="${barW}" height="${hIn}" fill="#111827"><title>${esc(d.ts)}\n${esc(t("tip_uncached_in", { n: fmtNum(d.uncached_input) }))}${extra}</title></rect>`;
      }
      if (hOut > 0) {
        yCur -= hOut;
        bars += `<rect x="${x}" y="${yCur}" width="${barW}" height="${hOut}" fill="#059669"><title>${esc(d.ts)}\n${esc(t("tip_output", { n: fmtNum(d.output_tokens) }))}${extra}</title></rect>`;
      }
      if (hCa > 0) {
        yCur -= hCa;
        bars += `<rect x="${x}" y="${yCur}" width="${barW}" height="${hCa}" fill="#93c5fd"><title>${esc(d.ts)}\n${esc(t("tip_cached", { n: fmtNum(d.cached_input) }))}${extra}</title></rect>`;
      }
      if ((d.non_ok_requests || 0) > 0) {
        bars += `<rect x="${x}" y="${padT + plotH - 2}" width="${barW}" height="3" fill="#dc2626"><title>${esc(d.ts)}\n${esc(t("tip_non_ok", { n: fmtNum(d.non_ok_requests) }))}</title></rect>`;
      }
      if (idx % labelEvery === 0 || idx === series.length - 1) {
        bars += `<text x="${x + barW / 2}" y="${H - 7}" text-anchor="middle" font-size="9.5" fill="#6b7280" font-family="monospace">${fmtBucketLabel(d.ts)}</text>`;
      }
    });

    wrap.innerHTML = `<svg viewBox="0 0 ${W} ${H}" width="100%" height="190" preserveAspectRatio="none">${grid}${bars}</svg>`;
  }

  function renderAnalyticsPanels(data) {
    const s = data.summary || {};
    const live = data.live || {};
    const byConc = data.by_concurrency || [];
    const byCtx = data.by_context || [];
    const byThink = data.by_thinking || [];
    const errs = data.error_breakdown || [];

    // 1. Load Scaling by Concurrency
    const c1 = byConc.find((r) => r.bucket === "c=1");
    const c1Tps = c1 && c1.avg_decode_tps > 0 ? Number(c1.avg_decode_tps) : 0;
    const maxConc = Number(live.max_concurrent_requests || 10);
    $("conc-sub").textContent = c1Tps > 0
      ? t("panel_conc_sub_base", { peak: s.peak_concurrency || 0, max: maxConc, tps: c1Tps.toFixed(1) })
      : t("panel_conc_sub_nobase", { peak: s.peak_concurrency || 0, max: maxConc });

    $("conc-stats-body").innerHTML = byConc.map((r) => {
      const share = Math.min(100, Math.max(0, Number(r.share_pct || 0)));
      let deltaHtml = "";
      if (r.bucket === "c=1") {
        deltaHtml = `<span class="delta-tag heat-neutral">${esc(t("tag_base"))}</span>`;
      } else if (c1Tps > 0 && r.avg_decode_tps > 0) {
        const retPct = Math.round((r.avg_decode_tps / c1Tps) * 100);
        const cls = retPct < 55 ? "heat-risk" : retPct < 75 ? "heat-warn" : "heat-ok";
        deltaHtml = `<span class="delta-tag ${cls}">${retPct}%</span>`;
      }
      const ttftCls = ttftHeatClass(r.p95_ttft_ms, r.avg_ttft_ms);
      return `
        <tr>
          <td class="mono" style="font-weight:600;">${esc(r.bucket)}</td>
          <td class="num">
            <div class="share-cell">
              <span class="mono">${fmtNum(r.requests)} <span class="muted">(${share.toFixed(0)}%)</span></span>
              <div class="mini-bar"><div class="mini-bar-fill blue" style="width:${share}%"></div></div>
            </div>
          </td>
          <td class="num mono">${(r.avg_decode_tps ?? 0).toFixed(1)}${deltaHtml}</td>
          <td class="num"><span class="heat-pill ${ttftCls}">${fmtDurationMs(r.avg_ttft_ms)} / ${fmtDurationMs(r.p95_ttft_ms)}</span></td>
          <td class="num mono">${fmtDurationMs(r.avg_latency_ms)} / ${fmtDurationMs(r.p95_latency_ms)}</td>
          <td class="num mono muted">${fmtCompact(Math.round(r.avg_active_ctx || 0))}</td>
        </tr>
      `;
    }).join("") || `<tr><td colspan="6" class="muted" style="text-align:center;padding:18px;">${esc(t("empty_completed"))}</td></tr>`;

    // 2. Performance by Context Length
    $("ctx-sub").textContent = byCtx.length
      ? t("panel_ctx_sub_vals", { avg: fmtCompact(Math.round(s.avg_prompt_tokens || 0)), p95: fmtCompact(Math.round(s.p95_prompt_tokens || 0)) })
      : t("panel_ctx_sub_default");

    $("ctx-stats-body").innerHTML = byCtx.map((r) => {
      const share = Math.min(100, Math.max(0, Number(r.share_pct || 0)));
      const cachePct = Math.min(100, Math.max(0, Number(r.cache_hit_pct || 0)));
      const cacheBarCls = cachePct >= 75 ? "green" : cachePct >= 40 ? "amber" : "red";
      const ttftCls = ttftHeatClass(r.p95_ttft_ms, r.avg_ttft_ms);
      return `
        <tr>
          <td class="mono" style="font-weight:600;">${esc(r.bucket)}</td>
          <td class="num">
            <div class="share-cell">
              <span class="mono">${fmtNum(r.requests)} <span class="muted">(${share.toFixed(0)}%)</span></span>
              <div class="mini-bar"><div class="mini-bar-fill" style="width:${share}%"></div></div>
            </div>
          </td>
          <td class="num">
            <div class="share-cell">
              <span class="mono">${cachePct.toFixed(0)}%</span>
              <div class="mini-bar"><div class="mini-bar-fill ${cacheBarCls}" style="width:${cachePct}%"></div></div>
            </div>
          </td>
          <td class="num mono">${(r.avg_decode_tps ?? 0).toFixed(1)}</td>
          <td class="num"><span class="heat-pill ${ttftCls}">${fmtDurationMs(r.avg_ttft_ms)} / ${fmtDurationMs(r.p95_ttft_ms)}</span></td>
          <td class="num mono">${fmtDurationMs(r.avg_latency_ms)}</td>
        </tr>
      `;
    }).join("") || `<tr><td colspan="6" class="muted" style="text-align:center;padding:18px;">${esc(t("empty_completed"))}</td></tr>`;

    // 3. Thinking Mode Impact
    $("think-sub").textContent = byThink.length
      ? t("panel_think_sub_vals", { n: byThink.length, s: byThink.length > 1 ? "s" : "", credits: fmtCompact(s.credits_charged) })
      : t("panel_think_sub_default");

    const modeBadge = (m) => {
      if (m === "xhigh" || m === "high") return `<span class="badge badge-warn">${esc(m)}</span>`;
      if (m === "none" || m === "off") return `<span class="badge badge-neutral">${esc(m)}</span>`;
      return `<span class="badge badge-info">${esc(m)}</span>`;
    };

    $("think-stats-body").innerHTML = byThink.map((r) => {
      const credShare = Math.min(100, Math.max(0, Number(r.credit_share_pct || 0)));
      return `
        <tr>
          <td>${modeBadge(r.mode)}</td>
          <td class="num mono">${fmtNum(r.requests)} <span class="muted">(${(r.share_pct ?? 0).toFixed(0)}%)</span></td>
          <td class="num mono">${fmtCompact(Math.round(r.avg_prompt_tokens || 0))} / ${fmtNum(Math.round(r.avg_completion_tokens || 0))}</td>
          <td class="num mono">${(r.avg_decode_tps ?? 0).toFixed(1)}</td>
          <td class="num mono">${fmtDurationMs(r.avg_latency_ms)}</td>
          <td class="num">
            <div class="share-cell">
              <span class="mono">${credShare.toFixed(0)}% <span class="muted">(${fmtCompact(r.credits)})</span></span>
              <div class="mini-bar"><div class="mini-bar-fill amber" style="width:${credShare}%"></div></div>
            </div>
          </td>
        </tr>
      `;
    }).join("") || `<tr><td colspan="6" class="muted" style="text-align:center;padding:18px;">${esc(t("empty_completed"))}</td></tr>`;

    // 4. Errors & Rejections Radar
    const nonOkTotal = errs.reduce((acc, r) => acc + Number(r.count || 0), 0);
    const nonOkPct = s.total_requests > 0 ? ((nonOkTotal / s.total_requests) * 100).toFixed(2) : "0.00";
    $("error-sub").textContent = nonOkTotal > 0
      ? t("panel_err_sub_some", { n: fmtNum(nonOkTotal), pct: nonOkPct })
      : t("panel_err_sub_none");

    const errWrap = $("error-radar-wrap");
    if (errs.length === 0) {
      errWrap.innerHTML = `
        <div class="radar-empty-ok">
          <span class="radar-dot ok"></span>
          <div>${t("err_empty_html", { ok: fmtNum(s.ok_requests || 0) })}</div>
        </div>
      `;
    } else {
      errWrap.innerHTML = `
        <div class="table-wrap">
          <table class="data-table compact">
            <thead>
              <tr>
                <th>${esc(t("th_status"))}</th>
                <th>${esc(t("th_error_code"))}</th>
                <th class="num">${esc(t("th_count"))}</th>
                <th>${esc(t("th_last_seen"))}</th>
                <th>${esc(t("th_sample_msg"))}</th>
              </tr>
            </thead>
            <tbody>
              ${errs.map((r) => `
                <tr>
                  <td>${statusBadge(r.status)} <span class="mono muted">${r.http_status}</span></td>
                  <td class="mono" style="font-weight:600;">${esc(r.error_code)}</td>
                  <td class="num mono">${fmtNum(r.count)} <span class="muted">(${(r.share_pct ?? 0).toFixed(1)}%)</span></td>
                  <td class="mono muted">${fmtTime(r.last_seen)}</td>
                  <td class="err-msg-cell" title="${esc(r.sample_message)}">${esc(r.sample_message || "—")}</td>
                </tr>
              `).join("")}
            </tbody>
          </table>
        </div>
      `;
    }
  }

  function renderWorkerCard(w, editable = false) {
    const tel = w.telemetry || {};
    const healthy = tel.healthy === true;
    const concPct = Math.min(100, Math.round(((w.active_requests || 0) / Math.max(1, w.max_concurrent)) * 100));
    const wMaxCtx = Number(w.max_active_ctx || 0);
    const ctxPct = wMaxCtx > 0 ? Math.min(100, Math.round(((w.active_ctx_tokens || 0) / wMaxCtx) * 100)) : 0;
    const ctxCapTxt = wMaxCtx > 0 ? fmtCompact(wMaxCtx) : "∞";
    const vramUsed = tel.vram_used_mib || 0;
    const vramTotal = tel.vram_total_mib || 0;
    const vramPct = vramTotal > 0 ? Math.min(100, Math.round((vramUsed / vramTotal) * 100)) : 0;
    const expTxt = tel.experts_total ? `${fmtNum(tel.experts_resident)}/${fmtNum(tel.experts_total)}` : "—";
    const statusHtml = !w.enabled
      ? `<span class="badge badge-neutral">${esc(t("worker_disabled"))}</span>`
      : healthy
      ? `<span class="badge badge-ok">${esc(t("worker_ready", { ms: tel.ping_ms ?? 0 }))}</span>`
      : `<span class="badge badge-err">${esc(tel.error || tel.state || t("worker_offline"))}</span>`;

    const actionsHtml = editable
      ? `<div style="display:flex;gap:6px;margin-top:10px;justify-content:flex-end;">
           <button class="btn btn-xs" data-worker-action="edit" data-worker-id="${esc(w.worker_id)}">${esc(t("btn_edit"))}</button>
           <button class="btn btn-xs btn-danger" data-worker-action="delete" data-worker-id="${esc(w.worker_id)}">${esc(t("btn_delete"))}</button>
         </div>`
      : "";

    return `
      <div class="worker-card">
        <div class="worker-top">
          <div>
            <div class="worker-name">${esc(w.name)} <span class="mono muted" style="font-weight:400;">(${esc(w.worker_id)})</span></div>
            <div class="mono muted" style="font-size:11px;">${esc(t("worker_meta", { url: w.upstream_url, region: w.region, weight: w.weight, exp: expTxt }))}</div>
          </div>
          ${statusHtml}
        </div>
        <div class="meter-grid">
          <div>
            <div class="meter-label"><span>${esc(t("meter_conc"))}</span><span class="mono">${w.active_requests} / ${w.max_concurrent}</span></div>
            <div class="bar"><div class="bar-fill ${concPct > 85 ? "red" : concPct > 65 ? "amber" : ""}" style="width:${concPct}%"></div></div>
          </div>
          <div>
            <div class="meter-label"><span>${esc(t("meter_ctx"))}</span><span class="mono">${fmtCompact(w.active_ctx_tokens)} / ${ctxCapTxt}</span></div>
            <div class="bar"><div class="bar-fill ${ctxPct > 85 ? "red" : ctxPct > 65 ? "amber" : ""}" style="width:${ctxPct}%"></div></div>
          </div>
          <div>
            <div class="meter-label"><span>${esc(t("meter_vram"))}</span><span class="mono">${vramTotal ? (vramUsed / 1024).toFixed(1) + " / " + (vramTotal / 1024).toFixed(0) + " GiB" : "—"}</span></div>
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
    if (!confirm(t("confirm_delete_worker", { id: wid }))) return;
    await api(`/admin/api/workers/${encodeURIComponent(wid)}`, { method: "DELETE" });
    toast(t("toast_worker_removed", { id: wid }));
    await loadOverview();
  }
  $("workers-manage-list").addEventListener("click", (e) => {
    const btn = e.target.closest("[data-worker-action]");
    if (!btn) return;
    const wid = btn.dataset.workerId;
    if (btn.dataset.workerAction === "edit") editWorker(wid);
    else if (btn.dataset.workerAction === "delete") deleteWorker(wid);
  });

  function renderOverviewData(data) {
    const s = data.summary;
    const inv = data.inventory;
    const live = data.live;
    const rates = data.runtime_settings?.credit_rates || {};

    $("dot-pg").className = "dot " + (live.db_ok ? "ok" : "err");
    $("txt-pg").textContent = live.db_ok ? t("infra_connected") : t("infra_down");
    $("dot-redis").className = "dot " + (live.redis_ok ? "ok" : "err");
    $("txt-redis").textContent = live.redis_ok ? t("infra_connected") : t("infra_down");

    $("live-inflight-pill").textContent = t("pill_inflight", { cur: live.global_inflight, max: live.max_concurrent_requests });
    $("live-ctx-pill").textContent = t("pill_active_ctx", {
      cur: fmtCompact(live.total_active_ctx_tokens),
      max: Number(live.max_active_ctx_tokens || 0) > 0 ? fmtCompact(live.max_active_ctx_tokens) : "∞",
    });

    $("kpi-reqs").textContent = fmtNum(s.total_requests);
    $("kpi-reqs-sub").textContent = t("kpi_reqs_sub", {
      ok: fmtNum(s.ok_requests),
      pct: s.success_rate_pct ?? 0,
      q: fmtNum(s.quota_rejected),
      rl: fmtNum(s.rate_limited),
      err: fmtNum(s.error_requests),
    });
    $("kpi-credits").textContent = fmtCompact(s.credits_charged);
    $("kpi-credits-sub").textContent = t("kpi_credits_sub", {
      ri: rates.uncached_input ?? 1,
      rc: rates.cached_input ?? 0,
      ro: rates.output ?? 1,
    });
    $("kpi-cache").textContent = `${s.cache_hit_pct}%`;
    $("kpi-cache-sub").textContent = t("kpi_cache_sub", { cached: fmtCompact(s.cached_tokens), prompt: fmtCompact(s.prompt_tokens) });
    $("kpi-out").textContent = fmtCompact(s.completion_tokens);
    $("kpi-out-sub").textContent = t("kpi_out_sub", { uncached: fmtCompact(s.uncached_input_tokens) });
    $("kpi-ttft").textContent = `${Math.round(s.avg_ttft_ms)} ms`;
    $("kpi-ttft-sub").textContent = t("kpi_ttft_sub", {
      p50: Math.round(s.p50_ttft_ms ?? 0),
      p95: Math.round(s.p95_ttft_ms),
      la: Math.round(s.avg_latency_ms),
      lp: Math.round(s.p95_latency_ms ?? 0),
    });
    $("kpi-accts").textContent = fmtNum(inv.active_accounts);
    $("kpi-accts-sub").textContent = t("kpi_accts_sub", {
      tot: fmtNum(inv.total_accounts),
      dev: fmtNum(inv.active_devices),
      keys: fmtNum(inv.active_keys),
    });

    $("kpi-decode-tps").textContent = `${(s.avg_decode_tps ?? 0).toFixed(1)} tok/s`;
    $("kpi-decode-tps-sub").textContent = t("kpi_decode_tps_sub", {
      p50: (s.p50_decode_tps ?? 0).toFixed(1),
      p95: (s.p95_decode_tps ?? 0).toFixed(1),
      e2e: (s.avg_e2e_tps ?? 0).toFixed(1),
    });
    $("kpi-prefill-tps").textContent = `${fmtCompact(Math.round(s.avg_prefill_tps ?? 0))} tok/s`;
    $("kpi-prefill-tps-sub").textContent = t("kpi_prefill_tps_sub", { p50: Math.round(s.p50_ttft_ms ?? 0) });
    $("kpi-avg-in").textContent = `${fmtNum(Math.round(s.avg_prompt_tokens ?? 0))} tok`;
    $("kpi-avg-in-sub").textContent = t("kpi_avg_in_sub", {
      p50: fmtNum(Math.round(s.p50_prompt_tokens ?? 0)),
      p95: fmtNum(Math.round(s.p95_prompt_tokens ?? 0)),
      unc: fmtNum(Math.round(s.avg_uncached_input_tokens ?? 0)),
    });
    $("kpi-avg-out").textContent = `${fmtNum(Math.round(s.avg_completion_tokens ?? 0))} tok`;
    $("kpi-avg-out-sub").textContent = t("kpi_avg_out_sub", {
      p50: fmtNum(Math.round(s.p50_completion_tokens ?? 0)),
      p95: fmtNum(Math.round(s.p95_completion_tokens ?? 0)),
      max: fmtNum(s.max_completion_tokens ?? 0),
    });

    state.lastTimeseries = data.timeseries || [];
    renderHealthRadar(data);
    renderTimeseriesSVG(state.lastTimeseries);
    renderAnalyticsPanels(data);

    cachedWorkers = live.workers || [];
    $("overview-workers").innerHTML = live.workers.map((w) => renderWorkerCard(w, false)).join("") || `<div class="muted">${esc(t("empty_workers"))}</div>`;
    $("workers-manage-list").innerHTML = live.workers.map((w) => renderWorkerCard(w, true)).join("") || `<div class="muted">${esc(t("empty_workers"))}</div>`;

    $("active-nodes-list").innerHTML = (live.nodes || []).map((n) => `
      <div class="node-row">
        <div><span class="mono" style="font-weight:600;">${esc(n.node_id)}</span> <span class="badge badge-info">${esc(n.role)}</span></div>
        <div class="mono muted" style="font-size:11px;">${esc(n.public_url)}</div>
      </div>
    `).join("") || `<div class="muted">${esc(t("empty_nodes"))}</div>`;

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
    `).join("") || `<tr><td colspan="9" class="muted" style="text-align:center;padding:18px;">${esc(t("empty_reqs"))}</td></tr>`;
  }

  async function loadOverview() {
    const data = await api(`/admin/api/overview?hours=${state.hours}`);
    state.lastOverview = data;
    renderOverviewData(data);
  }

  // ---------- Policy & Profiles ----------
  document.querySelectorAll("[data-quota-preset]").forEach((btn) => {
    btn.addEventListener("click", () => { $("pol-default-quota").value = btn.dataset.quotaPreset; });
  });
  document.querySelectorAll("[data-ctx-preset]").forEach((btn) => {
    btn.addEventListener("click", () => { $("pol-max-ctx").value = btn.dataset.ctxPreset; });
  });

  function renderPolicyData(data) {
    const rs = data.runtime_settings;
    const conc = rs.concurrency_limits || {};
    const rates = rs.credit_rates || {};

    $("pol-default-quota").value = rs.default_quota_credits ?? 30000000;
    $("pol-default-key-status").value = rs.default_key_status || "active";
    $("pol-default-profile").value = rs.default_profile_id || "qwen4-assistant";
    $("pol-max-keys-dev").value = rs.max_keys_per_device ?? 5;
    $("pol-max-devs-acct").value = rs.max_devices_per_account ?? 10;
    if ($("pol-attestation-mode")) $("pol-attestation-mode").value = rs.attestation_mode || "strict";
    $("pol-issue-enabled").checked = rs.key_issue_enabled !== false;
    $("pol-require-google").checked = !!rs.require_google_id;

    const normLv = (v) => (v === "off" ? "none" : v === "medium" ? "high" : v || "high");
    $("pol-max-ctx").value = rs.max_context_length ?? 262144;
    $("pol-max-thinking").value = normLv(rs.max_thinking_level);
    $("pol-max-conc").value = conc.max_concurrent_requests ?? 10;
    $("pol-max-active-ctx").value = conc.max_active_ctx_tokens ?? 0;
    $("pol-per-key-conc").value = conc.per_key_concurrency ?? 4;
    $("pol-min-reserve").value = conc.min_reserve_output_tokens ?? 128;

    $("pol-rate-in").value = rates.uncached_input ?? 1.0;
    $("pol-rate-cached").value = rates.cached_input ?? 0.0;
    $("pol-rate-out").value = rates.output ?? 1.0;

    const lvOpts = (sel) => ["none", "low", "high", "xhigh"].map((v) => `<option value="${v}" ${v === normLv(sel) ? "selected" : ""}>${v}</option>`).join("");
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
        <td><button class="btn btn-xs btn-primary pf-save">${esc(t("btn_save"))}</button></td>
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
        toast(t("toast_profile_updated", { pid }));
      });
    });
  }

  async function loadPolicy() {
    const data = await api("/admin/api/policy");
    state.lastPolicy = data;
    renderPolicyData(data);
  }

  $("btn-save-global-policy").addEventListener("click", async () => {
    const payload = {
      default_quota_credits: Number($("pol-default-quota").value),
      default_key_status: $("pol-default-key-status").value,
      default_profile_id: $("pol-default-profile").value.trim() || "qwen4-assistant",
      max_keys_per_device: Number($("pol-max-keys-dev").value),
      max_devices_per_account: Number($("pol-max-devs-acct").value),
      attestation_mode: $("pol-attestation-mode") ? $("pol-attestation-mode").value : "strict",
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
    toast(t("toast_policy_saved"));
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
    toast(t("toast_worker_saved", { id: wid }));
    await loadOverview();
  });

  // ---------- Identities & Drawer ----------
  function renderIdentitiesData(data) {
    const tbody = $("identities-body");
    tbody.innerHTML = (data.items || []).map((a) => {
      const pct = a.quota_credits > 0 ? Math.min(100, Math.round((a.used_credits / a.quota_credits) * 100)) : 100;
      const barCls = a.quota_credits === 0 ? "red" : pct > 90 ? "red" : pct > 70 ? "amber" : "green";
      return `
        <tr data-acct="${esc(a.account_id)}">
          <td class="mono" style="font-weight:600;">${esc(a.account_id)}</td>
          <td><span class="badge badge-neutral">${esc(a.auth_provider)}</span> ${a.provider_sub_hint ? `<span class="mono muted">${esc(a.provider_sub_hint)}…</span>` : ""}</td>
          <td>${esc(t("id_dev_key_meta", { devs: a.device_count, plat: a.platforms || "", keys: a.active_key_count }))}</td>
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
    }).join("") || `<tr><td colspan="8" class="muted" style="text-align:center;padding:24px;">${esc(t("empty_identities"))}</td></tr>`;

    tbody.querySelectorAll("tr[data-acct]").forEach((tr) => {
      tr.addEventListener("click", () => openIdentityDrawer(tr.dataset.acct));
    });
  }

  async function loadIdentities() {
    const q = encodeURIComponent($("id-search").value.trim());
    const st = encodeURIComponent($("id-status-filter").value);
    const data = await api(`/admin/api/identities?q=${q}&status=${st}&limit=100`);
    state.lastIdentities = data;
    renderIdentitiesData(data);
  }

  $("btn-id-search").addEventListener("click", loadIdentities);
  $("id-search").addEventListener("keydown", (e) => { if (e.key === "Enter") loadIdentities(); });
  $("id-status-filter").addEventListener("change", loadIdentities);

  function closeDrawer({ syncHistory = true } = {}) {
    $("drawer-backdrop").classList.add("hidden");
    $("identity-drawer").classList.add("hidden");
    state.selectedAccount = null;
    state.lastDrawerDetail = null;
    if (syncHistory && state.tab === "identities") {
      syncUrl("identities", null, "push");
    }
  }
  $("btn-close-drawer").addEventListener("click", () => closeDrawer({ syncHistory: true }));
  $("drawer-backdrop").addEventListener("click", () => closeDrawer({ syncHistory: true }));

  function renderIdentityDrawer(accountId, d) {
    const a = d.account;
    const ov = a.override_json || {};

    $("drw-account-id").textContent = a.account_id;
    $("drw-account-meta").textContent = t("drw_meta", {
      provider: a.auth_provider,
      sub: a.provider_sub_hint || "none",
      created: fmtTime(a.created_at),
    });

    $("drawer-body").innerHTML = `
      <div class="drawer-section">
        <h3>${esc(t("drw_sec_quota"))}</h3>
        <div class="form-grid">
          <div class="field">
            <label>${esc(t("drw_lbl_quota"))}</label>
            <input type="number" id="drw-quota" value="${a.quota_credits}" min="0" step="1000000" />
          </div>
          <div class="field">
            <label>${esc(t("drw_lbl_used", { res: fmtNum(a.reserved_credits) }))}</label>
            <input type="number" id="drw-used" value="${a.used_credits}" min="0" />
          </div>
          <div class="field">
            <label>${esc(t("drw_lbl_status"))}</label>
            <select id="drw-status">
              <option value="active" ${a.status === "active" ? "selected" : ""}>active</option>
              <option value="suspended" ${a.status === "suspended" ? "selected" : ""}>suspended</option>
              <option value="banned" ${a.status === "banned" ? "selected" : ""}>banned</option>
            </select>
          </div>
          <div class="field">
            <label>${esc(t("drw_lbl_note"))}</label>
            <input type="text" id="drw-note" value="${esc(a.note)}" maxlength="120" />
          </div>
          <div class="field">
            <label>${esc(t("drw_lbl_ov_ctx"))}</label>
            <input type="number" id="drw-ov-ctx" value="${ov.max_context_length || ""}" placeholder="262144" />
          </div>
          <div class="field">
            <label>${esc(t("drw_lbl_ov_lv"))}</label>
            <select id="drw-ov-lv">
              <option value="">${esc(t("drw_opt_use_policy"))}</option>
              ${["none", "low", "high", "xhigh"].map((v) => `<option value="${v}" ${(ov.max_thinking_level === "off" ? "none" : ov.max_thinking_level === "medium" ? "high" : ov.max_thinking_level) === v ? "selected" : ""}>${v}</option>`).join("")}
            </select>
          </div>
          <div class="field">
            <label>${esc(t("drw_lbl_ov_mt"))}</label>
            <input type="number" id="drw-ov-mt" value="${ov.max_tokens || ""}" placeholder="32768" />
          </div>
          <div class="field">
            <label>${esc(t("drw_lbl_ov_rpm"))}</label>
            <input type="number" id="drw-ov-rpm" value="${ov.rpm_limit || ""}" placeholder="0" />
          </div>
        </div>
        <div class="toolbar" style="margin-top:12px;">
          <button class="btn btn-primary" id="drw-save">${esc(t("drw_btn_save"))}</button>
          <button class="btn btn-xs" id="drw-reset-used">${esc(t("drw_btn_reset_used"))}</button>
          <button class="btn btn-xs" id="drw-add-30m">${esc(t("drw_btn_add_30m"))}</button>
          <button class="btn btn-xs" id="drw-grant-ticket">${esc(t("drw_btn_grant_ticket"))}</button>
        </div>
      </div>

      <div class="drawer-section">
        <h3>${esc(t("drw_sec_devices", { n: d.devices.length }))}</h3>
        ${d.devices.map((dev) => `
          <div class="node-row" style="margin-bottom:6px;">
            <div>
              <span class="mono" style="font-weight:600;">${esc(dev.device_hint)}…</span>
              <span class="muted">${esc(dev.platform)} ${esc(dev.app_version)}</span>
              ${statusBadge(dev.status)}
            </div>
            <div style="display:flex;gap:4px;">
              ${dev.status !== "active" ? `<button class="btn btn-xs" data-dev-hash="${esc(dev.device_id_hash)}" data-dev-status="active">${esc(t("drw_btn_activate"))}</button>` : ""}
              ${dev.status !== "banned" ? `<button class="btn btn-xs btn-danger" data-dev-hash="${esc(dev.device_id_hash)}" data-dev-status="banned">${esc(t("drw_btn_ban"))}</button>` : ""}
            </div>
          </div>
        `).join("") || `<div class="muted">${esc(t("drw_empty_devices"))}</div>`}
      </div>

      <div class="drawer-section">
        <h3>${esc(t("drw_sec_keys", { n: d.keys.length }))}</h3>
        ${d.keys.map((k) => `
          <div class="node-row" style="margin-bottom:6px;">
            <div>
              <span class="mono" style="font-weight:600;">${esc(k.key_prefix)}…</span>
              <span class="muted">${esc(k.label)}</span>
              ${statusBadge(k.status)}
            </div>
            <div style="display:flex;gap:4px;">
              ${k.status === "disabled" ? `<button class="btn btn-xs" data-key-id="${esc(k.key_id)}" data-key-status="active">${esc(t("drw_btn_enable"))}</button>` : ""}
              ${k.status === "active" ? `<button class="btn btn-xs" data-key-id="${esc(k.key_id)}" data-key-status="disabled">${esc(t("drw_btn_disable"))}</button>` : ""}
              ${k.status !== "revoked" ? `<button class="btn btn-xs btn-danger" data-key-id="${esc(k.key_id)}" data-key-status="revoked">${esc(t("drw_btn_revoke"))}</button>` : ""}
            </div>
          </div>
        `).join("") || `<div class="muted">${esc(t("drw_empty_keys"))}</div>`}
      </div>

      <div class="drawer-section">
        <h3>${esc(t("drw_sec_usage", { n: d.recent_usage.length }))}</h3>
        <div class="table-wrap">
          <table class="data-table">
            <thead><tr><th>${esc(t("th_time"))}</th><th>${esc(t("th_profile"))}</th><th class="num">${esc(t("th_in_cache_out"))}</th><th class="num">${esc(t("th_credits"))}</th><th>${esc(t("th_status"))}</th></tr></thead>
            <tbody>
              ${d.recent_usage.slice(0, 15).map((u) => `
                <tr>
                  <td class="mono muted">${fmtTime(u.created_at)}</td>
                  <td class="mono">${esc(u.profile_id)}</td>
                  <td class="num mono">${fmtCompact(u.prompt_tokens)}/${fmtCompact(u.cached_tokens)}/${fmtCompact(u.completion_tokens)}</td>
                  <td class="num mono">${fmtCompact(u.credits_charged)}</td>
                  <td>${statusBadge(u.status)}</td>
                </tr>
              `).join("") || `<tr><td colspan="5" class="muted" style="text-align:center;">${esc(t("drw_empty_usage"))}</td></tr>`}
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
      toast(t("toast_identity_updated"));
      await openIdentityDrawer(accountId, { syncHistory: false });
      await loadIdentities();
    });

    $("drw-reset-used").addEventListener("click", async () => {
      await api(`/admin/api/identities/${encodeURIComponent(accountId)}`, {
        method: "PATCH",
        body: JSON.stringify({ reset_used: true }),
      });
      toast(t("toast_used_reset"));
      await openIdentityDrawer(accountId, { syncHistory: false });
      await loadIdentities();
    });

    $("drw-add-30m").addEventListener("click", async () => {
      await api(`/admin/api/identities/${encodeURIComponent(accountId)}`, {
        method: "PATCH",
        body: JSON.stringify({ add_credits: 30000000 }),
      });
      toast(t("toast_added_30m"));
      await openIdentityDrawer(accountId, { syncHistory: false });
      await loadIdentities();
    });

    $("drw-grant-ticket").addEventListener("click", async () => {
      const res = await api(`/admin/api/identities/${encodeURIComponent(accountId)}/tickets`, {
        method: "POST",
        body: JSON.stringify({ credit_amount: 0 }),
      });
      toast(t("toast_granted_ticket", { tid: res.ticket.ticket_id }));
      await openIdentityDrawer(accountId, { syncHistory: false });
    });

    $("drawer-backdrop").classList.remove("hidden");
    $("identity-drawer").classList.remove("hidden");
  }

  async function openIdentityDrawer(accountId, { syncHistory = true } = {}) {
    state.selectedAccount = accountId;
    if (syncHistory) {
      syncUrl("identities", accountId, "push");
    }
    const d = await api(`/admin/api/identities/${encodeURIComponent(accountId)}`);
    state.lastDrawerDetail = d;
    renderIdentityDrawer(accountId, d);
  }

  $("drawer-body").addEventListener("click", async (e) => {
    const devBtn = e.target.closest("[data-dev-hash]");
    if (devBtn) {
      const hash = devBtn.dataset.devHash;
      const st = devBtn.dataset.devStatus;
      await api(`/admin/api/devices/${encodeURIComponent(hash)}`, { method: "PATCH", body: JSON.stringify({ status: st }) });
      toast(t("toast_device_status", { st }));
      if (state.selectedAccount) await openIdentityDrawer(state.selectedAccount, { syncHistory: false });
      await loadIdentities();
      return;
    }
    const keyBtn = e.target.closest("[data-key-id]");
    if (keyBtn) {
      const kid = keyBtn.dataset.keyId;
      const st = keyBtn.dataset.keyStatus;
      await api(`/admin/api/keys/${encodeURIComponent(kid)}`, { method: "PATCH", body: JSON.stringify({ status: st }) });
      toast(t("toast_key_status", { st }));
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
      <div><strong>${esc(t("banner_issued_key"))}</strong> <code>${esc(res.api_key)}</code> <span class="muted">${esc(t("banner_issued_meta", { acct: res.account_id, quota: fmtNum(res.quota_credits) }))}</span></div>
      <div style="display:flex;gap:6px;">
        <button class="btn btn-xs" id="btn-copy-key">${esc(t("btn_copy"))}</button>
        <button class="btn btn-xs" onclick="this.closest('.key-banner').classList.add('hidden')">${esc(t("btn_dismiss"))}</button>
      </div>
    `;
    banner.classList.remove("hidden");
    $("btn-copy-key").addEventListener("click", () => {
      navigator.clipboard?.writeText(res.api_key);
      toast(t("toast_key_copied"));
    });
    await loadIdentities();
  });

  // ---------- Ledger ----------
  function renderLedgerData(data) {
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
          <td class="num mono">${r.ttft_ms > 0 ? r.ttft_ms : "—"} / ${r.latency_ms} ms</td>
          <td>${statusBadge(r.status)} <span class="mono muted" style="font-size:10.5px;">${r.http_status}</span>${errDetail}</td>
        </tr>
      `;
    }).join("") || `<tr><td colspan="9" class="muted" style="text-align:center;padding:24px;">${esc(t("empty_ledger"))}</td></tr>`;
  }

  async function loadLedger() {
    const st = encodeURIComponent($("led-status").value);
    const pf = encodeURIComponent($("led-profile").value);
    const ac = encodeURIComponent($("led-account").value.trim());
    const data = await api(`/admin/api/ledger?status=${st}&profile_id=${pf}&account_id=${ac}&limit=100`);
    state.lastLedger = data;
    renderLedgerData(data);
  }

  $("btn-led-search").addEventListener("click", loadLedger);
  $("led-status").addEventListener("change", loadLedger);
  $("led-profile").addEventListener("change", loadLedger);

  // Boot: apply detected/saved language first, then restore tab/drawer from URL
  i18n.applyStatic(document);
  $("live-inflight-pill").textContent = t("pill_inflight", { cur: 0, max: 10 });
  $("live-ctx-pill").textContent = t("pill_active_ctx", { cur: 0, max: "280K" });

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
