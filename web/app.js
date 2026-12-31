(() => {
  const state = {
    user: null,
    monitors: [],
    groups: [],
    cfProfiles: [],
    agents: [],
    selectedGroup: "all", // "all" | "ungrouped" | "<group_id>"
    heartbeats: new Map(), // monitor_id -> Heartbeat[]
    stats: new Map(),      // monitor_id -> UptimeStats
    ws: null,
  };

  const $ = (sel) => document.querySelector(sel);

  async function api(path, opts = {}) {
    const res = await fetch(path, {
      credentials: "same-origin",
      headers: { "Content-Type": "application/json", ...(opts.headers || {}) },
      ...opts,
    });
    if (res.status === 204) return null;
    const text = await res.text().catch(() => "");
    let data = {};
    try { data = text ? JSON.parse(text) : {}; } catch (_) {}
    if (!res.ok) {
      throw new Error(data.error || text || `HTTP ${res.status}`);
    }
    return data;
  }

  // ── WebAuthn Base64URL helpers (fallback for browsers without parse*FromJSON) ──

  function b64uToBuf(b64u) {
    const pad = "=".repeat((4 - (b64u.length % 4)) % 4);
    const b64 = (b64u + pad).replace(/-/g, "+").replace(/_/g, "/");
    const bin = atob(b64);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return bytes.buffer;
  }

  function bufToB64u(buf) {
    if (typeof buf === "string") return buf.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
    const bytes = ArrayBuffer.isView(buf)
      ? new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength)
      : new Uint8Array(buf);
    let bin = "";
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  function parseCreationOptions(publicKey) {
    if (typeof PublicKeyCredential !== "undefined" && PublicKeyCredential.parseCreationOptionsFromJSON) {
      return PublicKeyCredential.parseCreationOptionsFromJSON(publicKey);
    }
    return {
      ...publicKey,
      challenge: b64uToBuf(publicKey.challenge),
      user: { ...publicKey.user, id: b64uToBuf(publicKey.user.id) },
      excludeCredentials: (publicKey.excludeCredentials || []).map((c) => ({
        ...c,
        id: b64uToBuf(c.id),
      })),
    };
  }

  function parseRequestOptions(publicKey) {
    if (typeof PublicKeyCredential !== "undefined" && PublicKeyCredential.parseRequestOptionsFromJSON) {
      return PublicKeyCredential.parseRequestOptionsFromJSON(publicKey);
    }
    return {
      ...publicKey,
      challenge: b64uToBuf(publicKey.challenge),
      allowCredentials: (publicKey.allowCredentials || []).map((c) => ({
        ...c,
        id: b64uToBuf(c.id),
      })),
    };
  }

  function serializeAttestation(cred) {
    const raw = typeof cred.toJSON === "function" ? cred.toJSON() : null;
    const transports =
      (typeof cred.response?.getTransports === "function" && cred.response.getTransports()) ||
      raw?.response?.transports ||
      undefined;
    return {
      id: raw?.id || cred.id,
      rawId: raw?.rawId ? bufToB64u(raw.rawId) : bufToB64u(cred.rawId),
      type: raw?.type || cred.type || "public-key",
      response: {
        attestationObject: raw?.response?.attestationObject
          ? bufToB64u(raw.response.attestationObject)
          : bufToB64u(cred.response.attestationObject),
        clientDataJSON: raw?.response?.clientDataJSON
          ? bufToB64u(raw.response.clientDataJSON)
          : bufToB64u(cred.response.clientDataJSON),
        ...(transports ? { transports } : {}),
      },
    };
  }

  function serializeAssertion(cred) {
    const raw = typeof cred.toJSON === "function" ? cred.toJSON() : null;
    const userHandle =
      raw?.response?.userHandle != null
        ? bufToB64u(raw.response.userHandle)
        : cred.response?.userHandle
          ? bufToB64u(cred.response.userHandle)
          : null;
    return {
      id: raw?.id || cred.id,
      rawId: raw?.rawId ? bufToB64u(raw.rawId) : bufToB64u(cred.rawId),
      type: raw?.type || cred.type || "public-key",
      response: {
        authenticatorData: raw?.response?.authenticatorData
          ? bufToB64u(raw.response.authenticatorData)
          : bufToB64u(cred.response.authenticatorData),
        clientDataJSON: raw?.response?.clientDataJSON
          ? bufToB64u(raw.response.clientDataJSON)
          : bufToB64u(cred.response.clientDataJSON),
        signature: raw?.response?.signature
          ? bufToB64u(raw.response.signature)
          : bufToB64u(cred.response.signature),
        userHandle,
      },
    };
  }

  // ── Auth UI & Flows ───────────────────────────────────────────────────

  function showAuthError(msg) {
    const el = $("#auth-error");
    if (!msg) {
      el.classList.add("hidden");
      el.textContent = "";
    } else {
      el.textContent = msg;
      el.classList.remove("hidden");
    }
  }

  function showView(mode, extra = {}) {
    showAuthError("");
    $("#auth-view").classList.toggle("hidden", mode === "app");
    $("#app-view").classList.toggle("hidden", mode !== "app");

    $("#setup-form").classList.toggle("hidden", mode !== "setup");
    $("#login-form").classList.toggle("hidden", mode !== "login");
    $("#mfa-form").classList.toggle("hidden", mode !== "mfa");

    if (mode === "mfa") {
      $("#mfa-username").textContent = extra.username || "";
      const methods = extra.mfa_methods || [];
      $("#mfa-totp-box").classList.toggle("hidden", !methods.includes("totp"));
      $("#mfa-passkey-btn").classList.toggle("hidden", !methods.includes("passkey"));
    }
  }

  async function bootstrap() {
    const status = await api("/api/auth/status");
    if (status.setup_required) {
      showView("setup");
    } else if (status.authenticated) {
      state.user = status.user;
      showView("app");
      await loadDashboard();
    } else if (status.mfa_pending) {
      showView("mfa", status);
    } else {
      showView("login");
    }
  }

  $("#setup-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    showAuthError("");
    const fd = new FormData(e.target);
    try {
      await api("/api/auth/setup", {
        method: "POST",
        body: JSON.stringify({
          username: fd.get("username"),
          password: fd.get("password"),
        }),
      });
      await bootstrap();
    } catch (err) {
      showAuthError(err.message);
    }
  });

  $("#login-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    showAuthError("");
    const fd = new FormData(e.target);
    try {
      const res = await api("/api/auth/login", {
        method: "POST",
        body: JSON.stringify({
          username: fd.get("username"),
          password: fd.get("password"),
        }),
      });
      if (res.mfa_required) {
        showView("mfa", res);
      } else {
        await bootstrap();
      }
    } catch (err) {
      showAuthError(err.message);
    }
  });

  $("#mfa-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    showAuthError("");
    const fd = new FormData(e.target);
    try {
      await api("/api/auth/mfa/totp", {
        method: "POST",
        body: JSON.stringify({ code: fd.get("code") }),
      });
      await bootstrap();
    } catch (err) {
      showAuthError(err.message);
    }
  });

  async function doPasskeyLogin(username = null) {
    showAuthError("");
    if (!window.PublicKeyCredential) {
      showAuthError("WebAuthn / Passkeys are not supported in this browser.");
      return;
    }
    try {
      const start = await api("/api/auth/passkey/login/start", {
        method: "POST",
        body: JSON.stringify({ username }),
      });
      const publicKey = parseRequestOptions(start.options.publicKey);
      const cred = await navigator.credentials.get({ publicKey });
      if (!cred) throw new Error("Passkey authentication cancelled");

      await api("/api/auth/passkey/login/finish", {
        method: "POST",
        body: JSON.stringify({
          challenge_id: start.challenge_id,
          credential: serializeAssertion(cred),
        }),
      });
      await bootstrap();
    } catch (err) {
      if (err.name === "NotAllowedError") {
        showAuthError("Passkey prompt was cancelled or timed out.");
      } else {
        showAuthError(err.message);
      }
    }
  }

  $("#passkey-login-btn").addEventListener("click", () => {
    const uname = $("#login-username").value.trim();
    if (!uname) {
      showAuthError("Enter your username first to sign in with Passkey.");
      return;
    }
    doPasskeyLogin(uname);
  });

  $("#mfa-passkey-btn").addEventListener("click", () => doPasskeyLogin(null));

  $("#mfa-cancel-btn").addEventListener("click", async () => {
    await api("/api/auth/logout", { method: "POST" }).catch(() => {});
    showView("login");
  });

  $("#btn-logout").addEventListener("click", async () => {
    if (state.ws) state.ws.close();
    await api("/api/auth/logout", { method: "POST" }).catch(() => {});
    state.user = null;
    showView("login");
  });

  // ── Dashboard & WebSocket ─────────────────────────────────────────────

  async function loadDashboard() {
    $("#user-pill").textContent = state.user ? `Signed in as ${state.user.username}` : "";
    const [monitors, groups, cfProfiles, agents] = await Promise.all([
      api("/api/monitors"),
      api("/api/groups"),
      api("/api/cf-profiles"),
      api("/api/agents"),
    ]);
    state.monitors = monitors;
    state.groups = groups;
    state.cfProfiles = cfProfiles;
    state.agents = agents;

    await Promise.all(
      monitors.map(async (m) => {
        const [hbs, st] = await Promise.all([
          api(`/api/monitors/${m.id}/heartbeats?limit=24`),
          api(`/api/monitors/${m.id}/stats`),
        ]);
        state.heartbeats.set(m.id, hbs);
        state.stats.set(m.id, st);
      })
    );

    renderDashboard();
    renderAgents();
    connectWebSocket();
  }

  function connectWebSocket() {
    if (state.ws) state.ws.close();
    const proto = location.protocol === "https:" ? "wss:" : "ws:";
    const ws = new WebSocket(`${proto}//${location.host}/ws`);
    state.ws = ws;

    const badge = $("#ws-badge");
    ws.onopen = () => {
      badge.textContent = "Live";
      badge.className = "pill pill-up";
    };
    ws.onclose = () => {
      badge.textContent = "Offline";
      badge.className = "pill pill-muted";
    };
    ws.onmessage = async (ev) => {
      try {
        const msg = JSON.parse(ev.data);
        if (msg.event === "heartbeat" && msg.data) {
          const hb = msg.data;
          const list = state.heartbeats.get(hb.monitor_id) || [];
          list.unshift(hb);
          if (list.length > 24) list.length = 24;
          state.heartbeats.set(hb.monitor_id, list);

          const st = await api(`/api/monitors/${hb.monitor_id}/stats`).catch(() => null);
          if (st) state.stats.set(hb.monitor_id, st);
          renderDashboard();
          renderAgents();
        } else if (msg.event === "agent_update") {
          const agents = await api("/api/agents").catch(() => null);
          if (agents) {
            state.agents = agents;
            renderDashboard();
            renderAgents();
          }
        }
      } catch (_) {}
    };
  }

  function statusInfo(code) {
    if (code === 1) return { label: "UP", cls: "pill-up" };
    if (code === 0) return { label: "DOWN", cls: "pill-down" };
    if (code === 2) return { label: "PENDING", cls: "pill-pending" };
    return { label: "NEW", cls: "pill-muted" };
  }

  function escapeHtml(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function formatTarget(m) {
    if (m.monitor_type === "http" || m.monitor_type === "keyword") return m.url || "";
    if (m.monitor_type === "dns") return `${m.hostname || ""} (${m.dns_record_type || "A"})`;
    if (m.monitor_type === "ping") return m.hostname || "";
    if (m.monitor_type === "telnet") return `${m.hostname || ""}:${m.port || 23}`;
    return `${m.hostname || ""}:${m.port || ""}`;
  }

  function matchesGroupFilter(groupId) {
    const sel = state.selectedGroup;
    if (sel === "all") return true;
    if (sel === "ungrouped") return groupId == null;
    return String(groupId) === String(sel);
  }

  function getFilteredAgents() {
    return state.agents.filter((a) => matchesGroupFilter(a.group_id));
  }

  function getFilteredStandaloneMonitors() {
    return state.monitors.filter((m) => !m.agent_id && matchesGroupFilter(m.group_id));
  }

  function getFilteredAllMonitors(filteredAgents) {
    if (state.selectedGroup === "all") return state.monitors;
    const agentIds = new Set(filteredAgents.map((a) => a.id));
    return state.monitors.filter(
      (m) => matchesGroupFilter(m.group_id) || (m.agent_id && agentIds.has(m.agent_id))
    );
  }

  function collectDownItems(monitors, agents) {
    const items = [];
    const counts = { monitors: 0, agents: 0, apps: 0, services: 0, interfaces: 0, containers: 0 };

    for (const m of monitors) {
      if (!m.active) continue;
      const st = state.stats.get(m.id);
      if (st?.last_status === 0 || st?.last_status === 2) {
        const isPending = st.last_status === 2;
        counts.monitors++;
        items.push({
          cls: isPending ? "pill-pending" : "pill-down",
          label: `${isPending ? "PENDING" : "DOWN"} · ${m.name} (${m.monitor_type})`,
        });
      }
    }

    for (const a of agents) {
      if (!a.online) {
        counts.agents++;
        items.push({ cls: "pill-down", label: `OFFLINE · ${a.hostname}` });
      }
      for (const [appName, info] of Object.entries(a.known_apps || {})) {
        if (info && info.status === "down") {
          counts.apps++;
          items.push({ cls: "pill-down", label: `APP · ${a.hostname}: ${appName}` });
        }
      }
      const chk = a.latest_payload?.checks || {};
      for (const [svc, status] of Object.entries(chk.services || {})) {
        if (status !== "active") {
          counts.services++;
          items.push({ cls: "pill-down", label: `SERVICE · ${a.hostname}: ${svc} (${status})` });
        }
      }
      for (const [iface, status] of Object.entries(chk.interfaces || {})) {
        if (status !== "up") {
          counts.interfaces++;
          items.push({ cls: "pill-down", label: `IFACE · ${a.hostname}: ${iface} (${status})` });
        }
      }
      for (const c of chk.containers || []) {
        if (c.state !== "running") {
          counts.containers++;
          items.push({ cls: "pill-down", label: `CONTAINER · ${a.hostname}: ${c.name} (${c.state})` });
        }
      }
    }

    return { items, counts };
  }

  function formatDownSummarySub(counts) {
    const parts = [];
    if (counts.monitors) parts.push(`${counts.monitors} monitor${counts.monitors > 1 ? "s" : ""}`);
    if (counts.agents) parts.push(`${counts.agents} agent${counts.agents > 1 ? "s" : ""}`);
    if (counts.apps) parts.push(`${counts.apps} app${counts.apps > 1 ? "s" : ""}`);
    if (counts.services) parts.push(`${counts.services} svc`);
    if (counts.interfaces) parts.push(`${counts.interfaces} iface`);
    if (counts.containers) parts.push(`${counts.containers} ctr`);
    return parts.length ? parts.join(" · ") : "All healthy";
  }

  function renderGroupFilterBar() {
    const bar = $("#group-filter-bar");
    if (!bar) return;

    if (
      state.selectedGroup !== "all" &&
      state.selectedGroup !== "ungrouped" &&
      !state.groups.some((g) => String(g.id) === String(state.selectedGroup))
    ) {
      state.selectedGroup = "all";
    }

    if (!state.groups.length) {
      bar.classList.add("hidden");
      bar.innerHTML = "";
      return;
    }

    const totalAll = state.monitors.filter((m) => !m.agent_id).length + state.agents.length;
    const ungroupedCount =
      state.monitors.filter((m) => !m.agent_id && m.group_id == null).length +
      state.agents.filter((a) => a.group_id == null).length;

    const pills = [
      `<span class="group-filter-label">Filter Group:</span>`,
      `<button type="button" class="filter-pill ${state.selectedGroup === "all" ? "active" : ""}" data-filter-group="all">All (${totalAll})</button>`,
      ...state.groups.map((g) => {
        const cnt =
          state.monitors.filter((m) => !m.agent_id && m.group_id === g.id).length +
          state.agents.filter((a) => a.group_id === g.id).length;
        const active = String(state.selectedGroup) === String(g.id) ? "active" : "";
        return `<button type="button" class="filter-pill ${active}" data-filter-group="${g.id}">${escapeHtml(g.name)} (${cnt})</button>`;
      }),
    ];

    if (ungroupedCount > 0 || state.selectedGroup === "ungrouped") {
      pills.push(
        `<button type="button" class="filter-pill ${state.selectedGroup === "ungrouped" ? "active" : ""}" data-filter-group="ungrouped">Ungrouped (${ungroupedCount})</button>`
      );
    }

    bar.innerHTML = pills.join("");
    bar.classList.remove("hidden");
  }

  $("#group-filter-bar").addEventListener("click", (e) => {
    const btn = e.target.closest("button[data-filter-group]");
    if (!btn) return;
    state.selectedGroup = btn.dataset.filterGroup;
    renderDashboard();
    renderAgents();
  });

  function renderDashboard() {
    renderGroupFilterBar();

    const filteredAgents = getFilteredAgents();
    const visibleMonitors = getFilteredAllMonitors(filteredAgents);
    const activeMonitors = visibleMonitors.filter((m) => m.active).length;

    let up = 0;
    const pings = [];
    for (const m of visibleMonitors) {
      const st = state.stats.get(m.id);
      if (m.active && st?.last_status === 1) up++;
      if (typeof st?.avg_ping_ms === "number") pings.push(st.avg_ping_ms);
    }

    const onlineAgents = filteredAgents.filter((a) => a.online).length;
    const offlineAgents = filteredAgents.length - onlineAgents;
    const { items: downItems, counts: downCounts } = collectDownItems(visibleMonitors, filteredAgents);

    $("#stat-total").textContent = String(visibleMonitors.length);
    $("#stat-total-sub").textContent = `${activeMonitors} active`;
    $("#stat-agents").textContent = String(filteredAgents.length);
    $("#stat-agents-sub").textContent = filteredAgents.length
      ? `${onlineAgents} online${offlineAgents ? ` · ${offlineAgents} offline` : ""}`
      : "No hosts";
    $("#stat-up").textContent = String(up);
    $("#stat-up-sub").textContent = `${onlineAgents} agents online`;

    const downEl = $("#stat-down");
    downEl.textContent = String(downItems.length);
    downEl.classList.toggle("text-down", downItems.length > 0);
    downEl.classList.toggle("text-up", downItems.length === 0);
    $("#stat-down-sub").textContent = formatDownSummarySub(downCounts);

    $("#stat-ping").textContent = pings.length
      ? `${Math.round(pings.reduce((a, b) => a + b, 0) / pings.length)} ms`
      : "—";

    const downDetailsEl = $("#down-details");
    if (downItems.length) {
      downDetailsEl.innerHTML = `
        <div class="down-details-header">Down / Issues (${downItems.length})</div>
        <div class="down-details-list">
          ${downItems.map((it) => `<span class="pill ${it.cls}">${escapeHtml(it.label)}</span>`).join("")}
        </div>
      `;
      downDetailsEl.classList.remove("hidden");
    } else {
      downDetailsEl.innerHTML = "";
      downDetailsEl.classList.add("hidden");
    }

    const listEl = $("#monitor-list");
    const standaloneMonitors = getFilteredStandaloneMonitors();
    if (!standaloneMonitors.length) {
      const emptyMsg =
        state.selectedGroup !== "all"
          ? `No standalone monitors in this group filter.`
          : `No standalone monitors yet. Click "+ Add Monitor" or attach probes to a Host Agent below.`;
      listEl.innerHTML = `<p class="muted empty-state">${emptyMsg}</p>`;
      return;
    }

    const profileMap = new Map(state.cfProfiles.map((p) => [p.id, p]));

    const renderMonitorCard = (m) => {
      const hbs = state.heartbeats.get(m.id) || [];
      const latest = hbs[0];
      const st = state.stats.get(m.id);
      const sInfo = m.active ? statusInfo(latest?.status) : { label: "PAUSED", cls: "pill-muted" };
      const uptime = st ? `${st.uptime_24h.toFixed(1)}%` : "—";
      const ping = latest?.ping_ms != null ? `${latest.ping_ms} ms` : "—";

      const cfBadge = m.cf_profile_id && profileMap.has(m.cf_profile_id)
        ? `<span class="pill pill-pending">CF: ${escapeHtml(profileMap.get(m.cf_profile_id).name)}</span>`
        : m.cf_access_client_id
          ? `<span class="pill pill-pending">CF Access</span>`
          : "";

      const ordered = [...hbs].reverse();
      const pills = Array.from({ length: 24 }, (_, idx) => {
        const offset = 24 - ordered.length;
        const hb = idx >= offset ? ordered[idx - offset] : null;
        if (!hb) return `<span class="beat-pill"></span>`;
        const cls = hb.status === 1 ? "up" : hb.status === 2 ? "pending" : "down";
        const title = `${statusInfo(hb.status).label} (${hb.ping_ms ?? "-"} ms) — ${hb.msg}`;
        return `<span class="beat-pill ${cls}" title="${escapeHtml(title)}"></span>`;
      }).join("");

      return `
        <article class="monitor-card" data-id="${m.id}">
          <div class="monitor-top">
            <div class="monitor-title">
              <span class="pill ${sInfo.cls}">${sInfo.label}</span>
              <strong>${escapeHtml(m.name)}</strong>
              <span class="pill pill-type">${escapeHtml(m.monitor_type)}</span>
              ${cfBadge}
              <span class="muted">${escapeHtml(formatTarget(m))}</span>
            </div>
            <div class="monitor-actions">
              <button class="btn secondary sm" data-action="edit" data-id="${m.id}">Edit</button>
              <button class="btn secondary sm" data-action="reset" data-id="${m.id}">Reset</button>
              <button class="btn secondary sm" data-action="${m.active ? "pause" : "resume"}" data-id="${m.id}">
                ${m.active ? "Pause" : "Resume"}
              </button>
              <button class="btn danger sm" data-action="delete" data-id="${m.id}">Delete</button>
            </div>
          </div>
          <div class="beat-bar">${pills}</div>
          <div class="monitor-meta">
            <span>24h Uptime: <strong>${uptime}</strong></span>
            <span>Latency: <strong>${ping}</strong></span>
            <span>Interval: <strong>${m.interval_secs}s</strong></span>
            <span>${escapeHtml(latest?.msg || "Waiting for first check...")}</span>
          </div>
        </article>
      `;
    };

    // Group monitors if groups exist; otherwise render flat list
    if (!state.groups.length) {
      listEl.innerHTML = standaloneMonitors.map(renderMonitorCard).join("");
      return;
    }

    const grouped = new Map();
    for (const g of state.groups) grouped.set(g.id, { name: g.name, items: [] });
    const ungrouped = [];

    for (const m of standaloneMonitors) {
      if (m.group_id && grouped.has(m.group_id)) {
        grouped.get(m.group_id).items.push(m);
      } else {
        ungrouped.push(m);
      }
    }

    const sections = [];
    for (const [, grp] of grouped) {
      if (!grp.items.length) continue;
      const upCount = grp.items.filter((m) => state.stats.get(m.id)?.last_status === 1).length;
      const badgeCls = upCount === grp.items.length ? "pill-up" : "pill-pending";
      sections.push(`
        <details open class="group-section">
          <summary class="group-summary">
            <span>${escapeHtml(grp.name)}</span>
            <span class="pill ${badgeCls}">${upCount}/${grp.items.length} UP</span>
          </summary>
          <div class="group-body">${grp.items.map(renderMonitorCard).join("")}</div>
        </details>
      `);
    }

    if (ungrouped.length) {
      const upCount = ungrouped.filter((m) => state.stats.get(m.id)?.last_status === 1).length;
      sections.push(`
        <details open class="group-section">
          <summary class="group-summary">
            <span>Ungrouped</span>
            <span class="pill pill-muted">${upCount}/${ungrouped.length} UP</span>
          </summary>
          <div class="group-body">${ungrouped.map(renderMonitorCard).join("")}</div>
        </details>
      `);
    }

    listEl.innerHTML = sections.join("");
  }

  function formatBytes(b) {
    if (b == null) return "—";
    if (b < 1024) return `${b} B`;
    if (b < 1024 ** 2) return `${(b / 1024).toFixed(1)} KB`;
    if (b < 1024 ** 3) return `${(b / 1024 ** 2).toFixed(1)} MB`;
    return `${(b / 1024 ** 3).toFixed(1)} GB`;
  }

  function formatUptime(sec) {
    if (sec == null) return "—";
    const d = Math.floor(sec / 86400);
    const h = Math.floor((sec % 86400) / 3600);
    const m = Math.floor((sec % 3600) / 60);
    if (d > 0) return `${d}d ${h}h`;
    if (h > 0) return `${h}h ${m}m`;
    return `${m}m`;
  }

  function renderAgents() {
    const listEl = $("#agent-list");
    const countEl = $("#agent-count-pill");
    const agents = getFilteredAgents();
    const onlineCount = agents.filter((a) => a.online).length;
    countEl.textContent =
      state.selectedGroup !== "all"
        ? `${onlineCount}/${agents.length} online (of ${state.agents.length})`
        : `${onlineCount}/${agents.length} online`;

    if (!agents.length) {
      const emptyMsg =
        state.selectedGroup !== "all"
          ? `No host agents in this group filter.`
          : `No agents registered yet. Click "Agents" to generate an enrollment token.`;
      listEl.innerHTML = `<p class="muted empty-state">${emptyMsg}</p>`;
      return;
    }

    const renderAgentCard = (a) => {
      const p = a.latest_payload || {};
      const sys = p.system || {};
      const chk = p.checks || {};
      const cpu = sys.cpu_percent != null ? `${sys.cpu_percent}%` : "—";
      const ram =
        sys.ram_total_bytes
          ? `${formatBytes(sys.ram_used_bytes)} / ${formatBytes(sys.ram_total_bytes)}`
          : "—";
      const disk =
        sys.disks && sys.disks.length
          ? sys.disks.map((d) => `${d.mount}: ${d.used_percent}%`).join(", ")
          : "—";
      const net = sys.net
        ? `↓ ${formatBytes(sys.net.rx_bytes_per_sec)}/s ↑ ${formatBytes(sys.net.tx_bytes_per_sec)}/s`
        : "—";
      const temp = sys.cpu_temp_c != null ? `<span>Temp: <strong>${sys.cpu_temp_c}°C</strong></span>` : "";

      const ifacePills = Object.entries(chk.interfaces || {})
        .map(
          ([k, v]) =>
            `<span class="pill ${v === "up" ? "pill-up" : "pill-down"}">${escapeHtml(k)}: ${escapeHtml(v)}</span>`
        )
        .join(" ");

      const svcPills = Object.entries(chk.services || {})
        .map(
          ([k, v]) =>
            `<span class="pill ${v === "active" ? "pill-up" : "pill-down"}">${escapeHtml(k)}: ${escapeHtml(v)}</span>`
        )
        .join(" ");

      const containerPills = (chk.containers || [])
        .map(
          (c) =>
            `<span class="pill ${c.state === "running" ? "pill-up" : "pill-down"}">${escapeHtml(c.name)}: ${escapeHtml(c.state)}</span>`
        )
        .join(" ");

      // Render Known Listening Apps (shows both UP and DOWN apps!)
      const knownApps = a.known_apps || {};
      const knownEntries = Object.entries(knownApps);
      let portsBlock = "";
      if (knownEntries.length) {
        const appChips = knownEntries
          .map(([appName, info]) => {
            const isDown = info.status === "down";
            const pillCls = isDown ? "pill-down" : "pill-type";
            const label = isDown ? `${appName}: DOWN` : appName;
            const details = (info.ports || []).join(" · ") || "no ports";
            return `
              <details class="app-port-chip">
                <summary class="pill ${pillCls}">${escapeHtml(label)}</summary>
                <div class="app-port-detail">
                  ${escapeHtml(details)}
                  <button type="button" class="btn danger sm" style="margin-left:0.5rem;padding:0.1rem 0.4rem;" title="Remove from baseline and permanently exclude" data-forget-agent="${escapeHtml(a.id)}" data-forget-app="${escapeHtml(appName)}">Exclude</button>
                </div>
              </details>
            `;
          })
          .join("");
        portsBlock = `
          <div class="app-port-row">
            <span class="muted" style="font-size:0.78rem;">Listening Apps:</span>
            ${appChips}
          </div>
        `;
      }

      const groupOptions =
        `<option value="">Ungrouped</option>` +
        state.groups
          .map(
            (g) =>
              `<option value="${g.id}" ${a.group_id === g.id ? "selected" : ""}>${escapeHtml(g.name)}</option>`
          )
          .join("");

      const agentProbes = state.monitors.filter((m) => m.agent_id === a.id);
      const profileMap = new Map(state.cfProfiles.map((pr) => [pr.id, pr]));
      const probesBlock = agentProbes.length
        ? `
          <div class="agent-probes">
            <span class="muted" style="font-size:0.8rem;font-weight:600;">Active Probes (${agentProbes.length})</span>
            ${agentProbes
              .map((m) => {
                const hbs = state.heartbeats.get(m.id) || [];
                const latest = hbs[0];
                const st = state.stats.get(m.id);
                const sInfo = m.active ? statusInfo(latest?.status) : { label: "PAUSED", cls: "pill-muted" };
                const uptime = st ? `${st.uptime_24h.toFixed(1)}%` : "—";
                const ping = latest?.ping_ms != null ? `${latest.ping_ms} ms` : "—";
                const cfBadge = m.cf_profile_id && profileMap.has(m.cf_profile_id)
                  ? `<span class="pill pill-pending">CF: ${escapeHtml(profileMap.get(m.cf_profile_id).name)}</span>`
                  : m.cf_access_client_id
                    ? `<span class="pill pill-pending">CF Access</span>`
                    : "";
                const ordered = [...hbs].reverse();
                const pills = Array.from({ length: 16 }, (_, idx) => {
                  const offset = 16 - ordered.length;
                  const hb = idx >= offset ? ordered[idx - offset] : null;
                  if (!hb) return `<span class="beat-pill"></span>`;
                  const cls = hb.status === 1 ? "up" : hb.status === 2 ? "pending" : "down";
                  const title = `${statusInfo(hb.status).label} (${hb.ping_ms ?? "-"} ms) — ${hb.msg}`;
                  return `<span class="beat-pill ${cls}" title="${escapeHtml(title)}"></span>`;
                }).join("");
                return `
                  <div class="probe-item">
                    <div class="monitor-top">
                      <div class="monitor-title">
                        <span class="pill ${sInfo.cls}">${sInfo.label}</span>
                        <strong>${escapeHtml(m.name)}</strong>
                        <span class="pill pill-type">${escapeHtml(m.monitor_type)}</span>
                        ${cfBadge}
                        <span class="muted">${escapeHtml(formatTarget(m))}</span>
                      </div>
                      <div class="monitor-actions">
                        <button class="btn secondary sm" data-action="edit" data-id="${m.id}">Edit</button>
                        <button class="btn secondary sm" data-action="reset" data-id="${m.id}">Reset</button>
                        <button class="btn secondary sm" data-action="${m.active ? "pause" : "resume"}" data-id="${m.id}">
                          ${m.active ? "Pause" : "Resume"}
                        </button>
                        <button class="btn danger sm" data-action="delete" data-id="${m.id}">Delete</button>
                      </div>
                    </div>
                    <div class="beat-bar">${pills}</div>
                    <div class="monitor-meta">
                      <span>24h: <strong>${uptime}</strong></span>
                      <span>Ping: <strong>${ping}</strong></span>
                      <span>${escapeHtml(latest?.msg || "Waiting...")}</span>
                    </div>
                  </div>
                `;
              })
              .join("")}
          </div>
        `
        : "";

      const updatePill = a.update_status
        ? `<span class="pill ${a.update_status === "updated" ? "pill-up" : a.update_status.startsWith("failed") ? "pill-down" : "pill-pending"}" title="${escapeHtml(a.update_status)}">Update: ${escapeHtml(a.update_status.slice(0, 28))}</span>`
        : "";

      return `
        <article class="monitor-card">
          <div class="monitor-top">
            <div class="monitor-title">
              <span class="pill ${a.online ? "pill-up" : "pill-down"}">${a.online ? "ONLINE" : "OFFLINE"}</span>
              <strong>${escapeHtml(a.hostname)}</strong>
              <span class="pill pill-type">${escapeHtml(a.arch || "linux")}</span>
              <span class="muted">${escapeHtml(a.os || "")} · v${escapeHtml(a.agent_version || "?")}</span>
              ${updatePill}
            </div>
            <div class="monitor-actions">
              <select class="btn secondary sm" style="padding:0.25rem 0.45rem;" data-agent-group="${escapeHtml(a.id)}" title="Assign Group">
                ${groupOptions}
              </select>
              <button class="btn secondary sm" data-manage-apps="${escapeHtml(a.id)}">Baseline Apps</button>
              <button class="btn secondary sm" data-update-agent="${escapeHtml(a.id)}" title="Trigger remote self-update to latest release">Update</button>
              <button class="btn primary sm" data-add-probe-agent="${escapeHtml(a.id)}" data-agent-host="${escapeHtml(a.hostname)}">+ Add Probe</button>
              <button class="btn danger sm" data-del-agent="${escapeHtml(a.id)}">Revoke</button>
            </div>
          </div>
          <div class="monitor-meta">
            <span>CPU: <strong>${cpu}</strong></span>
            <span>RAM: <strong>${ram}</strong></span>
            <span>Disk: <strong>${escapeHtml(disk)}</strong></span>
            <span>Net: <strong>${net}</strong></span>
            <span>Uptime: <strong>${formatUptime(p.uptime_sec)}</strong></span>
            ${temp}
          </div>
          ${
            ifacePills || svcPills || containerPills
              ? `<div class="monitor-title">${ifacePills} ${svcPills} ${containerPills}</div>`
              : ""
          }
          ${portsBlock}
          ${probesBlock}
        </article>
      `;
    };

    if (!state.groups.length) {
      listEl.innerHTML = agents.map(renderAgentCard).join("");
      return;
    }

    const grouped = new Map();
    for (const g of state.groups) grouped.set(g.id, { name: g.name, items: [] });
    const ungrouped = [];

    for (const a of agents) {
      if (a.group_id && grouped.has(a.group_id)) {
        grouped.get(a.group_id).items.push(a);
      } else {
        ungrouped.push(a);
      }
    }

    const sections = [];
    for (const [, grp] of grouped) {
      if (!grp.items.length) continue;
      const online = grp.items.filter((a) => a.online).length;
      const badgeCls = online === grp.items.length ? "pill-up" : "pill-pending";
      sections.push(`
        <details open class="group-section">
          <summary class="group-summary">
            <span>${escapeHtml(grp.name)}</span>
            <span class="pill ${badgeCls}">${online}/${grp.items.length} ONLINE</span>
          </summary>
          <div class="group-body">${grp.items.map(renderAgentCard).join("")}</div>
        </details>
      `);
    }

    if (ungrouped.length) {
      const online = ungrouped.filter((a) => a.online).length;
      sections.push(`
        <details open class="group-section">
          <summary class="group-summary">
            <span>Ungrouped</span>
            <span class="pill pill-muted">${online}/${ungrouped.length} ONLINE</span>
          </summary>
          <div class="group-body">${ungrouped.map(renderAgentCard).join("")}</div>
        </details>
      `);
    }

    listEl.innerHTML = sections.join("");
  }

  $("#agent-list").addEventListener("change", async (e) => {
    const sel = e.target.closest("select[data-agent-group]");
    if (!sel) return;
    const agentId = sel.dataset.agentGroup;
    const groupId = sel.value ? Number(sel.value) : null;
    await api(`/api/agents/${encodeURIComponent(agentId)}/group`, {
      method: "PUT",
      body: JSON.stringify({ group_id: groupId }),
    });
    await loadDashboard();
  });

  let activeAppsAgentId = null;

  function openAgentAppsModal(agentId) {
    activeAppsAgentId = agentId;
    const agent = state.agents.find((x) => x.id === agentId);
    if (!agent) return;
    $("#agent-apps-title").textContent = `Baseline Apps — ${agent.hostname}`;
    const msgEl = $("#agent-ignore-msg");
    if (msgEl) {
      msgEl.textContent = "";
      msgEl.classList.add("hidden");
    }
    const entries = Object.entries(agent.known_apps || {});
    const el = $("#agent-apps-list");
    if (!entries.length) {
      el.innerHTML = `<p class="muted">No baseline apps recorded yet.</p>`;
    } else {
      el.innerHTML = entries
        .map(([appName, info]) => {
          const isDown = info.status === "down";
          return `
            <div class="list-item">
              <div>
                <span class="pill ${isDown ? "pill-down" : "pill-up"}">${isDown ? "DOWN" : "UP"}</span>
                <strong style="margin-left:0.4rem;">${escapeHtml(appName)}</strong>
                <div class="muted">${escapeHtml((info.ports || []).join(" · "))}</div>
              </div>
              <button class="btn danger sm" title="Remove from baseline and permanently exclude" data-modal-forget-app="${escapeHtml(appName)}">Exclude</button>
            </div>
          `;
        })
        .join("");
    }
    const ignored = agent.ignored_apps || [];
    const ignoredEl = $("#agent-ignored-list");
    if (!ignored.length) {
      ignoredEl.innerHTML = `<p class="muted">No excluded apps or patterns.</p>`;
    } else {
      ignoredEl.innerHTML = ignored
        .map(
          (pattern) => `
            <div class="list-item">
              <div>
                <span class="pill pill-muted">EXCLUDED</span>
                <strong style="margin-left:0.4rem;"><code>${escapeHtml(pattern)}</code></strong>
              </div>
              <button class="btn secondary sm" data-restore-ignored-app="${escapeHtml(pattern)}">Restore</button>
            </div>
          `
        )
        .join("");
    }
    const dlg = $("#dialog-agent-apps");
    if (!dlg.open) dlg.showModal();
  }

  $("#agent-apps-list").addEventListener("click", async (e) => {
    const btn = e.target.closest("button[data-modal-forget-app]");
    if (!btn || !activeAppsAgentId) return;
    await api(
      `/api/agents/${encodeURIComponent(activeAppsAgentId)}/apps/${encodeURIComponent(btn.dataset.modalForgetApp)}`,
      { method: "DELETE" }
    );
    await loadDashboard();
    openAgentAppsModal(activeAppsAgentId);
  });

  $("#agent-ignore-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!activeAppsAgentId) return;
    const form = e.currentTarget;
    const input = form.elements.app;
    const app = (input.value || "").trim();
    const msgEl = $("#agent-ignore-msg");
    msgEl.classList.add("hidden");
    if (!app) return;
    try {
      await api(`/api/agents/${encodeURIComponent(activeAppsAgentId)}/ignored-apps`, {
        method: "POST",
        body: JSON.stringify({ app }),
      });
      input.value = "";
      await loadDashboard();
      openAgentAppsModal(activeAppsAgentId);
    } catch (err) {
      msgEl.textContent = err.message;
      msgEl.classList.remove("hidden");
    }
  });

  $("#agent-ignored-list").addEventListener("click", async (e) => {
    const btn = e.target.closest("button[data-restore-ignored-app]");
    if (!btn || !activeAppsAgentId) return;
    await api(
      `/api/agents/${encodeURIComponent(activeAppsAgentId)}/ignored-apps/${encodeURIComponent(btn.dataset.restoreIgnoredApp)}`,
      { method: "DELETE" }
    );
    await loadDashboard();
    openAgentAppsModal(activeAppsAgentId);
  });

  $("#agent-list").addEventListener("click", async (e) => {
    const manageAppsBtn = e.target.closest("button[data-manage-apps]");
    if (manageAppsBtn) {
      openAgentAppsModal(manageAppsBtn.dataset.manageApps);
      return;
    }

    const updateBtn = e.target.closest("button[data-update-agent]");
    if (updateBtn) {
      const agentId = updateBtn.dataset.updateAgent;
      if (!confirm("Queue remote self-update to latest version for this agent?")) return;
      try {
        await api(`/api/agents/${encodeURIComponent(agentId)}/update`, {
          method: "POST",
          body: JSON.stringify({ version: "latest" }),
        });
        await loadDashboard();
      } catch (err) {
        alert(err.message);
      }
      return;
    }

    const forgetBtn = e.target.closest("button[data-forget-agent]");
    if (forgetBtn) {
      const agentId = forgetBtn.dataset.forgetAgent;
      const appName = forgetBtn.dataset.forgetApp;
      await api(
        `/api/agents/${encodeURIComponent(agentId)}/apps/${encodeURIComponent(appName)}`,
        { method: "DELETE" }
      );
      await loadDashboard();
      return;
    }

    const addProbeBtn = e.target.closest("button[data-add-probe-agent]");
    if (addProbeBtn) {
      openAddMonitorModal({
        agentId: addProbeBtn.dataset.addProbeAgent,
        defaultName: addProbeBtn.dataset.agentHost,
      });
      return;
    }

    const probeActionBtn = e.target.closest("button[data-action]");
    if (probeActionBtn) {
      await handleMonitorAction(probeActionBtn);
      return;
    }

    const btn = e.target.closest("button[data-del-agent]");
    if (!btn) return;
    if (!confirm("Revoke and delete this agent? It will stop pushing metrics.")) return;
    await api(`/api/agents/${encodeURIComponent(btn.dataset.delAgent)}`, { method: "DELETE" });
    await loadDashboard();
  });

  // ── Agent Enrollment Tokens Modal ─────────────────────────────────────

  async function refreshAgentTokensModal() {
    $("#agent-token-msg").classList.add("hidden");
    const tokens = await api("/api/agent-tokens");
    const el = $("#agent-token-list");
    if (!tokens.length) {
      el.innerHTML = `<p class="muted">No enrollment tokens created yet.</p>`;
      return;
    }
    const origin = location.origin;
    el.innerHTML = tokens
      .map((t) => {
        const cmd = `curl -fsSL https://github.com/diktus/ServeBeat/releases/latest/download/installer-agent.sh | sudo bash -s -- --endpoint ${origin} --enroll-token ${t.token}`;
        return `
          <div class="sub-card stack">
            <div class="monitor-top">
              <strong>${escapeHtml(t.name)}</strong>
              <button class="btn danger sm" data-del-agent-token="${t.id}">Delete</button>
            </div>
            <code class="secret-box">${escapeHtml(cmd)}</code>
          </div>
        `;
      })
      .join("");
  }

  $("#btn-agents").addEventListener("click", async () => {
    await refreshAgentTokensModal();
    $("#dialog-agents").showModal();
  });

  $("#agent-token-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const errEl = $("#agent-token-msg");
    errEl.classList.add("hidden");
    const fd = new FormData(e.target);
    try {
      await api("/api/agent-tokens", {
        method: "POST",
        body: JSON.stringify({ name: fd.get("name") }),
      });
      e.target.reset();
      await refreshAgentTokensModal();
    } catch (err) {
      errEl.textContent = err.message;
      errEl.classList.remove("hidden");
    }
  });

  $("#agent-token-list").addEventListener("click", async (e) => {
    const btn = e.target.closest("button[data-del-agent-token]");
    if (!btn) return;
    await api(`/api/agent-tokens/${btn.dataset.delAgentToken}`, { method: "DELETE" });
    await refreshAgentTokensModal();
  });

  async function handleMonitorAction(btn) {
    const id = Number(btn.dataset.id);
    const action = btn.dataset.action;
    if (action === "edit") {
      const m = state.monitors.find((item) => item.id === id);
      if (m) openEditMonitorModal(m);
      return;
    }
    try {
      if (action === "reset") {
        if (!confirm("Reset uptime counter and heartbeat history for this monitor?")) return;
        await api(`/api/monitors/${id}/reset`, { method: "POST" });
      }
      if (action === "pause") await api(`/api/monitors/${id}/pause`, { method: "POST" });
      if (action === "resume") await api(`/api/monitors/${id}/resume`, { method: "POST" });
      if (action === "delete") await api(`/api/monitors/${id}`, { method: "DELETE" });
      await loadDashboard();
    } catch (err) {
      alert(err.message);
    }
  }

  $("#monitor-list").addEventListener("click", async (e) => {
    const btn = e.target.closest("button[data-action]");
    if (!btn) return;
    await handleMonitorAction(btn);
  });

  // ── Native <dialog> Modals ────────────────────────────────────────────

  document.querySelectorAll("[data-close]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const dlg = document.getElementById(btn.dataset.close);
      if (dlg) dlg.close();
    });
  });

  document.querySelectorAll("dialog.modal").forEach((dlg) => {
    dlg.addEventListener("click", (e) => {
      if (e.target === dlg) dlg.close();
    });
  });

  // Add / Edit Multi-Protocol Monitor modal
  let editingMonitorId = null;
  let editingMonitorActive = true;

  function populateMonitorDropdowns() {
    const groupSel = $("#monitor-group-select");
    groupSel.innerHTML =
      `<option value="">Ungrouped</option>` +
      state.groups
        .map((g) => `<option value="${g.id}">${escapeHtml(g.name)}</option>`)
        .join("");

    const agentSel = $("#monitor-agent-select");
    agentSel.innerHTML =
      `<option value="">Standalone (None)</option>` +
      state.agents
        .map((a) => `<option value="${escapeHtml(a.id)}">${escapeHtml(a.hostname)}</option>`)
        .join("");
  }

  function buildCfOptionsHtml() {
    return (
      `<option value="none">None</option>` +
      state.cfProfiles
        .map((p) => `<option value="profile:${p.id}">Profile: ${escapeHtml(p.name)}</option>`)
        .join("") +
      `<option value="custom">Custom Client ID &amp; Secret</option>`
    );
  }

  function syncProbeRow(row) {
    const t = row.querySelector(".pr-type").value;
    const isHttp = t === "http" || t === "keyword";
    row.querySelector(".pr-http").classList.toggle("hidden", !isHttp);
    row.querySelector(".pr-keyword").classList.toggle("hidden", t !== "keyword");
    row.querySelector(".pr-host").classList.toggle("hidden", isHttp);
    row.querySelector(".pr-port-wrap").classList.toggle("hidden", t === "dns" || t === "ping");
    row.querySelector(".pr-dns").classList.toggle("hidden", t !== "dns");
    row.querySelector(".pr-expected-wrap").classList.toggle(
      "hidden",
      t !== "dns" && t !== "telnet" && t !== "udp"
    );

    const cfMode = row.querySelector(".pr-cf-mode").value;
    row.querySelector(".pr-cf-custom").classList.toggle("hidden", cfMode !== "custom");
  }

  function addProbeRow(initial = null) {
    const container = $("#probe-rows");
    const row = document.createElement("div");
    row.className = "sub-card stack probe-row";
    row.innerHTML = `
      <div class="monitor-top">
        <label style="flex:1;max-width:220px;">
          <span>Protocol</span>
          <select class="pr-type">
            <option value="http">HTTP(S)</option>
            <option value="keyword">HTTP(S) Keyword</option>
            <option value="tcp">TCP Port</option>
            <option value="udp">UDP Port</option>
            <option value="dns">DNS Record</option>
            <option value="ping">ICMP Ping</option>
            <option value="telnet">Telnet</option>
          </select>
        </label>
        <button type="button" class="btn danger sm pr-remove">Remove</button>
      </div>

      <div class="pr-http stack">
        <label>
          <span>URL</span>
          <input class="pr-url" type="url" placeholder="https://example.com/health" />
        </label>
        <div class="grid-2">
          <label>
            <span>Method</span>
            <select class="pr-method">
              <option value="GET">GET</option>
              <option value="HEAD">HEAD</option>
              <option value="POST">POST</option>
            </select>
          </label>
          <label>
            <span>Accepted Status Codes</span>
            <input class="pr-status" type="text" value="200-299" />
          </label>
        </div>
        <label class="pr-keyword hidden">
          <span>Keyword to Match</span>
          <input class="pr-keyword-val" type="text" placeholder="ok" />
        </label>
        <label>
          <span>Cloudflare Access Service Auth</span>
          <select class="pr-cf-mode">${buildCfOptionsHtml()}</select>
        </label>
        <div class="pr-cf-custom grid-2 hidden">
          <label>
            <span>CF-Access-Client-Id</span>
            <input class="pr-cf-id" type="text" autocomplete="off" placeholder="xxxx.access" />
          </label>
          <label>
            <span>CF-Access-Client-Secret <small class="pr-cf-saved text-up hidden">(saved)</small></span>
            <input class="pr-cf-secret" type="password" autocomplete="new-password" placeholder="••••••••" />
          </label>
        </div>
      </div>

      <div class="pr-host stack hidden">
        <div class="grid-2">
          <label>
            <span>Hostname / IP</span>
            <input class="pr-hostname" type="text" placeholder="example.com or 1.2.3.4" />
          </label>
          <label class="pr-port-wrap">
            <span>Port</span>
            <input class="pr-port" type="number" min="1" max="65535" placeholder="443" />
          </label>
        </div>
      </div>

      <div class="pr-dns stack hidden">
        <div class="grid-2">
          <label>
            <span>Record Type</span>
            <select class="pr-dns-type">
              <option value="A">A</option>
              <option value="AAAA">AAAA</option>
              <option value="CNAME">CNAME</option>
              <option value="MX">MX</option>
              <option value="TXT">TXT</option>
              <option value="NS">NS</option>
            </select>
          </label>
          <label>
            <span>DNS Server (optional)</span>
            <input class="pr-dns-server" type="text" placeholder="1.1.1.1" />
          </label>
        </div>
      </div>

      <label class="pr-expected-wrap hidden">
        <span>Expected Value / Banner (optional)</span>
        <input class="pr-expected" type="text" placeholder="Expected IP, UDP reply, or Telnet banner" />
      </label>
    `;

    row.querySelector(".pr-type").addEventListener("change", () => syncProbeRow(row));
    row.querySelector(".pr-cf-mode").addEventListener("change", () => syncProbeRow(row));
    row.querySelector(".pr-remove").addEventListener("click", () => {
      row.remove();
      refreshRemoveButtons();
    });

    if (initial) {
      if (initial.id != null) {
        row.dataset.monitorId = String(initial.id);
      }
      row.querySelector(".pr-type").value = initial.monitor_type || "http";
      row.querySelector(".pr-url").value = initial.url || "";
      row.querySelector(".pr-method").value = initial.method || "GET";
      row.querySelector(".pr-status").value = initial.accepted_statuscodes || "200-299";
      row.querySelector(".pr-keyword-val").value = initial.keyword || "";
      row.querySelector(".pr-hostname").value = initial.hostname || "";
      row.querySelector(".pr-port").value = initial.port != null ? String(initial.port) : "";
      row.querySelector(".pr-dns-type").value = initial.dns_record_type || "A";
      row.querySelector(".pr-dns-server").value = initial.dns_server || "";
      row.querySelector(".pr-expected").value = initial.expected_value || "";

      const cfModeSel = row.querySelector(".pr-cf-mode");
      if (initial.cf_profile_id != null) {
        cfModeSel.value = `profile:${initial.cf_profile_id}`;
      } else if (initial.cf_access_client_id) {
        cfModeSel.value = "custom";
      } else {
        cfModeSel.value = "none";
      }
      row.querySelector(".pr-cf-id").value = initial.cf_access_client_id || "";
      if (initial.has_cf_access_secret) {
        row.querySelector(".pr-cf-saved").classList.remove("hidden");
        row.querySelector(".pr-cf-secret").placeholder = "Leave blank to keep saved secret";
      }
    }

    container.appendChild(row);
    syncProbeRow(row);
    refreshRemoveButtons();
  }

  function refreshRemoveButtons() {
    const rows = document.querySelectorAll("#probe-rows .probe-row");
    rows.forEach((r) => {
      const isOriginalEditRow = Boolean(editingMonitorId && r.dataset.monitorId);
      r.querySelector(".pr-remove").classList.toggle("hidden", rows.length <= 1 || isOriginalEditRow);
    });
    const submitBtn = $("#monitor-submit-btn");
    if (submitBtn && editingMonitorId) {
      const newCount = [...rows].filter((r) => !r.dataset.monitorId).length;
      submitBtn.textContent = newCount > 0 ? `Save & Create ${newCount} Probe${newCount > 1 ? "s" : ""}` : "Save Changes";
    }
  }

  $("#btn-add-probe-row").addEventListener("click", () => addProbeRow());

  function openAddMonitorModal(opts = {}) {
    editingMonitorId = null;
    editingMonitorActive = true;
    populateMonitorDropdowns();
    const form = $("#monitor-form");
    form.reset();
    $("#probe-rows").innerHTML = "";
    $("#btn-add-probe-row").classList.remove("hidden");
    $("#monitor-modal-title").textContent = opts.agentId ? "Add Active Probe(s)" : "Add Monitor";
    $("#monitor-submit-btn").textContent = "Create Monitor(s)";
    $("#monitor-form-error").classList.add("hidden");

    if (opts.defaultName) form.elements.name.value = opts.defaultName;
    if (opts.agentId) form.elements.agent_id.value = opts.agentId;

    addProbeRow(opts.agentId ? { monitor_type: "tcp" } : null);
    $("#dialog-monitor").showModal();
  }

  function openEditMonitorModal(m) {
    editingMonitorId = m.id;
    editingMonitorActive = Boolean(m.active);
    populateMonitorDropdowns();
    const form = $("#monitor-form");
    form.reset();
    $("#probe-rows").innerHTML = "";
    $("#btn-add-probe-row").classList.remove("hidden");
    $("#monitor-modal-title").textContent = "Edit Monitor";
    $("#monitor-submit-btn").textContent = "Save Changes";
    $("#monitor-form-error").classList.add("hidden");

    form.elements.name.value = m.name || "";
    form.elements.agent_id.value = m.agent_id || "";
    form.elements.group_id.value = m.group_id != null ? String(m.group_id) : "";
    form.elements.interval_secs.value = String(m.interval_secs ?? 60);
    form.elements.max_retries.value = String(m.max_retries ?? 0);
    form.elements.timeout_secs.value = String(m.timeout_secs ?? 10);
    form.elements.ignore_tls.checked = Boolean(m.ignore_tls);
    form.elements.upside_down.checked = Boolean(m.upside_down);

    addProbeRow(m);
    $("#dialog-monitor").showModal();
  }

  $("#btn-add-monitor").addEventListener("click", () => openAddMonitorModal());

  $("#monitor-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const errEl = $("#monitor-form-error");
    errEl.classList.add("hidden");
    const fd = new FormData(e.target);
    const baseName = String(fd.get("name") || "").trim();
    const groupRaw = fd.get("group_id");
    const agentRaw = fd.get("agent_id");
    const rows = [...document.querySelectorAll("#probe-rows .probe-row")];

    if (!rows.length) {
      errEl.textContent = "Add at least one protocol probe.";
      errEl.classList.remove("hidden");
      return;
    }

    const protoSuffixRe = / \((?:HTTP|KEYWORD|TCP(?::\d+)?|UDP(?::\d+)?|DNS|PING|TELNET(?::\d+)?)\)$/i;
    const items = rows.map((row) => {
      const mtype = row.querySelector(".pr-type").value;
      const portRaw = row.querySelector(".pr-port").value;
      const cfMode = row.querySelector(".pr-cf-mode").value;
      const isCustomCf = cfMode === "custom";
      const cfProfileId = cfMode.startsWith("profile:") ? Number(cfMode.slice(8)) : null;
      const isExistingEditRow = Boolean(editingMonitorId && row.dataset.monitorId);

      let name = baseName;
      if (!isExistingEditRow && rows.length > 1) {
        const suffix =
          (mtype === "tcp" || mtype === "udp" || mtype === "telnet") && portRaw
            ? `${mtype.toUpperCase()}:${portRaw}`
            : mtype.toUpperCase();
        const nameRoot = editingMonitorId
          ? baseName.replace(protoSuffixRe, "").trim() || baseName
          : baseName;
        name = `${nameRoot} (${suffix})`;
      }

      return {
        monitorId: isExistingEditRow ? Number(row.dataset.monitorId) : null,
        payload: {
          name,
          active: isExistingEditRow ? editingMonitorActive : true,
          monitor_type: mtype,
          group_id: groupRaw ? Number(groupRaw) : null,
          agent_id: agentRaw ? String(agentRaw) : null,
          url: row.querySelector(".pr-url").value || null,
          hostname: row.querySelector(".pr-hostname").value || null,
          port: portRaw ? Number(portRaw) : null,
          method: row.querySelector(".pr-method").value || "GET",
          keyword: row.querySelector(".pr-keyword-val").value || null,
          dns_record_type: row.querySelector(".pr-dns-type").value || "A",
          dns_server: row.querySelector(".pr-dns-server").value || null,
          expected_value: row.querySelector(".pr-expected").value || null,
          accepted_statuscodes: row.querySelector(".pr-status").value || "200-299",
          interval_secs: Number(fd.get("interval_secs") || 60),
          max_retries: Number(fd.get("max_retries") || 0),
          timeout_secs: Number(fd.get("timeout_secs") || 10),
          ignore_tls: fd.get("ignore_tls") === "on",
          upside_down: fd.get("upside_down") === "on",
          cf_profile_id: cfProfileId,
          cf_access_client_id: isCustomCf ? (row.querySelector(".pr-cf-id").value || null) : null,
          cf_access_client_secret: isCustomCf ? (row.querySelector(".pr-cf-secret").value || null) : null,
          clear_cf_access_auth: !isCustomCf,
        },
      };
    });

    let anySaved = false;
    try {
      for (const item of items) {
        if (item.monitorId != null) {
          await api(`/api/monitors/${item.monitorId}`, {
            method: "PUT",
            body: JSON.stringify(item.payload),
          });
        } else {
          await api("/api/monitors", { method: "POST", body: JSON.stringify(item.payload) });
        }
        anySaved = true;
      }
      $("#dialog-monitor").close();
      await loadDashboard();
    } catch (err) {
      if (anySaved) await loadDashboard();
      errEl.textContent = err.message;
      errEl.classList.remove("hidden");
    }
  });

  // ── Groups Modal ──────────────────────────────────────────────────────

  async function refreshGroupsModal() {
    $("#group-msg").classList.add("hidden");
    state.groups = await api("/api/groups");
    const el = $("#group-list");
    if (!state.groups.length) {
      el.innerHTML = `<p class="muted">No groups yet.</p>`;
      return;
    }
    el.innerHTML = state.groups
      .map(
        (g) => `
        <div class="list-item">
          <strong>${escapeHtml(g.name)}</strong>
          <button class="btn danger sm" data-del-group="${g.id}">Delete</button>
        </div>
      `
      )
      .join("");
  }

  $("#btn-groups").addEventListener("click", async () => {
    await refreshGroupsModal();
    $("#dialog-groups").showModal();
  });

  $("#group-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const errEl = $("#group-msg");
    errEl.classList.add("hidden");
    const fd = new FormData(e.target);
    try {
      await api("/api/groups", {
        method: "POST",
        body: JSON.stringify({ name: fd.get("name") }),
      });
      e.target.reset();
      await refreshGroupsModal();
      renderDashboard();
      renderAgents();
    } catch (err) {
      errEl.textContent = err.message;
      errEl.classList.remove("hidden");
    }
  });

  $("#group-list").addEventListener("click", async (e) => {
    const btn = e.target.closest("button[data-del-group]");
    if (!btn) return;
    await api(`/api/groups/${btn.dataset.delGroup}`, { method: "DELETE" });
    await refreshGroupsModal();
    await loadDashboard();
  });

  // ── CF Token Profiles Modal ───────────────────────────────────────────

  async function refreshCfProfilesModal() {
    $("#cf-profile-msg").classList.add("hidden");
    state.cfProfiles = await api("/api/cf-profiles");
    const el = $("#cf-profile-list");
    if (!state.cfProfiles.length) {
      el.innerHTML = `<p class="muted">No Cloudflare Access profiles saved yet.</p>`;
      return;
    }
    el.innerHTML = state.cfProfiles
      .map(
        (p) => `
        <div class="list-item">
          <div>
            <strong>${escapeHtml(p.name)}</strong>
            <div class="muted">${escapeHtml(p.client_id)}</div>
          </div>
          <button class="btn danger sm" data-del-cf-profile="${p.id}">Delete</button>
        </div>
      `
      )
      .join("");
  }

  $("#btn-cf-profiles").addEventListener("click", async () => {
    await refreshCfProfilesModal();
    $("#dialog-cf-profiles").showModal();
  });

  $("#cf-profile-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const errEl = $("#cf-profile-msg");
    errEl.classList.add("hidden");
    const fd = new FormData(e.target);
    try {
      await api("/api/cf-profiles", {
        method: "POST",
        body: JSON.stringify({
          name: fd.get("name"),
          client_id: fd.get("client_id"),
          client_secret: fd.get("client_secret"),
        }),
      });
      e.target.reset();
      await refreshCfProfilesModal();
    } catch (err) {
      errEl.textContent = err.message;
      errEl.classList.remove("hidden");
    }
  });

  $("#cf-profile-list").addEventListener("click", async (e) => {
    const btn = e.target.closest("button[data-del-cf-profile]");
    if (!btn) return;
    await api(`/api/cf-profiles/${btn.dataset.delCfProfile}`, { method: "DELETE" });
    await refreshCfProfilesModal();
    await loadDashboard();
  });

  // ── Security & MFA Modal (TOTP + Passkeys) ────────────────────────────

  function showSecurityMsg(msg, isError = false) {
    const el = $("#security-msg");
    if (!msg) {
      el.classList.add("hidden");
      return;
    }
    el.textContent = msg;
    el.className = isError ? "error-msg" : "info-msg";
    el.scrollIntoView({ behavior: "smooth", block: "nearest" });
  }

  async function refreshSecurityModal() {
    showSecurityMsg("");
    const status = await api("/api/auth/status");
    state.user = status.user;

    const totpOn = Boolean(state.user?.totp_enabled);
    const badge = $("#totp-status-badge");
    badge.textContent = totpOn ? "Enabled" : "Disabled";
    badge.className = totpOn ? "pill pill-up" : "pill pill-muted";
    $("#totp-disabled-actions").classList.toggle("hidden", totpOn);
    $("#totp-enabled-actions").classList.toggle("hidden", !totpOn);
    $("#totp-setup-box").classList.add("hidden");

    const [passkeys, waSettings] = await Promise.all([
      api("/api/auth/passkeys"),
      api("/api/auth/settings"),
    ]);
    $("#input-rp-id").value = waSettings.webauthn_rp_id || "";
    $("#input-rp-origin").value = waSettings.webauthn_rp_origin || "";

    const pkList = $("#passkey-list");
    if (!passkeys.length) {
      pkList.innerHTML = `<p class="muted">No passkeys registered yet.</p>`;
    } else {
      pkList.innerHTML = passkeys
        .map(
          (pk) => `
          <div class="list-item">
            <div>
              <strong>${escapeHtml(pk.name)}</strong>
              <div class="muted">Added ${escapeHtml(pk.created_at)}${pk.last_used_at ? ` · Last used ${escapeHtml(pk.last_used_at)}` : ""}</div>
            </div>
            <button class="btn danger sm" data-del-passkey="${pk.id}">Remove</button>
          </div>
        `
        )
        .join("");
    }
  }

  $("#btn-security").addEventListener("click", async () => {
    await refreshSecurityModal();
    $("#dialog-security").showModal();
  });

  $("#btn-totp-setup").addEventListener("click", async () => {
    try {
      const data = await api("/api/auth/totp/setup", { method: "POST" });
      $("#totp-qr-img").src = data.qr_data_url;
      $("#totp-secret-text").textContent = data.secret;
      $("#totp-setup-box").classList.remove("hidden");
    } catch (err) {
      showSecurityMsg(err.message, true);
    }
  });

  $("#totp-enable-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    try {
      await api("/api/auth/totp/enable", {
        method: "POST",
        body: JSON.stringify({ code: fd.get("code") }),
      });
      e.target.reset();
      await refreshSecurityModal();
      showSecurityMsg("TOTP authenticator enabled.");
    } catch (err) {
      showSecurityMsg(err.message, true);
    }
  });

  $("#btn-webauthn-autofill").addEventListener("click", () => {
    $("#input-rp-id").value = location.hostname;
    $("#input-rp-origin").value = location.origin;
  });

  $("#webauthn-settings-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    showSecurityMsg("");
    const fd = new FormData(e.target);
    try {
      await api("/api/auth/settings", {
        method: "PUT",
        body: JSON.stringify({
          webauthn_rp_id: fd.get("webauthn_rp_id"),
          webauthn_rp_origin: fd.get("webauthn_rp_origin"),
        }),
      });
      showSecurityMsg("WebAuthn settings saved and applied immediately (no restart needed).");
    } catch (err) {
      showSecurityMsg(err.message, true);
    }
  });

  $("#btn-totp-disable").addEventListener("click", async () => {
    try {
      await api("/api/auth/totp/disable", { method: "POST" });
      await refreshSecurityModal();
      showSecurityMsg("TOTP authenticator disabled.");
    } catch (err) {
      showSecurityMsg(err.message, true);
    }
  });

  $("#passkey-register-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    showSecurityMsg("");
    if (!window.PublicKeyCredential) {
      showSecurityMsg("WebAuthn / Passkeys are not supported in this browser.", true);
      return;
    }
    const fd = new FormData(e.target);
    let rpId = null;
    let encodedCredId = null;
    try {
      const start = await api("/api/auth/passkey/register/start", {
        method: "POST",
        body: JSON.stringify({ name: fd.get("name") }),
      });
      rpId = start.options?.publicKey?.rp?.id || null;
      const publicKey = parseCreationOptions(start.options.publicKey);
      const cred = await navigator.credentials.create({ publicKey });
      if (!cred) throw new Error("Passkey registration cancelled");

      const encoded = serializeAttestation(cred);
      encodedCredId = encoded.id;

      try {
        await api("/api/auth/passkey/register/finish", {
          method: "POST",
          body: JSON.stringify({
            challenge_id: start.challenge_id,
            credential: encoded,
          }),
        });
      } catch (verifyErr) {
        if (rpId && encodedCredId && PublicKeyCredential.signalUnknownCredential) {
          PublicKeyCredential.signalUnknownCredential({
            rpId,
            credentialId: encodedCredId,
          }).catch(() => {});
        }
        throw verifyErr;
      }

      e.target.reset();
      await refreshSecurityModal();
      showSecurityMsg("Passkey registered successfully.");
    } catch (err) {
      if (err.name === "InvalidStateError") {
        showSecurityMsg("This passkey is already registered on your account.", true);
      } else if (err.name === "NotAllowedError") {
        showSecurityMsg("Passkey registration was cancelled or timed out.", true);
      } else {
        showSecurityMsg(err.message, true);
      }
    }
  });

  $("#passkey-list").addEventListener("click", async (e) => {
    const btn = e.target.closest("button[data-del-passkey]");
    if (!btn) return;
    try {
      await api(`/api/auth/passkeys/${btn.dataset.delPasskey}`, { method: "DELETE" });
      await refreshSecurityModal();
      showSecurityMsg("Passkey removed.");
    } catch (err) {
      showSecurityMsg(err.message, true);
    }
  });

  // ── Reports Modal ─────────────────────────────────────────────────────

  async function loadReport() {
    const hours = $("#report-hours").value || "24";
    $("#btn-report-csv").href = `/api/reports/export.csv?hours=${encodeURIComponent(hours)}`;
    const el = $("#report-content");
    el.innerHTML = `<p class="muted">Generating report...</p>`;
    try {
      const data = await api(`/api/reports/summary?hours=${encodeURIComponent(hours)}`);
      const s = data.summary;
      const monRows = (data.monitors || [])
        .map(
          (m) => `
          <tr>
            <td><strong>${escapeHtml(m.name)}</strong></td>
            <td><span class="pill pill-type">${escapeHtml(m.monitor_type)}</span></td>
            <td>${escapeHtml(m.group || "—")}</td>
            <td class="${m.uptime_percent >= 99 ? "text-up" : "text-down"}"><strong>${m.uptime_percent.toFixed(2)}%</strong></td>
            <td>${m.up_checks}/${m.total_checks}</td>
            <td>${m.incidents}</td>
            <td>${m.avg_ping_ms != null ? `${m.avg_ping_ms} ms` : "—"}</td>
          </tr>`
        )
        .join("");

      const agRows = (data.agents || [])
        .map(
          (a) => `
          <tr>
            <td><strong>${escapeHtml(a.hostname)}</strong></td>
            <td>${escapeHtml(a.group || "—")}</td>
            <td><span class="pill ${a.online ? "pill-up" : "pill-down"}">${a.online ? "ONLINE" : "OFFLINE"}</span></td>
            <td>v${escapeHtml(a.agent_version || "?")}</td>
            <td>${a.cpu_percent != null ? `${a.cpu_percent}%` : "—"}</td>
            <td>${a.ram_total_bytes ? `${formatBytes(a.ram_used_bytes)} / ${formatBytes(a.ram_total_bytes)}` : "—"}</td>
            <td>${(a.down_apps || []).length ? `<span class="text-down">${escapeHtml(a.down_apps.join(", "))}</span>` : "All OK"}</td>
          </tr>`
        )
        .join("");

      const incRows = (data.incidents || [])
        .slice(0, 20)
        .map(
          (inc) => `
          <tr>
            <td>${escapeHtml(inc.created_at)}</td>
            <td><strong>${escapeHtml(inc.monitor_name)}</strong></td>
            <td><span class="pill ${inc.status === "UP" ? "pill-up" : "pill-down"}">${escapeHtml(inc.status)}</span></td>
            <td>${escapeHtml(inc.msg)}</td>
          </tr>`
        )
        .join("");

      el.innerHTML = `
        <div class="stats-grid">
          <div class="stat-card"><span class="stat-label">Overall Uptime (${hours}h)</span><strong class="stat-value ${s.overall_uptime_percent >= 99 ? "text-up" : "text-down"}">${s.overall_uptime_percent.toFixed(2)}%</strong></div>
          <div class="stat-card"><span class="stat-label">Total Checks</span><strong class="stat-value">${s.total_checks}</strong></div>
          <div class="stat-card"><span class="stat-label">Down Incidents</span><strong class="stat-value ${s.total_incidents ? "text-down" : "text-up"}">${s.total_incidents}</strong></div>
          <div class="stat-card"><span class="stat-label">Online Agents</span><strong class="stat-value">${s.online_agents}/${s.total_agents}</strong></div>
        </div>
        <div class="sub-card stack">
          <h3>Monitors SLA</h3>
          <table class="report-table">
            <thead><tr><th>Name</th><th>Type</th><th>Group</th><th>Uptime</th><th>Checks</th><th>Incidents</th><th>Avg Ping</th></tr></thead>
            <tbody>${monRows || `<tr><td colspan="7" class="muted">No monitors.</td></tr>`}</tbody>
          </table>
        </div>
        <div class="sub-card stack">
          <h3>Host Agents</h3>
          <table class="report-table">
            <thead><tr><th>Host</th><th>Group</th><th>Status</th><th>Version</th><th>CPU</th><th>RAM</th><th>Down Apps</th></tr></thead>
            <tbody>${agRows || `<tr><td colspan="7" class="muted">No agents.</td></tr>`}</tbody>
          </table>
        </div>
        <div class="sub-card stack">
          <h3>Recent State Transitions</h3>
          <table class="report-table">
            <thead><tr><th>Time (UTC)</th><th>Monitor</th><th>Status</th><th>Message</th></tr></thead>
            <tbody>${incRows || `<tr><td colspan="4" class="muted">No incidents in this period.</td></tr>`}</tbody>
          </table>
        </div>
      `;
    } catch (err) {
      el.innerHTML = `<p class="error-msg">${escapeHtml(err.message)}</p>`;
    }
  }

  $("#btn-reports").addEventListener("click", async () => {
    $("#dialog-reports").showModal();
    await loadReport();
  });
  $("#btn-report-refresh").addEventListener("click", loadReport);
  $("#report-hours").addEventListener("change", loadReport);
  $("#btn-report-print").addEventListener("click", () => window.print());

  // ── Notifications Modal (AWS SES SMTP + Webhook) ──────────────────────

  const notifProviderSel = $("#notif-provider-select");
  function syncNotifFields() {
    const isSmtp = notifProviderSel.value === "smtp";
    $("#notif-fields-smtp").classList.toggle("hidden", !isSmtp);
    $("#notif-fields-webhook").classList.toggle("hidden", isSmtp);
  }
  notifProviderSel.addEventListener("change", syncNotifFields);

  function showNotifMsg(msg, isError = false) {
    const el = $("#notif-msg");
    if (!msg) {
      el.classList.add("hidden");
      return;
    }
    el.textContent = msg;
    el.className = isError ? "error-msg" : "info-msg";
  }

  async function refreshNotifications() {
    showNotifMsg("");
    const list = await api("/api/notifications");
    const el = $("#notif-list");
    if (!list.length) {
      el.innerHTML = `<p class="muted">No notification channels configured.</p>`;
      return;
    }
    el.innerHTML = list
      .map((n) => {
        const cfg = n.config || (() => { try { return JSON.parse(n.config_json); } catch (_) { return {}; } })();
        const summary =
          n.provider_type === "smtp"
            ? `${cfg.host || ""}:${cfg.port || 587} (${cfg.security || "starttls"}) → ${cfg.to || ""}`
            : cfg.url || "";
        return `
          <div class="list-item">
            <div>
              <strong>${escapeHtml(n.name)}</strong>
              <span class="pill pill-type" style="margin-left:0.4rem;">${escapeHtml(n.provider_type)}</span>
              <div class="muted">${escapeHtml(summary)}</div>
            </div>
            <div class="monitor-actions">
              <button class="btn secondary sm" data-test-notif="${n.id}">Test</button>
              <button class="btn danger sm" data-del-notif="${n.id}">Delete</button>
            </div>
          </div>
        `;
      })
      .join("");
  }

  $("#btn-notifications").addEventListener("click", async () => {
    syncNotifFields();
    await refreshNotifications();
    $("#dialog-notifications").showModal();
  });

  $("#notif-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    showNotifMsg("");
    const fd = new FormData(e.target);
    const provider = fd.get("provider_type");
    const config =
      provider === "smtp"
        ? {
            host: fd.get("smtp_host"),
            port: Number(fd.get("smtp_port") || 587),
            security: fd.get("smtp_security") || "starttls",
            username: fd.get("smtp_username") || "",
            password: fd.get("smtp_password") || "",
            from: fd.get("smtp_from"),
            to: fd.get("smtp_to"),
          }
        : { url: fd.get("url") };

    try {
      await api("/api/notifications", {
        method: "POST",
        body: JSON.stringify({
          name: fd.get("name"),
          provider_type: provider,
          config,
        }),
      });
      e.target.reset();
      syncNotifFields();
      await refreshNotifications();
      showNotifMsg("Notification channel saved.");
    } catch (err) {
      showNotifMsg(err.message, true);
    }
  });

  $("#notif-list").addEventListener("click", async (e) => {
    const testBtn = e.target.closest("button[data-test-notif]");
    if (testBtn) {
      showNotifMsg("Sending test notification...");
      try {
        await api(`/api/notifications/${testBtn.dataset.testNotif}/test`, { method: "POST" });
        showNotifMsg("Test notification sent successfully!");
      } catch (err) {
        showNotifMsg(`Test failed: ${err.message}`, true);
      }
      return;
    }

    const btn = e.target.closest("button[data-del-notif]");
    if (!btn) return;
    await api(`/api/notifications/${btn.dataset.delNotif}`, { method: "DELETE" });
    await refreshNotifications();
  });

  bootstrap().catch((err) => showAuthError(err.message));
})();
