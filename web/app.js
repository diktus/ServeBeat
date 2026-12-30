(() => {
  const state = {
    user: null,
    monitors: [],
    groups: [],
    cfProfiles: [],
    agents: [],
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
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new Error(data.error || `HTTP ${res.status}`);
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
    const bytes = new Uint8Array(buf);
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
    if (typeof cred.toJSON === "function") return cred.toJSON();
    return {
      id: cred.id,
      rawId: bufToB64u(cred.rawId),
      type: cred.type,
      response: {
        attestationObject: bufToB64u(cred.response.attestationObject),
        clientDataJSON: bufToB64u(cred.response.clientDataJSON),
      },
      clientExtensionResults: cred.getClientExtensionResults?.() || {},
    };
  }

  function serializeAssertion(cred) {
    if (typeof cred.toJSON === "function") return cred.toJSON();
    return {
      id: cred.id,
      rawId: bufToB64u(cred.rawId),
      type: cred.type,
      response: {
        authenticatorData: bufToB64u(cred.response.authenticatorData),
        clientDataJSON: bufToB64u(cred.response.clientDataJSON),
        signature: bufToB64u(cred.response.signature),
        userHandle: cred.response.userHandle ? bufToB64u(cred.response.userHandle) : null,
      },
      clientExtensionResults: cred.getClientExtensionResults?.() || {},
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
        } else if (msg.event === "agent_update") {
          const agents = await api("/api/agents").catch(() => null);
          if (agents) {
            state.agents = agents;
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

  function renderDashboard() {
    let up = 0;
    let down = 0;
    const pings = [];

    for (const m of state.monitors) {
      const st = state.stats.get(m.id);
      if (st?.last_status === 1) up++;
      else if (st?.last_status === 0 || st?.last_status === 2) down++;
      if (typeof st?.avg_ping_ms === "number") pings.push(st.avg_ping_ms);
    }

    $("#stat-total").textContent = String(state.monitors.length);
    $("#stat-up").textContent = String(up);
    $("#stat-down").textContent = String(down);
    $("#stat-ping").textContent = pings.length
      ? `${Math.round(pings.reduce((a, b) => a + b, 0) / pings.length)} ms`
      : "—";

    const listEl = $("#monitor-list");
    if (!state.monitors.length) {
      listEl.innerHTML = `<p class="muted empty-state">No monitors yet. Click "+ Add Monitor" to start tracking services.</p>`;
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
      listEl.innerHTML = state.monitors.map(renderMonitorCard).join("");
      return;
    }

    const grouped = new Map();
    for (const g of state.groups) grouped.set(g.id, { name: g.name, items: [] });
    const ungrouped = [];

    for (const m of state.monitors) {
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
    const onlineCount = state.agents.filter((a) => a.online).length;
    countEl.textContent = `${onlineCount}/${state.agents.length} online`;

    if (!state.agents.length) {
      listEl.innerHTML = `<p class="muted empty-state">No agents registered yet. Click "Agents" to generate an enrollment token.</p>`;
      return;
    }

    listEl.innerHTML = state.agents
      .map((a) => {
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

        const listenPorts = chk.listen_ports || [];
        let portsBlock = "";
        if (listenPorts.length) {
          const byApp = new Map();
          for (const lp of listenPorts) {
            const key = lp.app || `${lp.proto}:${lp.port}`;
            if (!byApp.has(key)) byApp.set(key, []);
            byApp.get(key).push(lp);
          }
          const appChips = [...byApp.entries()]
            .map(([appName, entries]) => {
              const details = entries
                .map((e) => `${e.proto} ${e.addr}:${e.port}`)
                .join(" · ");
              return `
                <details class="app-port-chip">
                  <summary class="pill pill-type">${escapeHtml(appName)}</summary>
                  <div class="app-port-detail">${escapeHtml(details)}</div>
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

        return `
          <article class="monitor-card">
            <div class="monitor-top">
              <div class="monitor-title">
                <span class="pill ${a.online ? "pill-up" : "pill-down"}">${a.online ? "ONLINE" : "OFFLINE"}</span>
                <strong>${escapeHtml(a.hostname)}</strong>
                <span class="pill pill-type">${escapeHtml(a.arch || "linux")}</span>
                <span class="muted">${escapeHtml(a.os || "")} · v${escapeHtml(a.agent_version || "?")}</span>
              </div>
              <div class="monitor-actions">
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
          </article>
        `;
      })
      .join("");
  }

  $("#agent-list").addEventListener("click", async (e) => {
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

  $("#monitor-list").addEventListener("click", async (e) => {
    const btn = e.target.closest("button[data-action]");
    if (!btn) return;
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

  // Add Monitor modal
  const monitorTypeSelect = $("#monitor-type-select");
  function syncMonitorFields() {
    const t = monitorTypeSelect.value;
    const isHttp = t === "http" || t === "keyword";
    $("#fields-http").classList.toggle("hidden", !isHttp);
    $("#field-keyword").classList.toggle("hidden", t !== "keyword");
    $("#fields-host").classList.toggle("hidden", isHttp);
    $("#field-port").classList.toggle("hidden", t === "dns" || t === "ping");
    $("#fields-dns").classList.toggle("hidden", t !== "dns");
    $("#field-expected").classList.toggle("hidden", t !== "dns" && t !== "telnet");
  }
  monitorTypeSelect.addEventListener("change", syncMonitorFields);

  let editingMonitorId = null;
  let editingMonitorActive = true;

  const cfAuthMode = $("#cf-auth-mode");
  function syncCfAuthFields() {
    $("#fields-cf-auth").classList.toggle("hidden", cfAuthMode.value !== "custom");
  }
  cfAuthMode.addEventListener("change", syncCfAuthFields);

  function populateMonitorDropdowns() {
    const groupSel = $("#monitor-group-select");
    groupSel.innerHTML =
      `<option value="">Ungrouped</option>` +
      state.groups
        .map((g) => `<option value="${g.id}">${escapeHtml(g.name)}</option>`)
        .join("");

    cfAuthMode.innerHTML =
      `<option value="none">None</option>` +
      state.cfProfiles
        .map((p) => `<option value="profile:${p.id}">Profile: ${escapeHtml(p.name)}</option>`)
        .join("") +
      `<option value="custom">Custom Client ID &amp; Secret</option>`;
  }

  function openAddMonitorModal() {
    editingMonitorId = null;
    editingMonitorActive = true;
    populateMonitorDropdowns();
    const form = $("#monitor-form");
    form.reset();
    cfAuthMode.value = "none";
    $("#monitor-modal-title").textContent = "Add Monitor";
    $("#monitor-submit-btn").textContent = "Create Monitor";
    form.elements.cf_access_client_secret.placeholder = "••••••••";
    $("#cf-secret-status").classList.add("hidden");
    $("#monitor-form-error").classList.add("hidden");
    syncMonitorFields();
    syncCfAuthFields();
    $("#dialog-monitor").showModal();
  }

  function openEditMonitorModal(m) {
    editingMonitorId = m.id;
    editingMonitorActive = Boolean(m.active);
    populateMonitorDropdowns();
    const form = $("#monitor-form");
    form.reset();
    $("#monitor-modal-title").textContent = "Edit Monitor";
    $("#monitor-submit-btn").textContent = "Save Changes";
    $("#monitor-form-error").classList.add("hidden");

    form.elements.name.value = m.name || "";
    form.elements.monitor_type.value = m.monitor_type || "http";
    form.elements.group_id.value = m.group_id != null ? String(m.group_id) : "";
    form.elements.url.value = m.url || "";
    form.elements.method.value = m.method || "GET";
    form.elements.accepted_statuscodes.value = m.accepted_statuscodes || "200-299";
    form.elements.keyword.value = m.keyword || "";
    form.elements.hostname.value = m.hostname || "";
    form.elements.port.value = m.port != null ? String(m.port) : "";
    form.elements.dns_record_type.value = m.dns_record_type || "A";
    form.elements.dns_server.value = m.dns_server || "";
    form.elements.expected_value.value = m.expected_value || "";
    form.elements.interval_secs.value = String(m.interval_secs ?? 60);
    form.elements.max_retries.value = String(m.max_retries ?? 0);
    form.elements.timeout_secs.value = String(m.timeout_secs ?? 10);
    form.elements.ignore_tls.checked = Boolean(m.ignore_tls);
    form.elements.upside_down.checked = Boolean(m.upside_down);

    const hasSecret = Boolean(m.has_cf_access_secret);
    if (m.cf_profile_id != null) {
      cfAuthMode.value = `profile:${m.cf_profile_id}`;
    } else if (m.cf_access_client_id) {
      cfAuthMode.value = "custom";
    } else {
      cfAuthMode.value = "none";
    }
    form.elements.cf_access_client_id.value = m.cf_access_client_id || "";
    form.elements.cf_access_client_secret.value = "";
    form.elements.cf_access_client_secret.placeholder = hasSecret
      ? "Leave blank to keep saved secret"
      : "Enter secret";
    $("#cf-secret-status").classList.toggle("hidden", !hasSecret);

    syncMonitorFields();
    syncCfAuthFields();
    $("#dialog-monitor").showModal();
  }

  $("#btn-add-monitor").addEventListener("click", openAddMonitorModal);

  $("#monitor-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const errEl = $("#monitor-form-error");
    errEl.classList.add("hidden");
    const fd = new FormData(e.target);
    const portRaw = fd.get("port");
    const groupRaw = fd.get("group_id");
    const mode = cfAuthMode.value;
    const isCustomCf = mode === "custom";
    const cfProfileId = mode.startsWith("profile:") ? Number(mode.slice(8)) : null;

    const payload = {
      name: fd.get("name"),
      active: editingMonitorId ? editingMonitorActive : true,
      monitor_type: fd.get("monitor_type"),
      group_id: groupRaw ? Number(groupRaw) : null,
      url: fd.get("url") || null,
      hostname: fd.get("hostname") || null,
      port: portRaw ? Number(portRaw) : null,
      method: fd.get("method") || "GET",
      keyword: fd.get("keyword") || null,
      dns_record_type: fd.get("dns_record_type") || "A",
      dns_server: fd.get("dns_server") || null,
      expected_value: fd.get("expected_value") || null,
      accepted_statuscodes: fd.get("accepted_statuscodes") || "200-299",
      interval_secs: Number(fd.get("interval_secs") || 60),
      max_retries: Number(fd.get("max_retries") || 0),
      timeout_secs: Number(fd.get("timeout_secs") || 10),
      ignore_tls: fd.get("ignore_tls") === "on",
      upside_down: fd.get("upside_down") === "on",
      cf_profile_id: cfProfileId,
      cf_access_client_id: isCustomCf ? (fd.get("cf_access_client_id") || null) : null,
      cf_access_client_secret: isCustomCf ? (fd.get("cf_access_client_secret") || null) : null,
      clear_cf_access_auth: !isCustomCf,
    };

    try {
      if (editingMonitorId) {
        await api(`/api/monitors/${editingMonitorId}`, {
          method: "PUT",
          body: JSON.stringify(payload),
        });
      } else {
        await api("/api/monitors", { method: "POST", body: JSON.stringify(payload) });
      }
      $("#dialog-monitor").close();
      await loadDashboard();
    } catch (err) {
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

    const passkeys = await api("/api/auth/passkeys");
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

  // ── Notifications Modal ───────────────────────────────────────────────

  async function refreshNotifications() {
    const list = await api("/api/notifications");
    const el = $("#notif-list");
    if (!list.length) {
      el.innerHTML = `<p class="muted">No notification channels configured.</p>`;
      return;
    }
    el.innerHTML = list
      .map((n) => {
        let url = "";
        try { url = JSON.parse(n.config_json).url || ""; } catch (_) {}
        return `
          <div class="list-item">
            <div>
              <strong>${escapeHtml(n.name)}</strong>
              <div class="muted">${escapeHtml(n.provider_type)} · ${escapeHtml(url)}</div>
            </div>
            <button class="btn danger sm" data-del-notif="${n.id}">Delete</button>
          </div>
        `;
      })
      .join("");
  }

  $("#btn-notifications").addEventListener("click", async () => {
    await refreshNotifications();
    $("#dialog-notifications").showModal();
  });

  $("#notif-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    try {
      await api("/api/notifications", {
        method: "POST",
        body: JSON.stringify({
          name: fd.get("name"),
          provider_type: "webhook",
          config: { url: fd.get("url") },
        }),
      });
      e.target.reset();
      await refreshNotifications();
    } catch (err) {
      alert(err.message);
    }
  });

  $("#notif-list").addEventListener("click", async (e) => {
    const btn = e.target.closest("button[data-del-notif]");
    if (!btn) return;
    await api(`/api/notifications/${btn.dataset.delNotif}`, { method: "DELETE" });
    await refreshNotifications();
  });

  bootstrap().catch((err) => showAuthError(err.message));
})();
