use std::collections::{BTreeMap, BTreeSet};

use axum::extract::{Path, State};
use axum::http::header::AUTHORIZATION;
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::Json;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

use crate::api::AppState;
use crate::auth::AuthUser;
use crate::models::{CreateAgentTokenRequest, LiveEvent};
use crate::notifications::{self, AlertMessage};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KnownApp {
    pub status: String, // "up" | "down"
    pub ports: Vec<String>,
    pub last_seen_at: String,
}

/// Matches glob patterns supporting `*` (any sequence) and `?` (single char).
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_idx, mut match_idx) = (None, 0usize);

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_idx = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if let Some(si) = star_idx {
            pi = si + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }

    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

pub fn is_app_ignored(ignored_apps: &BTreeSet<String>, key: &str) -> bool {
    ignored_apps.iter().any(|pat| glob_match(pat, key))
}

fn port_entry_matches_ignored(ignored_apps: &BTreeSet<String>, entry: &str) -> bool {
    // entry format: "{proto} {addr}:{port}"
    if let Some((proto, addr_port)) = entry.split_once(' ') {
        if let Some((_, port)) = addr_port.rsplit_once(':') {
            return is_app_ignored(ignored_apps, &format!("{proto}:{port}"));
        }
    }
    false
}

pub fn is_known_app_ignored(
    ignored_apps: &BTreeSet<String>,
    app_name: &str,
    info: &KnownApp,
) -> bool {
    if is_app_ignored(ignored_apps, app_name) {
        return true;
    }
    !info.ports.is_empty()
        && info
            .ports
            .iter()
            .all(|entry| port_entry_matches_ignored(ignored_apps, entry))
}

fn reconcile_listen_apps(
    hostname: &str,
    now_str: &str,
    listen_ports: Option<&[serde_json::Value]>,
    known_apps: &mut BTreeMap<String, KnownApp>,
    ignored_apps: &BTreeSet<String>,
    alerts: &mut Vec<AlertMessage>,
) {
    // Drop any already-tracked apps that match the exclusion list without alerting.
    if !ignored_apps.is_empty() {
        known_apps.retain(|app_name, info| !is_known_app_ignored(ignored_apps, app_name, info));
    }

    let mut current_apps: BTreeMap<String, Vec<String>> = BTreeMap::new();
    if let Some(ports) = listen_ports {
        for item in ports {
            let proto = item.get("proto").and_then(|v| v.as_str()).unwrap_or("tcp");
            let addr = item.get("addr").and_then(|v| v.as_str()).unwrap_or("0.0.0.0");
            let port = item.get("port").and_then(|v| v.as_u64()).unwrap_or(0);
            if port == 0 {
                continue;
            }
            let proto_port = format!("{proto}:{port}");
            let key = item
                .get("app")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string())
                .unwrap_or_else(|| proto_port.clone());
            if !ignored_apps.is_empty()
                && (is_app_ignored(ignored_apps, &key)
                    || is_app_ignored(ignored_apps, &proto_port))
            {
                continue;
            }
            current_apps
                .entry(key)
                .or_default()
                .push(format!("{proto} {addr}:{port}"));
        }
    }

    // Mark previously known apps missing from current push as DOWN
    for (app_name, info) in known_apps.iter_mut() {
        if !current_apps.contains_key(app_name) {
            if info.status != "down" {
                info.status = "down".to_string();
                alerts.push(AlertMessage {
                    title: format!("[ServeBeat] {} — App '{}' is DOWN", hostname, app_name),
                    body: format!(
                        "Host    : {}\nApp     : {}\nStatus  : DOWN (no longer listening)\nPorts   : {}\nTime    : {}\n",
                        hostname,
                        app_name,
                        info.ports.join(", "),
                        now_str,
                    ),
                    severity: "down".to_string(),
                    extra_json: Some(json!({
                        "host": hostname,
                        "kind": "listen_app",
                        "app": app_name,
                        "status": "down",
                        "ports": info.ports,
                    })),
                });
            }
        }
    }

    // Update or insert currently listening apps
    for (app_name, ports_list) in current_apps {
        if let Some(existing) = known_apps.get_mut(&app_name) {
            if existing.status == "down" {
                alerts.push(AlertMessage {
                    title: format!("[ServeBeat] {} — App '{}' RECOVERED", hostname, app_name),
                    body: format!(
                        "Host    : {}\nApp     : {}\nStatus  : UP (listening again)\nPorts   : {}\nTime    : {}\n",
                        hostname,
                        app_name,
                        ports_list.join(", "),
                        now_str,
                    ),
                    severity: "up".to_string(),
                    extra_json: Some(json!({
                        "host": hostname,
                        "kind": "listen_app",
                        "app": app_name,
                        "status": "up",
                        "ports": ports_list,
                    })),
                });
            }
            existing.status = "up".to_string();
            existing.ports = ports_list;
            existing.last_seen_at = now_str.to_string();
        } else {
            known_apps.insert(
                app_name,
                KnownApp {
                    status: "up".to_string(),
                    ports: ports_list,
                    last_seen_at: now_str.to_string(),
                },
            );
        }
    }
}

fn extract_bearer(headers: &HeaderMap) -> Option<String> {
    let raw = headers.get(AUTHORIZATION)?.to_str().ok()?;
    let token = raw.strip_prefix("Bearer ")?.trim();
    if token.is_empty() {
        None
    } else {
        Some(token.to_string())
    }
}

// ── Agent-Facing Endpoints (Bearer Auth) ──────────────────────────────────

#[derive(Debug, Deserialize)]
pub struct AgentRegisterRequest {
    pub machine_id: String,
    pub hostname: String,
    #[serde(default)]
    pub os: String,
    #[serde(default)]
    pub kernel: String,
    #[serde(default)]
    pub arch: String,
    #[serde(default)]
    pub agent_version: String,
}

pub async fn register_agent(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<AgentRegisterRequest>,
) -> impl IntoResponse {
    let Some(enroll_token) = extract_bearer(&headers) else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "Missing Authorization: Bearer <enroll_token>" })),
        )
            .into_response();
    };

    let valid = state
        .db
        .verify_agent_enroll_token(&enroll_token)
        .await
        .unwrap_or(false);
    if !valid {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "Invalid enrollment token" })),
        )
            .into_response();
    }

    if req.machine_id.trim().is_empty() || req.hostname.trim().is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "machine_id and hostname are required" })),
        )
            .into_response();
    }

    let agent_id = format!("host_{}", Uuid::new_v4().simple());
    let agent_token = format!("sb_agt_{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());

    match state
        .db
        .upsert_agent(
            &agent_id,
            req.machine_id.trim(),
            req.hostname.trim(),
            &req.os,
            &req.kernel,
            &req.arch,
            &req.agent_version,
            &agent_token,
            30,
        )
        .await
    {
        Ok(agent) => (
            StatusCode::CREATED,
            Json(json!({
                "agent_id": agent.id,
                "agent_token": agent.token,
                "interval_sec": agent.interval_sec,
            })),
        )
            .into_response(),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": err.to_string() })),
        )
            .into_response(),
    }
}

pub async fn push_agent_metrics(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<serde_json::Value>,
) -> impl IntoResponse {
    let Some(token) = extract_bearer(&headers) else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "Missing Authorization: Bearer <agent_token>" })),
        )
            .into_response();
    };

    let Some(agent) = state.db.get_agent_by_token(&token).await.ok().flatten() else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "Invalid or revoked agent token" })),
        )
            .into_response();
    };

    let now_str = Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();
    let prev_payload: Option<serde_json::Value> = agent
        .last_payload_json
        .as_deref()
        .and_then(|s| serde_json::from_str(s).ok());
    let mut known_apps: BTreeMap<String, KnownApp> =
        serde_json::from_str(&agent.known_apps_json).unwrap_or_default();
    let ignored_apps: BTreeSet<String> =
        serde_json::from_str(&agent.ignored_apps_json).unwrap_or_default();

    let mut alerts: Vec<AlertMessage> = Vec::new();

    // 1. Track Listening Apps: detect apps that disappeared (DOWN) or recovered (UP)
    //    while skipping permanently excluded apps/patterns (on-demand / dynamic-port).
    let listen_ports = payload
        .pointer("/checks/listen_ports")
        .and_then(|v| v.as_array())
        .map(Vec::as_slice);
    reconcile_listen_apps(
        &agent.hostname,
        &now_str,
        listen_ports,
        &mut known_apps,
        &ignored_apps,
        &mut alerts,
    );

    // 2. Detect Systemd Service transitions (active -> non-active, and recovery)
    if let (Some(prev_svcs), Some(curr_svcs)) = (
        prev_payload
            .as_ref()
            .and_then(|p| p.pointer("/checks/services"))
            .and_then(|v| v.as_object()),
        payload
            .pointer("/checks/services")
            .and_then(|v| v.as_object()),
    ) {
        for (svc, curr_val) in curr_svcs {
            let curr = curr_val.as_str().unwrap_or("unknown");
            if let Some(prev) = prev_svcs.get(svc).and_then(|v| v.as_str()) {
                if prev == "active" && curr != "active" {
                    alerts.push(AlertMessage {
                        title: format!("[ServeBeat] {} — Service '{}' is DOWN ({})", agent.hostname, svc, curr),
                        body: format!(
                            "Host    : {}\nService : {}\nStatus  : {} (was active)\nTime    : {}\n",
                            agent.hostname, svc, curr, now_str,
                        ),
                        severity: "down".to_string(),
                        extra_json: Some(json!({
                            "host": agent.hostname,
                            "kind": "systemd_service",
                            "service": svc,
                            "status": curr,
                        })),
                    });
                } else if prev != "active" && curr == "active" {
                    alerts.push(AlertMessage {
                        title: format!("[ServeBeat] {} — Service '{}' RECOVERED", agent.hostname, svc),
                        body: format!(
                            "Host    : {}\nService : {}\nStatus  : active (was {})\nTime    : {}\n",
                            agent.hostname, svc, prev, now_str,
                        ),
                        severity: "up".to_string(),
                        extra_json: Some(json!({
                            "host": agent.hostname,
                            "kind": "systemd_service",
                            "service": svc,
                            "status": curr,
                        })),
                    });
                }
            }
        }
    }

    // 3. Detect VPN Interface transitions (up -> down, and recovery)
    if let (Some(prev_ifs), Some(curr_ifs)) = (
        prev_payload
            .as_ref()
            .and_then(|p| p.pointer("/checks/interfaces"))
            .and_then(|v| v.as_object()),
        payload
            .pointer("/checks/interfaces")
            .and_then(|v| v.as_object()),
    ) {
        for (iface, curr_val) in curr_ifs {
            let curr = curr_val.as_str().unwrap_or("down");
            if let Some(prev) = prev_ifs.get(iface).and_then(|v| v.as_str()) {
                if prev == "up" && curr != "up" {
                    alerts.push(AlertMessage {
                        title: format!("[ServeBeat] {} — Interface '{}' is DOWN", agent.hostname, iface),
                        body: format!(
                            "Host      : {}\nInterface : {}\nStatus    : {}\nTime      : {}\n",
                            agent.hostname, iface, curr, now_str,
                        ),
                        severity: "down".to_string(),
                        extra_json: Some(json!({
                            "host": agent.hostname,
                            "kind": "interface",
                            "interface": iface,
                            "status": curr,
                        })),
                    });
                } else if prev != "up" && curr == "up" {
                    alerts.push(AlertMessage {
                        title: format!("[ServeBeat] {} — Interface '{}' RECOVERED", agent.hostname, iface),
                        body: format!(
                            "Host      : {}\nInterface : {}\nStatus    : up\nTime      : {}\n",
                            agent.hostname, iface, now_str,
                        ),
                        severity: "up".to_string(),
                        extra_json: Some(json!({
                            "host": agent.hostname,
                            "kind": "interface",
                            "interface": iface,
                            "status": curr,
                        })),
                    });
                }
            }
        }
    }

    let version = payload
        .get("agent_version")
        .and_then(|v| v.as_str())
        .unwrap_or(&agent.agent_version);
    let hostname = payload
        .get("hostname")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&agent.hostname);
    let payload_str = serde_json::to_string(&payload).unwrap_or_else(|_| "{}".to_string());
    let known_apps_str = serde_json::to_string(&known_apps).unwrap_or_else(|_| "{}".to_string());

    if let Err(err) = state
        .db
        .update_agent_push(&agent.id, hostname, version, &payload_str, &known_apps_str)
        .await
    {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": err.to_string() })),
        )
            .into_response();
    }

    if !alerts.is_empty() {
        let db = state.db.clone();
        tokio::spawn(async move {
            for alert in alerts {
                notifications::dispatch_alert(&db, &alert).await;
            }
        });
    }

    // If agent was updating and just pushed a new version, mark updated!
    if agent.update_status.as_deref() == Some("updating") && version != agent.agent_version {
        let _ = state
            .db
            .mark_agent_update_status(&agent.id, "updated", true)
            .await;
    }

    // Check if there is a queued remote self-update command for this agent
    let command = if let Some(target_ver) = agent
        .pending_update_version
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let _ = state
            .db
            .mark_agent_update_status(&agent.id, "updating", true)
            .await;
        Some(json!({
            "action": "self_update",
            "target_version": target_ver,
        }))
    } else {
        None
    };

    let _ = state.events_tx.send(LiveEvent::AgentUpdate(json!({
        "agent_id": agent.id,
        "hostname": agent.hostname,
    })));

    if let Some(cmd) = command {
        (StatusCode::OK, Json(json!({ "ok": true, "command": cmd }))).into_response()
    } else {
        (StatusCode::OK, Json(json!({ "ok": true }))).into_response()
    }
}

#[derive(Deserialize)]
pub struct AgentUpdateStatusRequest {
    pub status: String,
}

pub async fn report_agent_update_status(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<AgentUpdateStatusRequest>,
) -> impl IntoResponse {
    let Some(token) = extract_bearer(&headers) else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "Missing Authorization: Bearer <agent_token>" })),
        )
            .into_response();
    };
    let Some(agent) = state.db.get_agent_by_token(&token).await.ok().flatten() else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "Invalid or revoked agent token" })),
        )
            .into_response();
    };
    let _ = state
        .db
        .mark_agent_update_status(&agent.id, req.status.trim(), true)
        .await;
    let _ = state.events_tx.send(LiveEvent::AgentUpdate(json!({
        "agent_id": agent.id,
        "hostname": agent.hostname,
    })));
    (StatusCode::OK, Json(json!({ "ok": true }))).into_response()
}

// ── Dashboard-Facing Endpoints (AuthUser) ─────────────────────────────────

pub async fn list_agents(
    _auth: AuthUser,
    State(state): State<AppState>,
) -> impl IntoResponse {
    match state.db.list_agents().await {
        Ok(agents) => {
            let now = Utc::now();
            let list: Vec<serde_json::Value> = agents
                .into_iter()
                .map(|a| {
                    let online = a
                        .last_seen_at
                        .as_deref()
                        .and_then(|ts| DateTime::parse_from_rfc3339(ts).ok())
                        .map(|dt| {
                            let age = (now - dt.with_timezone(&Utc)).num_seconds();
                            age <= (a.interval_sec * 3).max(90)
                        })
                        .unwrap_or(false);
                    let latest_payload: Option<serde_json::Value> = a
                        .last_payload_json
                        .as_deref()
                        .and_then(|s| serde_json::from_str(s).ok());
                    let known_apps: BTreeMap<String, KnownApp> =
                        serde_json::from_str(&a.known_apps_json).unwrap_or_default();
                    let ignored_apps: BTreeSet<String> =
                        serde_json::from_str(&a.ignored_apps_json).unwrap_or_default();
                    json!({
                        "id": a.id,
                        "machine_id": a.machine_id,
                        "hostname": a.hostname,
                        "os": a.os,
                        "kernel": a.kernel,
                        "arch": a.arch,
                        "agent_version": a.agent_version,
                        "interval_sec": a.interval_sec,
                        "group_id": a.group_id,
                        "online": online,
                        "last_seen_at": a.last_seen_at,
                        "latest_payload": latest_payload,
                        "known_apps": known_apps,
                        "ignored_apps": ignored_apps,
                        "pending_update_version": a.pending_update_version,
                        "update_status": a.update_status,
                        "update_updated_at": a.update_updated_at,
                        "created_at": a.created_at,
                    })
                })
                .collect();
            (StatusCode::OK, Json(json!(list))).into_response()
        }
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": err.to_string() })),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
pub struct SetAgentGroupRequest {
    pub group_id: Option<i64>,
}

pub async fn set_agent_group(
    _auth: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(req): Json<SetAgentGroupRequest>,
) -> impl IntoResponse {
    match state.db.set_agent_group(&id, req.group_id).await {
        Ok(true) => (StatusCode::OK, Json(json!({ "ok": true }))).into_response(),
        Ok(false) => (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "Agent not found" })),
        )
            .into_response(),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": err.to_string() })),
        )
            .into_response(),
    }
}

pub async fn forget_agent_app(
    _auth: AuthUser,
    State(state): State<AppState>,
    Path((id, app)): Path<(String, String)>,
) -> impl IntoResponse {
    let app = app.trim().to_string();
    if app.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "App name is required" })),
        )
            .into_response();
    }

    let Some(agent) = state.db.get_agent_by_id(&id).await.ok().flatten() else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "Agent not found" })),
        )
            .into_response();
    };

    let mut ignored_apps: BTreeSet<String> =
        serde_json::from_str(&agent.ignored_apps_json).unwrap_or_default();
    ignored_apps.insert(app.clone());

    let mut known_apps: BTreeMap<String, KnownApp> =
        serde_json::from_str(&agent.known_apps_json).unwrap_or_default();
    known_apps.remove(&app);
    known_apps.retain(|app_name, info| !is_known_app_ignored(&ignored_apps, app_name, info));

    let ignored_str = serde_json::to_string(&ignored_apps).unwrap_or_else(|_| "[]".to_string());
    let known_str = serde_json::to_string(&known_apps).unwrap_or_else(|_| "{}".to_string());

    match state
        .db
        .update_agent_ignored_and_known_apps(&id, &ignored_str, &known_str)
        .await
    {
        Ok(_) => {
            let _ = state.events_tx.send(LiveEvent::AgentUpdate(json!({
                "agent_id": agent.id,
                "hostname": agent.hostname,
            })));
            StatusCode::NO_CONTENT.into_response()
        }
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": err.to_string() })),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
pub struct IgnoredAppRequest {
    pub app: String,
}

pub async fn add_ignored_agent_app(
    _auth: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(req): Json<IgnoredAppRequest>,
) -> impl IntoResponse {
    let app = req.app.trim().to_string();
    if app.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "App name or pattern is required" })),
        )
            .into_response();
    }

    let Some(agent) = state.db.get_agent_by_id(&id).await.ok().flatten() else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "Agent not found" })),
        )
            .into_response();
    };

    let mut ignored_apps: BTreeSet<String> =
        serde_json::from_str(&agent.ignored_apps_json).unwrap_or_default();
    ignored_apps.insert(app);

    let mut known_apps: BTreeMap<String, KnownApp> =
        serde_json::from_str(&agent.known_apps_json).unwrap_or_default();
    known_apps.retain(|app_name, info| !is_known_app_ignored(&ignored_apps, app_name, info));

    let ignored_str = serde_json::to_string(&ignored_apps).unwrap_or_else(|_| "[]".to_string());
    let known_str = serde_json::to_string(&known_apps).unwrap_or_else(|_| "{}".to_string());

    match state
        .db
        .update_agent_ignored_and_known_apps(&id, &ignored_str, &known_str)
        .await
    {
        Ok(_) => {
            let _ = state.events_tx.send(LiveEvent::AgentUpdate(json!({
                "agent_id": agent.id,
                "hostname": agent.hostname,
            })));
            (
                StatusCode::OK,
                Json(json!({ "ok": true, "ignored_apps": ignored_apps })),
            )
                .into_response()
        }
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": err.to_string() })),
        )
            .into_response(),
    }
}

pub async fn remove_ignored_agent_app(
    _auth: AuthUser,
    State(state): State<AppState>,
    Path((id, app)): Path<(String, String)>,
) -> impl IntoResponse {
    let app = app.trim().to_string();
    let Some(agent) = state.db.get_agent_by_id(&id).await.ok().flatten() else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "Agent not found" })),
        )
            .into_response();
    };

    let mut ignored_apps: BTreeSet<String> =
        serde_json::from_str(&agent.ignored_apps_json).unwrap_or_default();
    ignored_apps.remove(&app);

    let ignored_str = serde_json::to_string(&ignored_apps).unwrap_or_else(|_| "[]".to_string());
    match state
        .db
        .update_agent_ignored_and_known_apps(&id, &ignored_str, &agent.known_apps_json)
        .await
    {
        Ok(_) => {
            let _ = state.events_tx.send(LiveEvent::AgentUpdate(json!({
                "agent_id": agent.id,
                "hostname": agent.hostname,
            })));
            StatusCode::NO_CONTENT.into_response()
        }
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": err.to_string() })),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
pub struct TriggerAgentUpdateRequest {
    #[serde(default = "default_latest")]
    pub version: String,
}

fn default_latest() -> String {
    "latest".to_string()
}

pub async fn trigger_agent_update(
    _auth: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(req): Json<TriggerAgentUpdateRequest>,
) -> impl IntoResponse {
    let ver = req.version.trim();
    let target = if ver.is_empty() { "latest" } else { ver };
    match state.db.queue_agent_update(&id, target).await {
        Ok(true) => (
            StatusCode::OK,
            Json(json!({ "ok": true, "target_version": target, "status": "queued" })),
        )
            .into_response(),
        Ok(false) => (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "Agent not found" })),
        )
            .into_response(),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": err.to_string() })),
        )
            .into_response(),
    }
}

pub async fn delete_agent(
    _auth: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    match state.db.delete_agent(&id).await {
        Ok(true) => StatusCode::NO_CONTENT.into_response(),
        Ok(false) => (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "Agent not found" })),
        )
            .into_response(),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": err.to_string() })),
        )
            .into_response(),
    }
}

pub async fn list_agent_tokens(
    _auth: AuthUser,
    State(state): State<AppState>,
) -> impl IntoResponse {
    match state.db.list_agent_enroll_tokens().await {
        Ok(tokens) => (StatusCode::OK, Json(json!(tokens))).into_response(),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": err.to_string() })),
        )
            .into_response(),
    }
}

pub async fn create_agent_token(
    _auth: AuthUser,
    State(state): State<AppState>,
    Json(req): Json<CreateAgentTokenRequest>,
) -> impl IntoResponse {
    let name = req.name.trim();
    if name.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "Token name is required" })),
        )
            .into_response();
    }
    let token = format!("sb_enroll_{}", Uuid::new_v4().simple());
    match state.db.create_agent_enroll_token(name, &token).await {
        Ok(rec) => (StatusCode::CREATED, Json(json!(rec))).into_response(),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": err.to_string() })),
        )
            .into_response(),
    }
}

pub async fn delete_agent_token(
    _auth: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<i64>,
) -> impl IntoResponse {
    match state.db.delete_agent_enroll_token(id).await {
        Ok(true) => StatusCode::NO_CONTENT.into_response(),
        Ok(false) => (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "Token not found" })),
        )
            .into_response(),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": err.to_string() })),
        )
            .into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn port(proto: &str, addr: &str, port: u64, app: Option<&str>) -> serde_json::Value {
        match app {
            Some(a) => json!({ "proto": proto, "addr": addr, "port": port, "app": a }),
            None => json!({ "proto": proto, "addr": addr, "port": port }),
        }
    }

    #[test]
    fn glob_match_supports_exact_and_wildcards() {
        assert!(glob_match("rpc.statd", "rpc.statd"));
        assert!(!glob_match("rpc.statd", "rpc.mountd"));
        assert!(glob_match("tcp:49*", "tcp:49152"));
        assert!(!glob_match("tcp:49*", "tcp:8080"));
        assert!(glob_match("udp:*", "udp:5353"));
        assert!(glob_match("worker-?", "worker-1"));
        assert!(!glob_match("worker-?", "worker-12"));
    }

    #[test]
    fn ignored_app_never_reenters_or_alerts_down_on_dynamic_ports() {
        let mut known_apps = BTreeMap::new();
        let ignored_apps: BTreeSet<String> = ["ondemand-svc".to_string()].into_iter().collect();
        let mut alerts = Vec::new();

        // Service listens on dynamic port 41000 while excluded
        let ports_up_1 = vec![
            port("tcp", "0.0.0.0", 22, Some("sshd")),
            port("tcp", "127.0.0.1", 41000, Some("ondemand-svc")),
        ];
        reconcile_listen_apps(
            "srv-1",
            "2026-01-01T00:00:00Z",
            Some(&ports_up_1),
            &mut known_apps,
            &ignored_apps,
            &mut alerts,
        );
        assert!(known_apps.contains_key("sshd"));
        assert!(!known_apps.contains_key("ondemand-svc"));
        assert!(alerts.is_empty());

        // Service stops listening -> no DOWN alert
        let ports_idle = vec![port("tcp", "0.0.0.0", 22, Some("sshd"))];
        reconcile_listen_apps(
            "srv-1",
            "2026-01-01T00:00:30Z",
            Some(&ports_idle),
            &mut known_apps,
            &ignored_apps,
            &mut alerts,
        );
        assert!(!known_apps.contains_key("ondemand-svc"));
        assert!(alerts.is_empty());

        // Service wakes up on a different dynamic port 52345 -> still excluded
        let ports_up_2 = vec![
            port("tcp", "0.0.0.0", 22, Some("sshd")),
            port("tcp", "127.0.0.1", 52345, Some("ondemand-svc")),
        ];
        reconcile_listen_apps(
            "srv-1",
            "2026-01-01T00:01:00Z",
            Some(&ports_up_2),
            &mut known_apps,
            &ignored_apps,
            &mut alerts,
        );
        assert!(!known_apps.contains_key("ondemand-svc"));
        assert!(alerts.is_empty());
    }

    #[test]
    fn ignored_pattern_drops_existing_known_app_without_down_or_recovery_alert() {
        let mut known_apps = BTreeMap::new();
        known_apps.insert(
            "ephemeral".to_string(),
            KnownApp {
                status: "up".to_string(),
                ports: vec!["tcp 127.0.0.1:49152".to_string()],
                last_seen_at: "2026-01-01T00:00:00Z".to_string(),
            },
        );
        known_apps.insert(
            "stale-down".to_string(),
            KnownApp {
                status: "down".to_string(),
                ports: vec!["udp 0.0.0.0:5353".to_string()],
                last_seen_at: "2026-01-01T00:00:00Z".to_string(),
            },
        );
        known_apps.insert(
            "nginx".to_string(),
            KnownApp {
                status: "up".to_string(),
                ports: vec!["tcp 0.0.0.0:80".to_string()],
                last_seen_at: "2026-01-01T00:00:00Z".to_string(),
            },
        );

        let ignored_apps: BTreeSet<String> = ["tcp:49*".to_string(), "udp:*".to_string()]
            .into_iter()
            .collect();
        let mut alerts = Vec::new();

        // nginx disappears -> MUST still alert DOWN; excluded apps MUST NOT alert
        let ports = vec![
            port("tcp", "127.0.0.1", 49999, Some("ephemeral")),
            port("udp", "0.0.0.0", 5353, Some("stale-down")),
        ];
        reconcile_listen_apps(
            "srv-1",
            "2026-01-01T00:01:00Z",
            Some(&ports),
            &mut known_apps,
            &ignored_apps,
            &mut alerts,
        );

        assert!(!known_apps.contains_key("ephemeral"));
        assert!(!known_apps.contains_key("stale-down"));
        assert_eq!(known_apps.get("nginx").unwrap().status, "down");
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].severity, "down");
        assert!(alerts[0].title.contains("nginx"));
    }

    #[test]
    fn non_excluded_app_still_alerts_down_and_recovered() {
        let mut known_apps = BTreeMap::new();
        let ignored_apps = BTreeSet::new();
        let mut alerts = Vec::new();

        reconcile_listen_apps(
            "srv-1",
            "2026-01-01T00:00:00Z",
            Some(&[port("tcp", "0.0.0.0", 5432, Some("postgres"))]),
            &mut known_apps,
            &ignored_apps,
            &mut alerts,
        );
        assert!(alerts.is_empty());

        reconcile_listen_apps(
            "srv-1",
            "2026-01-01T00:00:30Z",
            Some(&[]),
            &mut known_apps,
            &ignored_apps,
            &mut alerts,
        );
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].severity, "down");

        reconcile_listen_apps(
            "srv-1",
            "2026-01-01T00:01:00Z",
            Some(&[port("tcp", "0.0.0.0", 5432, Some("postgres"))]),
            &mut known_apps,
            &ignored_apps,
            &mut alerts,
        );
        assert_eq!(alerts.len(), 2);
        assert_eq!(alerts[1].severity, "up");
    }
}
