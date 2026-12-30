use std::collections::BTreeMap;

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

    let mut alerts: Vec<AlertMessage> = Vec::new();

    // 1. Track Listening Apps: detect apps that disappeared (DOWN) or recovered (UP)
    let mut current_apps: BTreeMap<String, Vec<String>> = BTreeMap::new();
    if let Some(ports) = payload
        .pointer("/checks/listen_ports")
        .and_then(|v| v.as_array())
    {
        for item in ports {
            let proto = item.get("proto").and_then(|v| v.as_str()).unwrap_or("tcp");
            let addr = item.get("addr").and_then(|v| v.as_str()).unwrap_or("0.0.0.0");
            let port = item.get("port").and_then(|v| v.as_u64()).unwrap_or(0);
            if port == 0 {
                continue;
            }
            let key = item
                .get("app")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string())
                .unwrap_or_else(|| format!("{proto}:{port}"));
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
                    title: format!("[ServeBeat] {} — App '{}' is DOWN", agent.hostname, app_name),
                    body: format!(
                        "Host    : {}\nApp     : {}\nStatus  : DOWN (no longer listening)\nPorts   : {}\nTime    : {}\n",
                        agent.hostname,
                        app_name,
                        info.ports.join(", "),
                        now_str,
                    ),
                    severity: "down".to_string(),
                    extra_json: Some(json!({
                        "host": agent.hostname,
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
                    title: format!("[ServeBeat] {} — App '{}' RECOVERED", agent.hostname, app_name),
                    body: format!(
                        "Host    : {}\nApp     : {}\nStatus  : UP (listening again)\nPorts   : {}\nTime    : {}\n",
                        agent.hostname,
                        app_name,
                        ports_list.join(", "),
                        now_str,
                    ),
                    severity: "up".to_string(),
                    extra_json: Some(json!({
                        "host": agent.hostname,
                        "kind": "listen_app",
                        "app": app_name,
                        "status": "up",
                        "ports": ports_list,
                    })),
                });
            }
            existing.status = "up".to_string();
            existing.ports = ports_list;
            existing.last_seen_at = now_str.clone();
        } else {
            known_apps.insert(
                app_name,
                KnownApp {
                    status: "up".to_string(),
                    ports: ports_list,
                    last_seen_at: now_str.clone(),
                },
            );
        }
    }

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
    let Some(agent) = state.db.get_agent_by_id(&id).await.ok().flatten() else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "Agent not found" })),
        )
            .into_response();
    };

    let mut known_apps: BTreeMap<String, KnownApp> =
        serde_json::from_str(&agent.known_apps_json).unwrap_or_default();
    known_apps.remove(&app);
    let updated = serde_json::to_string(&known_apps).unwrap_or_else(|_| "{}".to_string());

    match state.db.update_agent_known_apps(&id, &updated).await {
        Ok(_) => StatusCode::NO_CONTENT.into_response(),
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
