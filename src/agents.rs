use axum::extract::{Path, State};
use axum::http::header::AUTHORIZATION;
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::Json;
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::json;
use uuid::Uuid;

use crate::api::AppState;
use crate::auth::AuthUser;
use crate::models::{CreateAgentTokenRequest, LiveEvent};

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

    let version = payload
        .get("agent_version")
        .and_then(|v| v.as_str())
        .unwrap_or(&agent.agent_version);
    let payload_str = serde_json::to_string(&payload).unwrap_or_else(|_| "{}".to_string());

    if let Err(err) = state
        .db
        .update_agent_push(&agent.id, version, &payload_str)
        .await
    {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": err.to_string() })),
        )
            .into_response();
    }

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
                    json!({
                        "id": a.id,
                        "machine_id": a.machine_id,
                        "hostname": a.hostname,
                        "os": a.os,
                        "kernel": a.kernel,
                        "arch": a.arch,
                        "agent_version": a.agent_version,
                        "interval_sec": a.interval_sec,
                        "online": online,
                        "last_seen_at": a.last_seen_at,
                        "latest_payload": latest_payload,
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
