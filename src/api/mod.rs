pub mod metrics;

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, Query, State};
use axum::http::{header, StatusCode};
use axum::response::{Html, IntoResponse};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use futures_util::{SinkExt, StreamExt};
use serde::Deserialize;
use serde_json::json;
use tokio::sync::broadcast;
use tower_http::cors::CorsLayer;
use tower_http::trace::TraceLayer;

use crate::agents;
use crate::auth::{self, AuthService, AuthUser};
use crate::db::Database;
use crate::models::{
    CreateCfProfileRequest, CreateGroupRequest, CreateMonitorRequest, CreateNotificationRequest,
    LiveEvent,
};
use crate::notifications::{self, AlertMessage};
use crate::reports;
use crate::scheduler::Scheduler;

const VERSION: &str = env!("CARGO_PKG_VERSION");
const INDEX_HTML: &str = include_str!("../../web/index.html");
const STYLE_CSS: &str = include_str!("../../web/style.css");
const APP_JS: &str = include_str!("../../web/app.js");

#[derive(Clone)]
pub struct AppState {
    pub db: Database,
    pub scheduler: Scheduler,
    pub events_tx: broadcast::Sender<LiveEvent>,
    pub auth: AuthService,
}

pub fn router(state: AppState) -> Router {
    Router::new()
        // Embedded single-binary Dashboard UI
        .route("/", get(serve_index))
        .route("/assets/style.css", get(serve_css))
        .route("/assets/app.js", get(serve_js))
        // Health & Prometheus
        .route("/health", get(health))
        .route("/metrics", get(metrics::prometheus_metrics))
        // Auth, MFA (TOTP) & Passkeys (WebAuthn)
        .route("/api/auth/status", get(auth::auth_status))
        .route("/api/auth/setup", post(auth::setup_admin))
        .route("/api/auth/login", post(auth::login))
        .route("/api/auth/mfa/totp", post(auth::verify_mfa_totp))
        .route("/api/auth/logout", post(auth::logout))
        .route("/api/auth/totp/setup", post(auth::totp_setup))
        .route("/api/auth/totp/enable", post(auth::totp_enable))
        .route("/api/auth/totp/disable", post(auth::totp_disable))
        .route("/api/auth/passkeys", get(auth::list_passkeys))
        .route("/api/auth/passkeys/{id}", delete(auth::delete_passkey))
        .route(
            "/api/auth/settings",
            get(auth::get_auth_settings).put(auth::update_auth_settings),
        )
        .route(
            "/api/auth/passkey/register/start",
            post(auth::passkey_register_start),
        )
        .route(
            "/api/auth/passkey/register/finish",
            post(auth::passkey_register_finish),
        )
        .route(
            "/api/auth/passkey/login/start",
            post(auth::passkey_login_start),
        )
        .route(
            "/api/auth/passkey/login/finish",
            post(auth::passkey_login_finish),
        )
        // Agent Push & Registration (Bearer Auth)
        .route("/api/agent/register", post(agents::register_agent))
        .route("/api/agent/push", post(agents::push_agent_metrics))
        .route(
            "/api/agent/update-status",
            post(agents::report_agent_update_status),
        )
        // Protected Monitoring API & WebSocket
        .route("/ws", get(ws_handler))
        .route("/api/agents", get(agents::list_agents))
        .route("/api/agents/{id}", delete(agents::delete_agent))
        .route("/api/agents/{id}/group", put(agents::set_agent_group))
        .route(
            "/api/agents/{id}/update",
            post(agents::trigger_agent_update),
        )
        .route(
            "/api/agents/{id}/apps/{app}",
            delete(agents::forget_agent_app),
        )
        .route(
            "/api/agents/{id}/ignored-apps",
            post(agents::add_ignored_agent_app),
        )
        .route(
            "/api/agents/{id}/ignored-apps/{app}",
            delete(agents::remove_ignored_agent_app),
        )
        .route("/api/reports/summary", get(reports::report_summary))
        .route("/api/reports/export.csv", get(reports::report_export_csv))
        .route(
            "/api/agent-tokens",
            get(agents::list_agent_tokens).post(agents::create_agent_token),
        )
        .route("/api/agent-tokens/{id}", delete(agents::delete_agent_token))
        .route("/api/monitors", get(list_monitors).post(create_monitor))
        .route(
            "/api/monitors/{id}",
            get(get_monitor).put(update_monitor).delete(delete_monitor),
        )
        .route("/api/monitors/{id}/pause", post(pause_monitor))
        .route("/api/monitors/{id}/resume", post(resume_monitor))
        .route("/api/monitors/{id}/reset", post(reset_monitor))
        .route("/api/monitors/{id}/heartbeats", get(list_heartbeats))
        .route("/api/monitors/{id}/stats", get(monitor_stats))
        .route("/api/groups", get(list_groups).post(create_group))
        .route("/api/groups/{id}", delete(delete_group))
        .route(
            "/api/cf-profiles",
            get(list_cf_profiles).post(create_cf_profile),
        )
        .route("/api/cf-profiles/{id}", delete(delete_cf_profile))
        .route(
            "/api/notifications",
            get(list_notifications).post(create_notification),
        )
        .route("/api/notifications/{id}", delete(delete_notification))
        .route("/api/notifications/{id}/test", post(test_notification))
        .layer(CorsLayer::permissive())
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

async fn serve_index() -> impl IntoResponse {
    let html = INDEX_HTML.replace("__VERSION__", VERSION);
    (
        StatusCode::OK,
        [(header::CACHE_CONTROL, "no-store, no-cache, must-revalidate")],
        Html(html),
    )
}

async fn serve_css() -> impl IntoResponse {
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "text/css; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store, no-cache, must-revalidate"),
        ],
        STYLE_CSS,
    )
}

async fn serve_js() -> impl IntoResponse {
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "application/javascript; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store, no-cache, must-revalidate"),
        ],
        APP_JS,
    )
}

async fn health() -> impl IntoResponse {
    Json(json!({ "status": "ok", "service": "servebeat", "version": VERSION }))
}

async fn list_monitors(
    _auth: AuthUser,
    State(state): State<AppState>,
) -> impl IntoResponse {
    match state.db.list_monitors().await {
        Ok(monitors) => {
            let list: Vec<_> = monitors.iter().map(|m| m.to_public_json()).collect();
            (StatusCode::OK, Json(json!(list))).into_response()
        }
        Err(err) => internal_err(err),
    }
}

async fn get_monitor(
    _auth: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<i64>,
) -> impl IntoResponse {
    match state.db.get_monitor(id).await {
        Ok(Some(monitor)) => (StatusCode::OK, Json(monitor.to_public_json())).into_response(),
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "Monitor not found" })),
        )
            .into_response(),
        Err(err) => internal_err(err),
    }
}

async fn create_monitor(
    _auth: AuthUser,
    State(state): State<AppState>,
    Json(req): Json<CreateMonitorRequest>,
) -> impl IntoResponse {
    if req.name.trim().is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "Monitor name is required" })),
        )
            .into_response();
    }

    match state.db.create_monitor(&req).await {
        Ok(monitor) => {
            if monitor.active {
                state.scheduler.start_monitor(monitor.clone()).await;
            }
            (StatusCode::CREATED, Json(monitor.to_public_json())).into_response()
        }
        Err(err) => internal_err(err),
    }
}

async fn update_monitor(
    _auth: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Json(req): Json<CreateMonitorRequest>,
) -> impl IntoResponse {
    if req.name.trim().is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "Monitor name is required" })),
        )
            .into_response();
    }

    match state.db.update_monitor(id, &req).await {
        Ok(Some(monitor)) => {
            if monitor.active {
                state.scheduler.start_monitor(monitor.clone()).await;
            } else {
                state.scheduler.stop_monitor(id).await;
            }
            (StatusCode::OK, Json(monitor.to_public_json())).into_response()
        }
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "Monitor not found" })),
        )
            .into_response(),
        Err(err) => internal_err(err),
    }
}

async fn pause_monitor(
    _auth: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<i64>,
) -> impl IntoResponse {
    match state.db.set_monitor_active(id, false).await {
        Ok(Some(monitor)) => {
            state.scheduler.stop_monitor(id).await;
            (StatusCode::OK, Json(json!(monitor))).into_response()
        }
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "Monitor not found" })),
        )
            .into_response(),
        Err(err) => internal_err(err),
    }
}

async fn resume_monitor(
    _auth: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<i64>,
) -> impl IntoResponse {
    match state.db.set_monitor_active(id, true).await {
        Ok(Some(monitor)) => {
            state.scheduler.start_monitor(monitor.clone()).await;
            (StatusCode::OK, Json(json!(monitor))).into_response()
        }
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "Monitor not found" })),
        )
            .into_response(),
        Err(err) => internal_err(err),
    }
}

async fn reset_monitor(
    _auth: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<i64>,
) -> impl IntoResponse {
    let monitor = match state.db.get_monitor(id).await {
        Ok(Some(m)) => m,
        Ok(None) => {
            return (
                StatusCode::NOT_FOUND,
                Json(json!({ "error": "Monitor not found" })),
            )
                .into_response();
        }
        Err(err) => return internal_err(err),
    };

    match state.db.reset_monitor_heartbeats(id).await {
        Ok(deleted) => {
            if monitor.active {
                state.scheduler.start_monitor(monitor).await;
            }
            (StatusCode::OK, Json(json!({ "ok": true, "deleted_heartbeats": deleted }))).into_response()
        }
        Err(err) => internal_err(err),
    }
}

async fn list_groups(
    _auth: AuthUser,
    State(state): State<AppState>,
) -> impl IntoResponse {
    match state.db.list_groups().await {
        Ok(list) => (StatusCode::OK, Json(json!(list))).into_response(),
        Err(err) => internal_err(err),
    }
}

async fn create_group(
    _auth: AuthUser,
    State(state): State<AppState>,
    Json(req): Json<CreateGroupRequest>,
) -> impl IntoResponse {
    if req.name.trim().is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "Group name is required" })),
        )
            .into_response();
    }
    match state.db.create_group(&req).await {
        Ok(group) => (StatusCode::CREATED, Json(json!(group))).into_response(),
        Err(err) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": err.to_string() })),
        )
            .into_response(),
    }
}

async fn delete_group(
    _auth: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<i64>,
) -> impl IntoResponse {
    match state.db.delete_group(id).await {
        Ok(true) => StatusCode::NO_CONTENT.into_response(),
        Ok(false) => (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "Group not found" })),
        )
            .into_response(),
        Err(err) => internal_err(err),
    }
}

async fn list_cf_profiles(
    _auth: AuthUser,
    State(state): State<AppState>,
) -> impl IntoResponse {
    match state.db.list_cf_profiles().await {
        Ok(list) => (StatusCode::OK, Json(json!(list))).into_response(),
        Err(err) => internal_err(err),
    }
}

async fn create_cf_profile(
    _auth: AuthUser,
    State(state): State<AppState>,
    Json(req): Json<CreateCfProfileRequest>,
) -> impl IntoResponse {
    if req.name.trim().is_empty()
        || req.client_id.trim().is_empty()
        || req.client_secret.trim().is_empty()
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "Name, Client ID, and Client Secret are required" })),
        )
            .into_response();
    }
    match state.db.create_cf_profile(&req).await {
        Ok(profile) => (StatusCode::CREATED, Json(json!(profile))).into_response(),
        Err(err) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": err.to_string() })),
        )
            .into_response(),
    }
}

async fn delete_cf_profile(
    _auth: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<i64>,
) -> impl IntoResponse {
    match state.db.delete_cf_profile(id).await {
        Ok(true) => StatusCode::NO_CONTENT.into_response(),
        Ok(false) => (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "CF Profile not found" })),
        )
            .into_response(),
        Err(err) => internal_err(err),
    }
}

async fn delete_monitor(
    _auth: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<i64>,
) -> impl IntoResponse {
    state.scheduler.stop_monitor(id).await;
    match state.db.delete_monitor(id).await {
        Ok(true) => StatusCode::NO_CONTENT.into_response(),
        Ok(false) => (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "Monitor not found" })),
        )
            .into_response(),
        Err(err) => internal_err(err),
    }
}

#[derive(Deserialize)]
struct HeartbeatQuery {
    #[serde(default = "default_limit")]
    limit: i64,
}

fn default_limit() -> i64 {
    50
}

async fn list_heartbeats(
    _auth: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Query(q): Query<HeartbeatQuery>,
) -> impl IntoResponse {
    match state.db.list_heartbeats(id, q.limit).await {
        Ok(hbs) => (StatusCode::OK, Json(json!(hbs))).into_response(),
        Err(err) => internal_err(err),
    }
}

async fn monitor_stats(
    _auth: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<i64>,
) -> impl IntoResponse {
    match state.db.uptime_stats(id).await {
        Ok(stats) => (StatusCode::OK, Json(json!(stats))).into_response(),
        Err(err) => internal_err(err),
    }
}

async fn list_notifications(
    _auth: AuthUser,
    State(state): State<AppState>,
) -> impl IntoResponse {
    match state.db.list_notifications().await {
        Ok(list) => {
            // Mask SMTP password before returning to browser
            let safe: Vec<serde_json::Value> = list
                .into_iter()
                .map(|n| {
                    let mut cfg: serde_json::Value =
                        serde_json::from_str(&n.config_json).unwrap_or(json!({}));
                    if let Some(obj) = cfg.as_object_mut() {
                        if obj.contains_key("password") {
                            obj.insert("password".to_string(), json!("********"));
                        }
                    }
                    json!({
                        "id": n.id,
                        "name": n.name,
                        "provider_type": n.provider_type,
                        "config": cfg,
                        "config_json": cfg.to_string(),
                        "active": n.active,
                        "is_default": n.is_default,
                        "created_at": n.created_at,
                    })
                })
                .collect();
            (StatusCode::OK, Json(json!(safe))).into_response()
        }
        Err(err) => internal_err(err),
    }
}

async fn create_notification(
    _auth: AuthUser,
    State(state): State<AppState>,
    Json(req): Json<CreateNotificationRequest>,
) -> impl IntoResponse {
    match state.db.create_notification(&req).await {
        Ok(notif) => (StatusCode::CREATED, Json(json!(notif))).into_response(),
        Err(err) => internal_err(err),
    }
}

async fn test_notification(
    _auth: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<i64>,
) -> impl IntoResponse {
    let notif = match state.db.get_notification(id).await {
        Ok(Some(n)) => n,
        Ok(None) => {
            return (
                StatusCode::NOT_FOUND,
                Json(json!({ "error": "Notification not found" })),
            )
                .into_response();
        }
        Err(err) => return internal_err(err),
    };

    let alert = AlertMessage {
        title: "[ServeBeat] Test Notification".to_string(),
        body: "This is a test alert from ServeBeat.\nYour notification channel is configured correctly!\n".to_string(),
        severity: "info".to_string(),
        extra_json: Some(json!({ "test": true })),
    };

    match notifications::dispatch_one(&notif, &alert).await {
        Ok(()) => (StatusCode::OK, Json(json!({ "ok": true }))).into_response(),
        Err(err) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({ "error": err.to_string() })),
        )
            .into_response(),
    }
}

async fn delete_notification(
    _auth: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<i64>,
) -> impl IntoResponse {
    match state.db.delete_notification(id).await {
        Ok(true) => StatusCode::NO_CONTENT.into_response(),
        Ok(false) => (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "Notification not found" })),
        )
            .into_response(),
        Err(err) => internal_err(err),
    }
}

async fn ws_handler(
    _auth: AuthUser,
    ws: WebSocketUpgrade,
    State(state): State<AppState>,
) -> impl IntoResponse {
    ws.on_upgrade(move |socket| handle_socket(socket, state.events_tx.subscribe()))
}

async fn handle_socket(socket: WebSocket, mut rx: broadcast::Receiver<LiveEvent>) {
    let (mut sender, mut receiver) = socket.split();

    let send_task = tokio::spawn(async move {
        while let Ok(event) = rx.recv().await {
            if let Ok(text) = serde_json::to_string(&event) {
                if sender.send(Message::Text(text.into())).await.is_err() {
                    break;
                }
            }
        }
    });

    while let Some(Ok(msg)) = receiver.next().await {
        if matches!(msg, Message::Close(_)) {
            break;
        }
    }

    send_task.abort();
}

fn internal_err(err: anyhow::Error) -> axum::response::Response {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(json!({ "error": err.to_string() })),
    )
        .into_response()
}
