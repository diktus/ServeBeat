pub mod metrics;

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use futures_util::{SinkExt, StreamExt};
use serde::Deserialize;
use serde_json::json;
use tokio::sync::broadcast;
use tower_http::cors::CorsLayer;
use tower_http::trace::TraceLayer;

use crate::db::Database;
use crate::models::{CreateMonitorRequest, CreateNotificationRequest, LiveEvent};
use crate::scheduler::Scheduler;

#[derive(Clone)]
pub struct AppState {
    pub db: Database,
    pub scheduler: Scheduler,
    pub events_tx: broadcast::Sender<LiveEvent>,
}

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/metrics", get(metrics::prometheus_metrics))
        .route("/ws", get(ws_handler))
        .route("/api/monitors", get(list_monitors).post(create_monitor))
        .route(
            "/api/monitors/{id}",
            get(get_monitor).delete(delete_monitor),
        )
        .route("/api/monitors/{id}/pause", post(pause_monitor))
        .route("/api/monitors/{id}/resume", post(resume_monitor))
        .route("/api/monitors/{id}/heartbeats", get(list_heartbeats))
        .route("/api/monitors/{id}/stats", get(monitor_stats))
        .route(
            "/api/notifications",
            get(list_notifications).post(create_notification),
        )
        .route("/api/notifications/{id}", delete(delete_notification))
        .layer(CorsLayer::permissive())
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

async fn health() -> impl IntoResponse {
    Json(json!({ "status": "ok", "service": "servebeat" }))
}

async fn list_monitors(State(state): State<AppState>) -> impl IntoResponse {
    match state.db.list_monitors().await {
        Ok(monitors) => (StatusCode::OK, Json(json!(monitors))).into_response(),
        Err(err) => internal_err(err),
    }
}

async fn get_monitor(
    State(state): State<AppState>,
    Path(id): Path<i64>,
) -> impl IntoResponse {
    match state.db.get_monitor(id).await {
        Ok(Some(monitor)) => (StatusCode::OK, Json(json!(monitor))).into_response(),
        Ok(None) => (StatusCode::NOT_FOUND, Json(json!({ "error": "Monitor not found" }))).into_response(),
        Err(err) => internal_err(err),
    }
}

async fn create_monitor(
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
            (StatusCode::CREATED, Json(json!(monitor))).into_response()
        }
        Err(err) => internal_err(err),
    }
}

async fn pause_monitor(
    State(state): State<AppState>,
    Path(id): Path<i64>,
) -> impl IntoResponse {
    match state.db.set_monitor_active(id, false).await {
        Ok(Some(monitor)) => {
            state.scheduler.stop_monitor(id).await;
            (StatusCode::OK, Json(json!(monitor))).into_response()
        }
        Ok(None) => (StatusCode::NOT_FOUND, Json(json!({ "error": "Monitor not found" }))).into_response(),
        Err(err) => internal_err(err),
    }
}

async fn resume_monitor(
    State(state): State<AppState>,
    Path(id): Path<i64>,
) -> impl IntoResponse {
    match state.db.set_monitor_active(id, true).await {
        Ok(Some(monitor)) => {
            state.scheduler.start_monitor(monitor.clone()).await;
            (StatusCode::OK, Json(json!(monitor))).into_response()
        }
        Ok(None) => (StatusCode::NOT_FOUND, Json(json!({ "error": "Monitor not found" }))).into_response(),
        Err(err) => internal_err(err),
    }
}

async fn delete_monitor(
    State(state): State<AppState>,
    Path(id): Path<i64>,
) -> impl IntoResponse {
    state.scheduler.stop_monitor(id).await;
    match state.db.delete_monitor(id).await {
        Ok(true) => StatusCode::NO_CONTENT.into_response(),
        Ok(false) => (StatusCode::NOT_FOUND, Json(json!({ "error": "Monitor not found" }))).into_response(),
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
    State(state): State<AppState>,
    Path(id): Path<i64>,
) -> impl IntoResponse {
    match state.db.uptime_stats(id).await {
        Ok(stats) => (StatusCode::OK, Json(json!(stats))).into_response(),
        Err(err) => internal_err(err),
    }
}

async fn list_notifications(State(state): State<AppState>) -> impl IntoResponse {
    match state.db.list_notifications().await {
        Ok(list) => (StatusCode::OK, Json(json!(list))).into_response(),
        Err(err) => internal_err(err),
    }
}

async fn create_notification(
    State(state): State<AppState>,
    Json(req): Json<CreateNotificationRequest>,
) -> impl IntoResponse {
    match state.db.create_notification(&req).await {
        Ok(notif) => (StatusCode::CREATED, Json(json!(notif))).into_response(),
        Err(err) => internal_err(err),
    }
}

async fn delete_notification(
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
