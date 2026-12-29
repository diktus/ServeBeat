use std::fmt::Write;

use axum::extract::State;
use axum::http::{header, StatusCode};
use axum::response::IntoResponse;

use crate::api::AppState;

pub async fn prometheus_metrics(State(state): State<AppState>) -> impl IntoResponse {
    let monitors = match state.db.list_monitors().await {
        Ok(m) => m,
        Err(err) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
                format!("Failed to load monitors: {err}\n"),
            );
        }
    };

    let mut out = String::new();
    let _ = writeln!(out, "# HELP monitor_status Monitor Status (1 = UP, 0 = DOWN, 2 = PENDING, 3 = MAINTENANCE)");
    let _ = writeln!(out, "# TYPE monitor_status gauge");
    let _ = writeln!(out, "# HELP monitor_response_time Monitor Response Time (ms)");
    let _ = writeln!(out, "# TYPE monitor_response_time gauge");

    for monitor in monitors {
        if let Ok(Some(hb)) = state.db.latest_heartbeat(monitor.id).await {
            let name = escape_label(&monitor.name);
            let mtype = escape_label(&monitor.monitor_type);
            let url = escape_label(monitor.url.as_deref().unwrap_or(""));
            let labels = format!(
                "monitor_id=\"{}\",monitor_name=\"{}\",monitor_type=\"{}\",monitor_url=\"{}\"",
                monitor.id, name, mtype, url
            );

            let _ = writeln!(out, "monitor_status{{{labels}}} {}", hb.status);
            if let Some(ping) = hb.ping_ms {
                let _ = writeln!(out, "monitor_response_time{{{labels}}} {ping}");
            }
        }
    }

    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/plain; version=0.0.4; charset=utf-8")],
        out,
    )
}

fn escape_label(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}
