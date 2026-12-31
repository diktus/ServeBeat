use std::collections::{BTreeSet, HashMap};
use std::fmt::Write;

use axum::extract::{Query, State};
use axum::http::{header, StatusCode};
use axum::response::IntoResponse;
use axum::Json;
use chrono::{DateTime, Duration, Utc};
use serde::Deserialize;
use serde_json::json;

use crate::api::AppState;
use crate::auth::AuthUser;

#[derive(Deserialize)]
pub struct ReportQuery {
    #[serde(default = "default_hours")]
    pub hours: i64,
}

fn default_hours() -> i64 {
    24
}

pub async fn report_summary(
    _auth: AuthUser,
    State(state): State<AppState>,
    Query(q): Query<ReportQuery>,
) -> impl IntoResponse {
    let hours = q.hours.clamp(1, 24 * 90);
    let since = (Utc::now() - Duration::hours(hours))
        .format("%Y-%m-%dT%H:%M:%SZ")
        .to_string();

    let monitors = match state.db.list_monitors().await {
        Ok(m) => m,
        Err(err) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": err.to_string() })),
            )
                .into_response();
        }
    };

    let groups = state.db.list_groups().await.unwrap_or_default();
    let group_names: HashMap<i64, String> = groups.into_iter().map(|g| (g.id, g.name)).collect();

    let mut monitor_rows = Vec::new();
    let mut total_checks_all: i64 = 0;
    let mut total_up_all: i64 = 0;
    let mut total_incidents_all: i64 = 0;

    for m in &monitors {
        let (total, up, down, avg_ping, incidents) = state
            .db
            .monitor_report_stats(m.id, &since)
            .await
            .unwrap_or((0, 0, 0, None, 0));

        total_checks_all += total;
        total_up_all += up;
        total_incidents_all += incidents;

        let uptime_pct = if total > 0 {
            ((up as f64 / total as f64) * 10000.0).round() / 100.0
        } else {
            100.0
        };

        let target = m
            .url
            .clone()
            .or_else(|| {
                m.hostname.as_ref().map(|h| match m.port {
                    Some(p) => format!("{h}:{p}"),
                    None => h.clone(),
                })
            })
            .unwrap_or_default();

        monitor_rows.push(json!({
            "id": m.id,
            "name": m.name,
            "monitor_type": m.monitor_type,
            "group": m.group_id.and_then(|id| group_names.get(&id).cloned()),
            "target": target,
            "active": m.active,
            "total_checks": total,
            "up_checks": up,
            "down_checks": down,
            "uptime_percent": uptime_pct,
            "avg_ping_ms": avg_ping.map(|v| (v * 10.0).round() / 10.0),
            "incidents": incidents,
        }));
    }

    let overall_uptime = if total_checks_all > 0 {
        ((total_up_all as f64 / total_checks_all as f64) * 10000.0).round() / 100.0
    } else {
        100.0
    };

    let incidents = state
        .db
        .recent_incidents(&since, 50)
        .await
        .unwrap_or_default();

    let agents = state.db.list_agents().await.unwrap_or_default();
    let now = Utc::now();
    let agent_rows: Vec<serde_json::Value> = agents
        .into_iter()
        .map(|a| {
            let online = a
                .last_seen_at
                .as_deref()
                .and_then(|ts| DateTime::parse_from_rfc3339(ts).ok())
                .map(|dt| (now - dt.with_timezone(&Utc)).num_seconds() <= (a.interval_sec * 3).max(90))
                .unwrap_or(false);
            let payload: serde_json::Value = a
                .last_payload_json
                .as_deref()
                .and_then(|s| serde_json::from_str(s).ok())
                .unwrap_or(json!({}));
            let known_apps: serde_json::Map<String, serde_json::Value> =
                serde_json::from_str(&a.known_apps_json).unwrap_or_default();
            let ignored_apps: BTreeSet<String> =
                serde_json::from_str(&a.ignored_apps_json).unwrap_or_default();
            let down_apps: Vec<String> = known_apps
                .iter()
                .filter(|(k, v)| {
                    !crate::agents::is_app_ignored(&ignored_apps, k)
                        && v.get("status").and_then(|s| s.as_str()) == Some("down")
                })
                .map(|(k, _)| k.clone())
                .collect();

            json!({
                "id": a.id,
                "hostname": a.hostname,
                "group": a.group_id.and_then(|id| group_names.get(&id).cloned()),
                "online": online,
                "agent_version": a.agent_version,
                "os": a.os,
                "arch": a.arch,
                "cpu_percent": payload.pointer("/system/cpu_percent"),
                "ram_used_bytes": payload.pointer("/system/ram_used_bytes"),
                "ram_total_bytes": payload.pointer("/system/ram_total_bytes"),
                "down_apps": down_apps,
                "last_seen_at": a.last_seen_at,
            })
        })
        .collect();

    Json(json!({
        "generated_at": now.format("%Y-%m-%dT%H:%M:%SZ").to_string(),
        "window_hours": hours,
        "since": since,
        "summary": {
            "overall_uptime_percent": overall_uptime,
            "total_monitors": monitors.len(),
            "total_checks": total_checks_all,
            "total_incidents": total_incidents_all,
            "total_agents": agent_rows.len(),
            "online_agents": agent_rows.iter().filter(|a| a["online"] == true).count(),
        },
        "monitors": monitor_rows,
        "agents": agent_rows,
        "incidents": incidents,
    }))
    .into_response()
}

pub async fn report_export_csv(
    _auth: AuthUser,
    State(state): State<AppState>,
    Query(q): Query<ReportQuery>,
) -> impl IntoResponse {
    let hours = q.hours.clamp(1, 24 * 90);
    let since = (Utc::now() - Duration::hours(hours))
        .format("%Y-%m-%dT%H:%M:%SZ")
        .to_string();

    let monitors = state.db.list_monitors().await.unwrap_or_default();
    let groups = state.db.list_groups().await.unwrap_or_default();
    let group_names: HashMap<i64, String> = groups.into_iter().map(|g| (g.id, g.name)).collect();

    let mut csv = String::from(
        "monitor_id,name,type,group,target,total_checks,up_checks,down_checks,uptime_percent,avg_ping_ms,incidents\n",
    );

    for m in &monitors {
        let (total, up, down, avg_ping, incidents) = state
            .db
            .monitor_report_stats(m.id, &since)
            .await
            .unwrap_or((0, 0, 0, None, 0));
        let uptime_pct = if total > 0 {
            ((up as f64 / total as f64) * 10000.0).round() / 100.0
        } else {
            100.0
        };
        let target = m
            .url
            .clone()
            .or_else(|| {
                m.hostname.as_ref().map(|h| match m.port {
                    Some(p) => format!("{h}:{p}"),
                    None => h.clone(),
                })
            })
            .unwrap_or_default();
        let group = m
            .group_id
            .and_then(|id| group_names.get(&id).cloned())
            .unwrap_or_default();
        let ping_str = avg_ping.map(|v| format!("{v:.1}")).unwrap_or_default();

        let _ = writeln!(
            csv,
            "{},{},{},{},{},{},{},{},{:.2},{},{}",
            m.id,
            csv_escape(&m.name),
            csv_escape(&m.monitor_type),
            csv_escape(&group),
            csv_escape(&target),
            total,
            up,
            down,
            uptime_pct,
            ping_str,
            incidents
        );
    }

    let filename = format!("attachment; filename=\"servebeat-report-{hours}h.csv\"");
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "text/csv; charset=utf-8".to_string()),
            (header::CONTENT_DISPOSITION, filename),
        ],
        csv,
    )
}

fn csv_escape(s: &str) -> String {
    if s.contains(',') || s.contains('"') || s.contains('\n') {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}
