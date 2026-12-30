pub mod smtp;
pub mod webhook;

use anyhow::{anyhow, Result};
use async_trait::async_trait;
use tracing::warn;

use crate::db::Database;
use crate::models::{Heartbeat, HeartbeatStatus, Monitor, Notification};

#[derive(Debug, Clone)]
pub struct AlertMessage {
    pub title: String,
    pub body: String,
    pub severity: String, // "down" | "up" | "info"
    pub extra_json: Option<serde_json::Value>,
}

#[async_trait]
pub trait NotificationProvider: Send + Sync {
    async fn send_alert(&self, notification: &Notification, alert: &AlertMessage) -> Result<()>;
}

pub async fn dispatch_one(notification: &Notification, alert: &AlertMessage) -> Result<()> {
    match notification.provider_type.as_str() {
        "webhook" => webhook::WebhookProvider.send_alert(notification, alert).await,
        "smtp" => smtp::SmtpProvider.send_alert(notification, alert).await,
        other => Err(anyhow!("Unsupported notification provider: {other}")),
    }
}

pub async fn dispatch_alert(db: &Database, alert: &AlertMessage) {
    let notifications = match db.list_active_default_notifications().await {
        Ok(list) => list,
        Err(err) => {
            warn!(error = %err, "Failed to load notifications");
            return;
        }
    };

    for notif in notifications {
        if let Err(err) = dispatch_one(&notif, alert).await {
            warn!(
                notification_id = notif.id,
                provider = %notif.provider_type,
                error = %err,
                "Failed to dispatch notification"
            );
        }
    }
}

pub async fn dispatch_all(db: &Database, monitor: &Monitor, heartbeat: &Heartbeat) {
    let status = HeartbeatStatus::from_i32(heartbeat.status);
    let severity = if status == HeartbeatStatus::Up {
        "up"
    } else {
        "down"
    };

    let title = format!("[ServeBeat] {} is {}", monitor.name, status.as_str());
    let target = monitor
        .url
        .as_deref()
        .or(monitor.hostname.as_deref())
        .unwrap_or("-");
    let body = format!(
        "Monitor : {}\nStatus  : {}\nType    : {}\nTarget  : {}\nMessage : {}\nTime    : {}\n",
        monitor.name,
        status.as_str(),
        monitor.monitor_type,
        target,
        heartbeat.msg,
        heartbeat.created_at,
    );

    let extra_json = Some(serde_json::json!({
        "monitor": {
            "id": monitor.id,
            "name": monitor.name,
            "type": monitor.monitor_type,
            "url": monitor.url,
            "hostname": monitor.hostname,
            "port": monitor.port,
        },
        "heartbeat": {
            "id": heartbeat.id,
            "status": status.as_str(),
            "status_code": heartbeat.status,
            "msg": heartbeat.msg,
            "ping_ms": heartbeat.ping_ms,
            "time": heartbeat.created_at,
        },
    }));

    let alert = AlertMessage {
        title,
        body,
        severity: severity.to_string(),
        extra_json,
    };

    dispatch_alert(db, &alert).await;
}
