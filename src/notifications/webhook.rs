use std::time::Duration;

use anyhow::{anyhow, Result};
use async_trait::async_trait;
use serde::Deserialize;
use serde_json::json;

use crate::models::{Heartbeat, HeartbeatStatus, Monitor, Notification};
use crate::notifications::NotificationProvider;

#[derive(Debug, Deserialize)]
struct WebhookConfig {
    url: String,
}

pub struct WebhookProvider;

#[async_trait]
impl NotificationProvider for WebhookProvider {
    async fn send(
        &self,
        notification: &Notification,
        monitor: &Monitor,
        heartbeat: &Heartbeat,
    ) -> Result<()> {
        let cfg: WebhookConfig = serde_json::from_str(&notification.config_json)
            .map_err(|e| anyhow!("Invalid webhook config JSON: {e}"))?;

        let status = HeartbeatStatus::from_i32(heartbeat.status);
        let payload = json!({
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
            "msg": format!("[{}] {} is {}: {}", monitor.id, monitor.name, status.as_str(), heartbeat.msg),
        });

        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()?;

        let resp = client.post(&cfg.url).json(&payload).send().await?;
        if !resp.status().is_success() {
            return Err(anyhow!("Webhook returned HTTP {}", resp.status()));
        }
        Ok(())
    }
}
