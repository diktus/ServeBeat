use std::time::Duration;

use anyhow::{anyhow, Result};
use async_trait::async_trait;
use serde::Deserialize;
use serde_json::json;

use crate::models::Notification;
use crate::notifications::{AlertMessage, NotificationProvider};

#[derive(Debug, Deserialize)]
struct WebhookConfig {
    url: String,
}

pub struct WebhookProvider;

#[async_trait]
impl NotificationProvider for WebhookProvider {
    async fn send_alert(&self, notification: &Notification, alert: &AlertMessage) -> Result<()> {
        let cfg: WebhookConfig = serde_json::from_str(&notification.config_json)
            .map_err(|e| anyhow!("Invalid webhook config JSON: {e}"))?;

        let payload = json!({
            "title": alert.title,
            "severity": alert.severity,
            "msg": alert.body,
            "details": alert.extra_json,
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
