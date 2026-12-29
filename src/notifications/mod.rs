pub mod webhook;

use anyhow::{anyhow, Result};
use async_trait::async_trait;
use tracing::warn;

use crate::db::Database;
use crate::models::{Heartbeat, Monitor, Notification};

#[async_trait]
pub trait NotificationProvider: Send + Sync {
    async fn send(
        &self,
        notification: &Notification,
        monitor: &Monitor,
        heartbeat: &Heartbeat,
    ) -> Result<()>;
}

pub async fn dispatch_all(db: &Database, monitor: &Monitor, heartbeat: &Heartbeat) {
    let notifications = match db.list_active_default_notifications().await {
        Ok(list) => list,
        Err(err) => {
            warn!(error = %err, "Failed to load notifications");
            return;
        }
    };

    for notif in notifications {
        let res = match notif.provider_type.as_str() {
            "webhook" => webhook::WebhookProvider.send(&notif, monitor, heartbeat).await,
            other => Err(anyhow!("Unsupported notification provider: {other}")),
        };

        if let Err(err) = res {
            warn!(
                notification_id = notif.id,
                provider = %notif.provider_type,
                error = %err,
                "Failed to dispatch notification"
            );
        }
    }
}
