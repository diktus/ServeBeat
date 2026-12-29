use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{broadcast, Mutex};
use tokio::task::JoinHandle;
use tracing::{error, info};

use crate::checkers;
use crate::db::Database;
use crate::models::{HeartbeatStatus, LiveEvent, Monitor};
use crate::notifications;

#[derive(Clone)]
pub struct Scheduler {
    db: Database,
    events_tx: broadcast::Sender<LiveEvent>,
    tasks: Arc<Mutex<HashMap<i64, JoinHandle<()>>>>,
}

impl Scheduler {
    pub fn new(db: Database, events_tx: broadcast::Sender<LiveEvent>) -> Self {
        Self {
            db,
            events_tx,
            tasks: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub async fn start_all(&self) {
        match self.db.list_monitors().await {
            Ok(monitors) => {
                for monitor in monitors {
                    if monitor.active {
                        self.start_monitor(monitor).await;
                    }
                }
            }
            Err(err) => error!(error = %err, "Failed to load monitors on startup"),
        }
    }

    pub async fn start_monitor(&self, monitor: Monitor) {
        self.stop_monitor(monitor.id).await;

        let db = self.db.clone();
        let events_tx = self.events_tx.clone();
        let monitor_id = monitor.id;

        info!(monitor_id, name = %monitor.name, "Starting monitor task");

        let handle = tokio::spawn(async move {
            let mut down_count: i64 = 0;
            let mut prev_status: Option<HeartbeatStatus> = db
                .latest_heartbeat(monitor_id)
                .await
                .ok()
                .flatten()
                .map(|h| HeartbeatStatus::from_i32(h.status));

            loop {
                // If monitor links a reusable CF Access profile, resolve its credentials
                let mut effective_monitor = monitor.clone();
                if let Some(profile_id) = monitor.cf_profile_id {
                    if let Ok(Some(profile)) = db.get_cf_profile(profile_id).await {
                        effective_monitor.cf_access_client_id = Some(profile.client_id);
                        effective_monitor.cf_access_client_secret = Some(profile.client_secret);
                    }
                }

                let result = checkers::run_check(&effective_monitor).await;

                let status = if result.is_up {
                    down_count = 0;
                    HeartbeatStatus::Up
                } else {
                    down_count += 1;
                    if down_count <= monitor.max_retries {
                        HeartbeatStatus::Pending
                    } else {
                        HeartbeatStatus::Down
                    }
                };

                let important = is_important_transition(prev_status, status);

                let sleep_secs = if status == HeartbeatStatus::Pending {
                    monitor.retry_interval_secs.max(5)
                } else {
                    monitor.interval_secs.max(5)
                };

                match db
                    .insert_heartbeat(
                        monitor_id,
                        status.as_i32(),
                        important,
                        &result.msg,
                        result.ping_ms,
                        sleep_secs,
                        down_count,
                    )
                    .await
                {
                    Ok(hb) => {
                        let _ = events_tx.send(LiveEvent::Heartbeat(hb.clone()));
                        if important && matches!(status, HeartbeatStatus::Up | HeartbeatStatus::Down) {
                            notifications::dispatch_all(&db, &monitor, &hb).await;
                        }
                    }
                    Err(err) => {
                        error!(monitor_id, error = %err, "Failed to persist heartbeat");
                    }
                }

                prev_status = Some(status);
                tokio::time::sleep(Duration::from_secs(sleep_secs as u64)).await;
            }
        });

        self.tasks.lock().await.insert(monitor_id, handle);
    }

    pub async fn stop_monitor(&self, monitor_id: i64) {
        if let Some(handle) = self.tasks.lock().await.remove(&monitor_id) {
            handle.abort();
            info!(monitor_id, "Stopped monitor task");
        }
    }
}

/// Determines whether a heartbeat represents an important state transition:
/// A beat is important when transitioning into/out of UP or DOWN,
/// or on the very first check.
pub fn is_important_transition(
    prev: Option<HeartbeatStatus>,
    curr: HeartbeatStatus,
) -> bool {
    match prev {
        None => true,
        Some(p) if p == curr => false,
        Some(HeartbeatStatus::Pending) if curr == HeartbeatStatus::Up => false,
        _ => curr != HeartbeatStatus::Pending,
    }
}

#[cfg(test)]
mod tests {
    use super::is_important_transition;
    use crate::models::HeartbeatStatus::*;

    #[test]
    fn important_transitions_work_as_expected() {
        assert!(is_important_transition(None, Up));
        assert!(!is_important_transition(Some(Up), Up));
        assert!(!is_important_transition(Some(Up), Pending));
        assert!(is_important_transition(Some(Pending), Down));
        assert!(!is_important_transition(Some(Pending), Up));
        assert!(is_important_transition(Some(Down), Up));
        assert!(is_important_transition(Some(Up), Down));
    }
}
