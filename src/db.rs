use anyhow::Result;
use chrono::{Duration, Utc};
use sqlx::{sqlite::SqlitePoolOptions, SqlitePool};

use crate::models::{
    CreateMonitorRequest, CreateNotificationRequest, Heartbeat, Monitor, Notification, UptimeStats,
};

#[derive(Clone)]
pub struct Database {
    pool: SqlitePool,
}

impl Database {
    pub async fn connect(database_url: &str) -> Result<Self> {
        let pool = SqlitePoolOptions::new()
            .max_connections(10)
            .connect(database_url)
            .await?;

        sqlx::query("PRAGMA journal_mode = WAL;")
            .execute(&pool)
            .await?;
        sqlx::query("PRAGMA foreign_keys = ON;")
            .execute(&pool)
            .await?;

        sqlx::migrate!("./migrations").run(&pool).await?;

        Ok(Self { pool })
    }

    pub async fn list_monitors(&self) -> Result<Vec<Monitor>> {
        let rows = sqlx::query_as::<_, Monitor>("SELECT * FROM monitor ORDER BY id ASC")
            .fetch_all(&self.pool)
            .await?;
        Ok(rows)
    }

    pub async fn get_monitor(&self, id: i64) -> Result<Option<Monitor>> {
        let row = sqlx::query_as::<_, Monitor>("SELECT * FROM monitor WHERE id = ?")
            .bind(id)
            .fetch_optional(&self.pool)
            .await?;
        Ok(row)
    }

    pub async fn create_monitor(&self, req: &CreateMonitorRequest) -> Result<Monitor> {
        let result = sqlx::query(
            r#"
            INSERT INTO monitor (
                name, active, monitor_type, url, hostname, port, method, keyword,
                interval_secs, retry_interval_secs, max_retries, timeout_secs,
                ignore_tls, upside_down, accepted_statuscodes
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            "#,
        )
        .bind(&req.name)
        .bind(req.active)
        .bind(&req.monitor_type)
        .bind(&req.url)
        .bind(&req.hostname)
        .bind(req.port)
        .bind(&req.method)
        .bind(&req.keyword)
        .bind(req.interval_secs.max(5))
        .bind(req.retry_interval_secs.max(5))
        .bind(req.max_retries.max(0))
        .bind(req.timeout_secs.max(1))
        .bind(req.ignore_tls)
        .bind(req.upside_down)
        .bind(&req.accepted_statuscodes)
        .execute(&self.pool)
        .await?;

        let id = result.last_insert_rowid();
        let monitor = self
            .get_monitor(id)
            .await?
            .expect("inserted monitor must exist");
        Ok(monitor)
    }

    pub async fn set_monitor_active(&self, id: i64, active: bool) -> Result<Option<Monitor>> {
        let res = sqlx::query("UPDATE monitor SET active = ? WHERE id = ?")
            .bind(active)
            .bind(id)
            .execute(&self.pool)
            .await?;
        if res.rows_affected() == 0 {
            return Ok(None);
        }
        self.get_monitor(id).await
    }

    pub async fn delete_monitor(&self, id: i64) -> Result<bool> {
        let res = sqlx::query("DELETE FROM monitor WHERE id = ?")
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected() > 0)
    }

    pub async fn insert_heartbeat(
        &self,
        monitor_id: i64,
        status: i32,
        important: bool,
        msg: &str,
        ping_ms: Option<i64>,
        duration_secs: i64,
        down_count: i64,
    ) -> Result<Heartbeat> {
        let now = Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();
        let res = sqlx::query(
            r#"
            INSERT INTO heartbeat (
                monitor_id, status, important, msg, ping_ms, duration_secs, down_count, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            "#,
        )
        .bind(monitor_id)
        .bind(status)
        .bind(important)
        .bind(msg)
        .bind(ping_ms)
        .bind(duration_secs)
        .bind(down_count)
        .bind(&now)
        .execute(&self.pool)
        .await?;

        let id = res.last_insert_rowid();
        let hb = sqlx::query_as::<_, Heartbeat>("SELECT * FROM heartbeat WHERE id = ?")
            .bind(id)
            .fetch_one(&self.pool)
            .await?;
        Ok(hb)
    }

    pub async fn latest_heartbeat(&self, monitor_id: i64) -> Result<Option<Heartbeat>> {
        let hb = sqlx::query_as::<_, Heartbeat>(
            "SELECT * FROM heartbeat WHERE monitor_id = ? ORDER BY id DESC LIMIT 1",
        )
        .bind(monitor_id)
        .fetch_optional(&self.pool)
        .await?;
        Ok(hb)
    }

    pub async fn list_heartbeats(&self, monitor_id: i64, limit: i64) -> Result<Vec<Heartbeat>> {
        let rows = sqlx::query_as::<_, Heartbeat>(
            "SELECT * FROM heartbeat WHERE monitor_id = ? ORDER BY id DESC LIMIT ?",
        )
        .bind(monitor_id)
        .bind(limit.clamp(1, 1000))
        .fetch_all(&self.pool)
        .await?;
        Ok(rows)
    }

    pub async fn uptime_stats(&self, monitor_id: i64) -> Result<UptimeStats> {
        let uptime_24h = self.calc_uptime(monitor_id, 24).await?;
        let uptime_30d = self.calc_uptime(monitor_id, 24 * 30).await?;

        let since_24h = (Utc::now() - Duration::hours(24))
            .format("%Y-%m-%dT%H:%M:%SZ")
            .to_string();
        let avg_ping_ms: Option<f64> = sqlx::query_scalar(
            "SELECT AVG(ping_ms) FROM heartbeat WHERE monitor_id = ? AND created_at >= ? AND ping_ms IS NOT NULL",
        )
        .bind(monitor_id)
        .bind(&since_24h)
        .fetch_one(&self.pool)
        .await?;

        let last_status = self.latest_heartbeat(monitor_id).await?.map(|h| h.status);

        Ok(UptimeStats {
            monitor_id,
            uptime_24h,
            uptime_30d,
            avg_ping_ms,
            last_status,
        })
    }

    async fn calc_uptime(&self, monitor_id: i64, hours: i64) -> Result<f64> {
        let since = (Utc::now() - Duration::hours(hours))
            .format("%Y-%m-%dT%H:%M:%SZ")
            .to_string();

        let (up_count, total_count): (i64, i64) = sqlx::query_as(
            r#"
            SELECT
                COALESCE(SUM(CASE WHEN status = 1 THEN 1 ELSE 0 END), 0),
                COUNT(*)
            FROM heartbeat
            WHERE monitor_id = ? AND created_at >= ? AND status IN (0, 1)
            "#,
        )
        .bind(monitor_id)
        .bind(&since)
        .fetch_one(&self.pool)
        .await?;

        if total_count == 0 {
            return Ok(100.0);
        }
        Ok((up_count as f64 / total_count as f64) * 100.0)
    }

    pub async fn cleanup_old_heartbeats(&self, retention_days: i64) -> Result<u64> {
        let cutoff = (Utc::now() - Duration::days(retention_days.max(1)))
            .format("%Y-%m-%dT%H:%M:%SZ")
            .to_string();
        let res = sqlx::query("DELETE FROM heartbeat WHERE created_at < ?")
            .bind(&cutoff)
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected())
    }

    pub async fn list_notifications(&self) -> Result<Vec<Notification>> {
        let rows = sqlx::query_as::<_, Notification>("SELECT * FROM notification ORDER BY id ASC")
            .fetch_all(&self.pool)
            .await?;
        Ok(rows)
    }

    pub async fn list_active_default_notifications(&self) -> Result<Vec<Notification>> {
        let rows = sqlx::query_as::<_, Notification>(
            "SELECT * FROM notification WHERE active = 1 AND is_default = 1 ORDER BY id ASC",
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(rows)
    }

    pub async fn create_notification(
        &self,
        req: &CreateNotificationRequest,
    ) -> Result<Notification> {
        let config_json = serde_json::to_string(&req.config)?;
        let res = sqlx::query(
            r#"
            INSERT INTO notification (name, provider_type, config_json, active, is_default)
            VALUES (?, ?, ?, ?, ?)
            "#,
        )
        .bind(&req.name)
        .bind(&req.provider_type)
        .bind(&config_json)
        .bind(req.active)
        .bind(req.is_default)
        .execute(&self.pool)
        .await?;

        let id = res.last_insert_rowid();
        let row = sqlx::query_as::<_, Notification>("SELECT * FROM notification WHERE id = ?")
            .bind(id)
            .fetch_one(&self.pool)
            .await?;
        Ok(row)
    }

    pub async fn delete_notification(&self, id: i64) -> Result<bool> {
        let res = sqlx::query("DELETE FROM notification WHERE id = ?")
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected() > 0)
    }
}
