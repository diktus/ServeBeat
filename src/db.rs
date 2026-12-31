use anyhow::Result;
use chrono::{Duration, Utc};
use sqlx::{sqlite::SqlitePoolOptions, SqlitePool};

use crate::models::{
    AgentEnrollToken, AgentRecord, CfProfile, CreateCfProfileRequest, CreateGroupRequest,
    CreateMonitorRequest, CreateNotificationRequest, Heartbeat, Monitor, MonitorGroup,
    Notification, PasskeyRecord, Session, UptimeStats, User,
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

    // ── Monitors ──────────────────────────────────────────────────────────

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
                dns_record_type, dns_server, expected_value,
                interval_secs, retry_interval_secs, max_retries, timeout_secs,
                ignore_tls, upside_down, accepted_statuscodes,
                cf_access_client_id, cf_access_client_secret, group_id, cf_profile_id, agent_id
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
        .bind(&req.dns_record_type)
        .bind(&req.dns_server)
        .bind(&req.expected_value)
        .bind(req.interval_secs.max(5))
        .bind(req.retry_interval_secs.max(5))
        .bind(req.max_retries.max(0))
        .bind(req.timeout_secs.max(1))
        .bind(req.ignore_tls)
        .bind(req.upside_down)
        .bind(&req.accepted_statuscodes)
        .bind(
            req.cf_access_client_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty()),
        )
        .bind(
            req.cf_access_client_secret
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty()),
        )
        .bind(req.group_id)
        .bind(req.cf_profile_id)
        .bind(
            req.agent_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty()),
        )
        .execute(&self.pool)
        .await?;

        let id = result.last_insert_rowid();
        let monitor = self
            .get_monitor(id)
            .await?
            .expect("inserted monitor must exist");
        Ok(monitor)
    }

    pub async fn update_monitor(&self, id: i64, req: &CreateMonitorRequest) -> Result<Option<Monitor>> {
        let cf_id = req
            .cf_access_client_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let cf_secret = req
            .cf_access_client_secret
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());

        let agent_id = req
            .agent_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());

        let res = if req.clear_cf_access_auth {
            sqlx::query(
                r#"
                UPDATE monitor SET
                    name = ?, active = ?, monitor_type = ?, url = ?, hostname = ?, port = ?,
                    method = ?, keyword = ?, dns_record_type = ?, dns_server = ?, expected_value = ?,
                    interval_secs = ?, retry_interval_secs = ?, max_retries = ?, timeout_secs = ?,
                    ignore_tls = ?, upside_down = ?, accepted_statuscodes = ?,
                    cf_access_client_id = NULL, cf_access_client_secret = NULL,
                    group_id = ?, cf_profile_id = ?, agent_id = ?
                WHERE id = ?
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
            .bind(&req.dns_record_type)
            .bind(&req.dns_server)
            .bind(&req.expected_value)
            .bind(req.interval_secs.max(5))
            .bind(req.retry_interval_secs.max(5))
            .bind(req.max_retries.max(0))
            .bind(req.timeout_secs.max(1))
            .bind(req.ignore_tls)
            .bind(req.upside_down)
            .bind(&req.accepted_statuscodes)
            .bind(req.group_id)
            .bind(req.cf_profile_id)
            .bind(agent_id)
            .bind(id)
            .execute(&self.pool)
            .await?
        } else {
            sqlx::query(
                r#"
                UPDATE monitor SET
                    name = ?, active = ?, monitor_type = ?, url = ?, hostname = ?, port = ?,
                    method = ?, keyword = ?, dns_record_type = ?, dns_server = ?, expected_value = ?,
                    interval_secs = ?, retry_interval_secs = ?, max_retries = ?, timeout_secs = ?,
                    ignore_tls = ?, upside_down = ?, accepted_statuscodes = ?,
                    cf_access_client_id = ?,
                    cf_access_client_secret = COALESCE(?, cf_access_client_secret),
                    group_id = ?, cf_profile_id = ?, agent_id = ?
                WHERE id = ?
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
            .bind(&req.dns_record_type)
            .bind(&req.dns_server)
            .bind(&req.expected_value)
            .bind(req.interval_secs.max(5))
            .bind(req.retry_interval_secs.max(5))
            .bind(req.max_retries.max(0))
            .bind(req.timeout_secs.max(1))
            .bind(req.ignore_tls)
            .bind(req.upside_down)
            .bind(&req.accepted_statuscodes)
            .bind(cf_id)
            .bind(cf_secret)
            .bind(req.group_id)
            .bind(req.cf_profile_id)
            .bind(agent_id)
            .bind(id)
            .execute(&self.pool)
            .await?
        };

        if res.rows_affected() == 0 {
            return Ok(None);
        }
        self.get_monitor(id).await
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

    // ── Heartbeats & Stats ────────────────────────────────────────────────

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

    pub async fn reset_monitor_heartbeats(&self, monitor_id: i64) -> Result<u64> {
        let res = sqlx::query("DELETE FROM heartbeat WHERE monitor_id = ?")
            .bind(monitor_id)
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected())
    }

    pub async fn monitor_report_stats(
        &self,
        monitor_id: i64,
        since: &str,
    ) -> Result<(i64, i64, i64, Option<f64>, i64)> {
        let (total, up, down, avg_ping, incidents): (i64, i64, i64, Option<f64>, i64) =
            sqlx::query_as(
                r#"
                SELECT
                    COUNT(*),
                    COALESCE(SUM(CASE WHEN status = 1 THEN 1 ELSE 0 END), 0),
                    COALESCE(SUM(CASE WHEN status = 0 THEN 1 ELSE 0 END), 0),
                    AVG(ping_ms),
                    COALESCE(SUM(CASE WHEN important = 1 AND status = 0 THEN 1 ELSE 0 END), 0)
                FROM heartbeat
                WHERE monitor_id = ? AND created_at >= ? AND status IN (0, 1)
                "#,
            )
            .bind(monitor_id)
            .bind(since)
            .fetch_one(&self.pool)
            .await?;
        Ok((total, up, down, avg_ping, incidents))
    }

    pub async fn recent_incidents(
        &self,
        since: &str,
        limit: i64,
    ) -> Result<Vec<serde_json::Value>> {
        let rows: Vec<(i64, String, i32, String, String)> = sqlx::query_as(
            r#"
            SELECT h.monitor_id, m.name, h.status, h.msg, h.created_at
            FROM heartbeat h
            JOIN monitor m ON m.id = h.monitor_id
            WHERE h.important = 1 AND h.created_at >= ?
            ORDER BY h.id DESC
            LIMIT ?
            "#,
        )
        .bind(since)
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;

        Ok(rows
            .into_iter()
            .map(|(monitor_id, monitor_name, status, msg, created_at)| {
                serde_json::json!({
                    "monitor_id": monitor_id,
                    "monitor_name": monitor_name,
                    "status": if status == 1 { "UP" } else { "DOWN" },
                    "msg": msg,
                    "created_at": created_at,
                })
            })
            .collect())
    }

    // ── Monitor Groups ────────────────────────────────────────────────────

    pub async fn list_groups(&self) -> Result<Vec<MonitorGroup>> {
        let rows = sqlx::query_as::<_, MonitorGroup>(
            "SELECT * FROM monitor_group ORDER BY name ASC",
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(rows)
    }

    pub async fn create_group(&self, req: &CreateGroupRequest) -> Result<MonitorGroup> {
        let res = sqlx::query("INSERT INTO monitor_group (name) VALUES (?)")
            .bind(req.name.trim())
            .execute(&self.pool)
            .await?;
        let id = res.last_insert_rowid();
        let row = sqlx::query_as::<_, MonitorGroup>("SELECT * FROM monitor_group WHERE id = ?")
            .bind(id)
            .fetch_one(&self.pool)
            .await?;
        Ok(row)
    }

    pub async fn delete_group(&self, id: i64) -> Result<bool> {
        let res = sqlx::query("DELETE FROM monitor_group WHERE id = ?")
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected() > 0)
    }

    // ── Cloudflare Access Token Profiles ──────────────────────────────────

    pub async fn list_cf_profiles(&self) -> Result<Vec<CfProfile>> {
        let rows = sqlx::query_as::<_, CfProfile>(
            "SELECT * FROM cf_profile ORDER BY name ASC",
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(rows)
    }

    pub async fn get_cf_profile(&self, id: i64) -> Result<Option<CfProfile>> {
        let row = sqlx::query_as::<_, CfProfile>("SELECT * FROM cf_profile WHERE id = ?")
            .bind(id)
            .fetch_optional(&self.pool)
            .await?;
        Ok(row)
    }

    pub async fn create_cf_profile(&self, req: &CreateCfProfileRequest) -> Result<CfProfile> {
        let res = sqlx::query(
            "INSERT INTO cf_profile (name, client_id, client_secret) VALUES (?, ?, ?)",
        )
        .bind(req.name.trim())
        .bind(req.client_id.trim())
        .bind(req.client_secret.trim())
        .execute(&self.pool)
        .await?;
        let id = res.last_insert_rowid();
        let row = sqlx::query_as::<_, CfProfile>("SELECT * FROM cf_profile WHERE id = ?")
            .bind(id)
            .fetch_one(&self.pool)
            .await?;
        Ok(row)
    }

    pub async fn delete_cf_profile(&self, id: i64) -> Result<bool> {
        let res = sqlx::query("DELETE FROM cf_profile WHERE id = ?")
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected() > 0)
    }

    // ── Notifications ─────────────────────────────────────────────────────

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

    pub async fn get_notification(&self, id: i64) -> Result<Option<Notification>> {
        let row = sqlx::query_as::<_, Notification>("SELECT * FROM notification WHERE id = ?")
            .bind(id)
            .fetch_optional(&self.pool)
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

    // ── Users, Sessions & Passkeys ────────────────────────────────────────

    pub async fn user_count(&self) -> Result<i64> {
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM user")
            .fetch_one(&self.pool)
            .await?;
        Ok(count)
    }

    pub async fn create_user(&self, uuid: &str, username: &str, password_hash: &str) -> Result<User> {
        let res = sqlx::query(
            "INSERT INTO user (uuid, username, password_hash) VALUES (?, ?, ?)",
        )
        .bind(uuid)
        .bind(username)
        .bind(password_hash)
        .execute(&self.pool)
        .await?;

        let id = res.last_insert_rowid();
        let user = sqlx::query_as::<_, User>("SELECT * FROM user WHERE id = ?")
            .bind(id)
            .fetch_one(&self.pool)
            .await?;
        Ok(user)
    }

    pub async fn get_user_by_username(&self, username: &str) -> Result<Option<User>> {
        let row = sqlx::query_as::<_, User>("SELECT * FROM user WHERE username = ?")
            .bind(username)
            .fetch_optional(&self.pool)
            .await?;
        Ok(row)
    }

    pub async fn get_user_by_id(&self, id: i64) -> Result<Option<User>> {
        let row = sqlx::query_as::<_, User>("SELECT * FROM user WHERE id = ?")
            .bind(id)
            .fetch_optional(&self.pool)
            .await?;
        Ok(row)
    }

    pub async fn set_totp_secret(&self, user_id: i64, secret: Option<&str>, enabled: bool) -> Result<()> {
        sqlx::query("UPDATE user SET totp_secret = ?, totp_enabled = ? WHERE id = ?")
            .bind(secret)
            .bind(enabled)
            .bind(user_id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn create_session(
        &self,
        token: &str,
        user_id: i64,
        mfa_verified: bool,
        ttl_hours: i64,
    ) -> Result<Session> {
        let expires_at = (Utc::now() + Duration::hours(ttl_hours))
            .format("%Y-%m-%dT%H:%M:%SZ")
            .to_string();
        sqlx::query(
            "INSERT INTO session (token, user_id, mfa_verified, expires_at) VALUES (?, ?, ?, ?)",
        )
        .bind(token)
        .bind(user_id)
        .bind(mfa_verified)
        .bind(&expires_at)
        .execute(&self.pool)
        .await?;

        let session = sqlx::query_as::<_, Session>("SELECT * FROM session WHERE token = ?")
            .bind(token)
            .fetch_one(&self.pool)
            .await?;
        Ok(session)
    }

    pub async fn get_valid_session(&self, token: &str) -> Result<Option<Session>> {
        let now = Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();
        let row = sqlx::query_as::<_, Session>(
            "SELECT * FROM session WHERE token = ? AND expires_at > ?",
        )
        .bind(token)
        .bind(&now)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row)
    }

    pub async fn mark_session_mfa_verified(&self, token: &str) -> Result<()> {
        sqlx::query("UPDATE session SET mfa_verified = 1 WHERE token = ?")
            .bind(token)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn delete_session(&self, token: &str) -> Result<()> {
        sqlx::query("DELETE FROM session WHERE token = ?")
            .bind(token)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn list_passkeys_for_user(&self, user_id: i64) -> Result<Vec<PasskeyRecord>> {
        let rows = sqlx::query_as::<_, PasskeyRecord>(
            "SELECT * FROM passkey_credential WHERE user_id = ? ORDER BY id ASC",
        )
        .bind(user_id)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows)
    }

    pub async fn insert_passkey(
        &self,
        user_id: i64,
        credential_id: &str,
        name: &str,
        passkey_json: &str,
    ) -> Result<PasskeyRecord> {
        let res = sqlx::query(
            r#"
            INSERT INTO passkey_credential (user_id, credential_id, name, passkey_json)
            VALUES (?, ?, ?, ?)
            "#,
        )
        .bind(user_id)
        .bind(credential_id)
        .bind(name)
        .bind(passkey_json)
        .execute(&self.pool)
        .await?;

        let id = res.last_insert_rowid();
        let rec = sqlx::query_as::<_, PasskeyRecord>(
            "SELECT * FROM passkey_credential WHERE id = ?",
        )
        .bind(id)
        .fetch_one(&self.pool)
        .await?;
        Ok(rec)
    }

    pub async fn update_passkey_after_auth(
        &self,
        id: i64,
        passkey_json: &str,
    ) -> Result<()> {
        let now = Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();
        sqlx::query(
            "UPDATE passkey_credential SET passkey_json = ?, last_used_at = ? WHERE id = ?",
        )
        .bind(passkey_json)
        .bind(&now)
        .bind(id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn delete_passkey(&self, id: i64, user_id: i64) -> Result<bool> {
        let res = sqlx::query("DELETE FROM passkey_credential WHERE id = ? AND user_id = ?")
            .bind(id)
            .bind(user_id)
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected() > 0)
    }

    // ── Agents & Enrollment Tokens ────────────────────────────────────────

    pub async fn list_agent_enroll_tokens(&self) -> Result<Vec<AgentEnrollToken>> {
        let rows = sqlx::query_as::<_, AgentEnrollToken>(
            "SELECT * FROM agent_enroll_token ORDER BY id DESC",
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(rows)
    }

    pub async fn create_agent_enroll_token(
        &self,
        name: &str,
        token: &str,
    ) -> Result<AgentEnrollToken> {
        let res = sqlx::query("INSERT INTO agent_enroll_token (name, token) VALUES (?, ?)")
            .bind(name)
            .bind(token)
            .execute(&self.pool)
            .await?;
        let id = res.last_insert_rowid();
        let row = sqlx::query_as::<_, AgentEnrollToken>(
            "SELECT * FROM agent_enroll_token WHERE id = ?",
        )
        .bind(id)
        .fetch_one(&self.pool)
        .await?;
        Ok(row)
    }

    pub async fn delete_agent_enroll_token(&self, id: i64) -> Result<bool> {
        let res = sqlx::query("DELETE FROM agent_enroll_token WHERE id = ?")
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected() > 0)
    }

    pub async fn verify_agent_enroll_token(&self, token: &str) -> Result<bool> {
        let count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM agent_enroll_token WHERE token = ?")
                .bind(token)
                .fetch_one(&self.pool)
                .await?;
        Ok(count > 0)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn upsert_agent(
        &self,
        id: &str,
        machine_id: &str,
        hostname: &str,
        os: &str,
        kernel: &str,
        arch: &str,
        agent_version: &str,
        token: &str,
        interval_sec: i64,
    ) -> Result<AgentRecord> {
        let now = Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();
        sqlx::query(
            r#"
            INSERT INTO agent (
                id, machine_id, hostname, os, kernel, arch, agent_version, token, interval_sec, last_seen_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(machine_id) DO UPDATE SET
                hostname = excluded.hostname,
                os = excluded.os,
                kernel = excluded.kernel,
                arch = excluded.arch,
                agent_version = excluded.agent_version,
                token = excluded.token,
                last_seen_at = excluded.last_seen_at
            "#,
        )
        .bind(id)
        .bind(machine_id)
        .bind(hostname)
        .bind(os)
        .bind(kernel)
        .bind(arch)
        .bind(agent_version)
        .bind(token)
        .bind(interval_sec)
        .bind(&now)
        .execute(&self.pool)
        .await?;

        let rec = sqlx::query_as::<_, AgentRecord>("SELECT * FROM agent WHERE machine_id = ?")
            .bind(machine_id)
            .fetch_one(&self.pool)
            .await?;
        Ok(rec)
    }

    pub async fn get_agent_by_token(&self, token: &str) -> Result<Option<AgentRecord>> {
        let rec = sqlx::query_as::<_, AgentRecord>("SELECT * FROM agent WHERE token = ?")
            .bind(token)
            .fetch_optional(&self.pool)
            .await?;
        Ok(rec)
    }

    pub async fn get_agent_by_id(&self, id: &str) -> Result<Option<AgentRecord>> {
        let rec = sqlx::query_as::<_, AgentRecord>("SELECT * FROM agent WHERE id = ?")
            .bind(id)
            .fetch_optional(&self.pool)
            .await?;
        Ok(rec)
    }

    pub async fn update_agent_push(
        &self,
        agent_id: &str,
        hostname: &str,
        agent_version: &str,
        payload_json: &str,
        known_apps_json: &str,
    ) -> Result<()> {
        let now = Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();
        sqlx::query(
            "UPDATE agent SET hostname = ?, agent_version = ?, last_seen_at = ?, last_payload_json = ?, known_apps_json = ? WHERE id = ?",
        )
        .bind(hostname)
        .bind(agent_version)
        .bind(&now)
        .bind(payload_json)
        .bind(known_apps_json)
        .bind(agent_id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn set_agent_group(&self, agent_id: &str, group_id: Option<i64>) -> Result<bool> {
        let res = sqlx::query("UPDATE agent SET group_id = ? WHERE id = ?")
            .bind(group_id)
            .bind(agent_id)
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected() > 0)
    }

    pub async fn update_agent_ignored_and_known_apps(
        &self,
        agent_id: &str,
        ignored_apps_json: &str,
        known_apps_json: &str,
    ) -> Result<bool> {
        let res = sqlx::query(
            "UPDATE agent SET ignored_apps_json = ?, known_apps_json = ? WHERE id = ?",
        )
        .bind(ignored_apps_json)
        .bind(known_apps_json)
        .bind(agent_id)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected() > 0)
    }

    pub async fn queue_agent_update(&self, agent_id: &str, target_version: &str) -> Result<bool> {
        let now = Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();
        let res = sqlx::query(
            "UPDATE agent SET pending_update_version = ?, update_status = 'queued', update_updated_at = ? WHERE id = ?",
        )
        .bind(target_version)
        .bind(&now)
        .bind(agent_id)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected() > 0)
    }

    pub async fn mark_agent_update_status(
        &self,
        agent_id: &str,
        status: &str,
        clear_pending: bool,
    ) -> Result<()> {
        let now = Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();
        if clear_pending {
            sqlx::query(
                "UPDATE agent SET pending_update_version = NULL, update_status = ?, update_updated_at = ? WHERE id = ?",
            )
            .bind(status)
            .bind(&now)
            .bind(agent_id)
            .execute(&self.pool)
            .await?;
        } else {
            sqlx::query(
                "UPDATE agent SET update_status = ?, update_updated_at = ? WHERE id = ?",
            )
            .bind(status)
            .bind(&now)
            .bind(agent_id)
            .execute(&self.pool)
            .await?;
        }
        Ok(())
    }

    pub async fn list_agents(&self) -> Result<Vec<AgentRecord>> {
        let rows = sqlx::query_as::<_, AgentRecord>(
            "SELECT * FROM agent ORDER BY hostname ASC",
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(rows)
    }

    pub async fn delete_agent(&self, id: &str) -> Result<bool> {
        let res = sqlx::query("DELETE FROM agent WHERE id = ?")
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected() > 0)
    }

    // ── Runtime Settings ──────────────────────────────────────────────────

    pub async fn get_setting(&self, key: &str) -> Result<Option<String>> {
        let val: Option<String> = sqlx::query_scalar("SELECT value FROM setting WHERE key = ?")
            .bind(key)
            .fetch_optional(&self.pool)
            .await?;
        Ok(val)
    }

    pub async fn set_setting(&self, key: &str, value: &str) -> Result<()> {
        sqlx::query(
            "INSERT INTO setting (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        )
        .bind(key)
        .bind(value)
        .execute(&self.pool)
        .await?;
        Ok(())
    }
}
