use serde::{Deserialize, Serialize};
use sqlx::FromRow;

/// Heartbeat status codes:
/// 0 = DOWN, 1 = UP, 2 = PENDING, 3 = MAINTENANCE
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(i32)]
pub enum HeartbeatStatus {
    Down = 0,
    Up = 1,
    Pending = 2,
    Maintenance = 3,
}

impl HeartbeatStatus {
    pub fn from_i32(v: i32) -> Self {
        match v {
            1 => Self::Up,
            2 => Self::Pending,
            3 => Self::Maintenance,
            _ => Self::Down,
        }
    }

    pub fn as_i32(self) -> i32 {
        self as i32
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Down => "DOWN",
            Self::Up => "UP",
            Self::Pending => "PENDING",
            Self::Maintenance => "MAINTENANCE",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct Monitor {
    pub id: i64,
    pub name: String,
    pub active: bool,
    pub monitor_type: String,
    pub url: Option<String>,
    pub hostname: Option<String>,
    pub port: Option<i64>,
    pub method: String,
    pub keyword: Option<String>,
    pub dns_record_type: String,
    pub dns_server: Option<String>,
    pub expected_value: Option<String>,
    pub interval_secs: i64,
    pub retry_interval_secs: i64,
    pub max_retries: i64,
    pub timeout_secs: i64,
    pub ignore_tls: bool,
    pub upside_down: bool,
    pub accepted_statuscodes: String,
    pub cf_access_client_id: Option<String>,
    #[serde(skip_serializing)]
    pub cf_access_client_secret: Option<String>,
    pub group_id: Option<i64>,
    pub cf_profile_id: Option<i64>,
    pub agent_id: Option<String>,
    pub created_at: String,
}

impl Monitor {
    pub fn to_public_json(&self) -> serde_json::Value {
        let mut val = serde_json::to_value(self).unwrap_or(serde_json::Value::Null);
        if let Some(obj) = val.as_object_mut() {
            let has_secret = self
                .cf_access_client_secret
                .as_deref()
                .map(|s| !s.trim().is_empty())
                .unwrap_or(false);
            obj.insert(
                "has_cf_access_secret".to_string(),
                serde_json::Value::Bool(has_secret),
            );
        }
        val
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct CreateMonitorRequest {
    pub name: String,
    #[serde(default = "default_true")]
    pub active: bool,
    #[serde(default = "default_monitor_type")]
    pub monitor_type: String,
    pub url: Option<String>,
    pub hostname: Option<String>,
    pub port: Option<i64>,
    #[serde(default = "default_method")]
    pub method: String,
    pub keyword: Option<String>,
    #[serde(default = "default_dns_record_type")]
    pub dns_record_type: String,
    pub dns_server: Option<String>,
    pub expected_value: Option<String>,
    #[serde(default = "default_interval")]
    pub interval_secs: i64,
    #[serde(default = "default_retry_interval")]
    pub retry_interval_secs: i64,
    #[serde(default)]
    pub max_retries: i64,
    #[serde(default = "default_timeout")]
    pub timeout_secs: i64,
    #[serde(default)]
    pub ignore_tls: bool,
    #[serde(default)]
    pub upside_down: bool,
    #[serde(default = "default_statuscodes")]
    pub accepted_statuscodes: String,
    pub cf_access_client_id: Option<String>,
    pub cf_access_client_secret: Option<String>,
    #[serde(default)]
    pub clear_cf_access_auth: bool,
    pub group_id: Option<i64>,
    pub cf_profile_id: Option<i64>,
    pub agent_id: Option<String>,
}

fn default_true() -> bool {
    true
}
fn default_monitor_type() -> String {
    "http".to_string()
}
fn default_method() -> String {
    "GET".to_string()
}
fn default_dns_record_type() -> String {
    "A".to_string()
}
fn default_interval() -> i64 {
    60
}
fn default_retry_interval() -> i64 {
    20
}
fn default_timeout() -> i64 {
    10
}
fn default_statuscodes() -> String {
    "200-299".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct Heartbeat {
    pub id: i64,
    pub monitor_id: i64,
    pub status: i32,
    pub important: bool,
    pub msg: String,
    pub ping_ms: Option<i64>,
    pub duration_secs: i64,
    pub down_count: i64,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UptimeStats {
    pub monitor_id: i64,
    pub uptime_24h: f64,
    pub uptime_30d: f64,
    pub avg_ping_ms: Option<f64>,
    pub last_status: Option<i32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct Notification {
    pub id: i64,
    pub name: String,
    pub provider_type: String,
    pub config_json: String,
    pub active: bool,
    pub is_default: bool,
    pub created_at: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CreateNotificationRequest {
    pub name: String,
    #[serde(default = "default_provider_type")]
    pub provider_type: String,
    pub config: serde_json::Value,
    #[serde(default = "default_true")]
    pub active: bool,
    #[serde(default = "default_true")]
    pub is_default: bool,
}

fn default_provider_type() -> String {
    "webhook".to_string()
}

#[derive(Debug, Clone, FromRow)]
pub struct User {
    pub id: i64,
    pub uuid: String,
    pub username: String,
    pub password_hash: String,
    pub totp_secret: Option<String>,
    pub totp_enabled: bool,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct UserPublic {
    pub id: i64,
    pub username: String,
    pub totp_enabled: bool,
    pub passkeys_count: usize,
    pub created_at: String,
}

#[derive(Debug, Clone, FromRow)]
#[allow(dead_code)]
pub struct Session {
    pub token: String,
    pub user_id: i64,
    pub mfa_verified: bool,
    pub expires_at: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct PasskeyRecord {
    pub id: i64,
    pub user_id: i64,
    pub credential_id: String,
    pub name: String,
    #[serde(skip_serializing)]
    pub passkey_json: String,
    pub created_at: String,
    pub last_used_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct MonitorGroup {
    pub id: i64,
    pub name: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CreateGroupRequest {
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct CfProfile {
    pub id: i64,
    pub name: String,
    pub client_id: String,
    #[serde(skip_serializing)]
    pub client_secret: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CreateCfProfileRequest {
    pub name: String,
    pub client_id: String,
    pub client_secret: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct AgentEnrollToken {
    pub id: i64,
    pub name: String,
    pub token: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CreateAgentTokenRequest {
    pub name: String,
}

#[derive(Debug, Clone, FromRow)]
pub struct AgentRecord {
    pub id: String,
    pub machine_id: String,
    pub hostname: String,
    pub os: String,
    pub kernel: String,
    pub arch: String,
    pub agent_version: String,
    pub token: String,
    pub interval_sec: i64,
    pub last_seen_at: Option<String>,
    pub last_payload_json: Option<String>,
    pub group_id: Option<i64>,
    pub known_apps_json: String,
    pub ignored_apps_json: String,
    pub pending_update_version: Option<String>,
    pub update_status: Option<String>,
    pub update_updated_at: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "event", content = "data")]
pub enum LiveEvent {
    #[serde(rename = "heartbeat")]
    Heartbeat(Heartbeat),
    #[serde(rename = "agent_update")]
    AgentUpdate(serde_json::Value),
}
