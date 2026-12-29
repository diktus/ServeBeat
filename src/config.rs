use std::env;

#[derive(Debug, Clone)]
pub struct Config {
    pub host: String,
    pub port: u16,
    pub database_url: String,
    pub retention_days: i64,
    pub rp_id: String,
    pub rp_origin: String,
}

impl Config {
    pub fn from_env() -> Self {
        let host = env::var("HOST").unwrap_or_else(|_| "0.0.0.0".to_string());
        let port = env::var("PORT")
            .ok()
            .and_then(|p| p.parse::<u16>().ok())
            .unwrap_or(3001);
        let database_url =
            env::var("DATABASE_URL").unwrap_or_else(|_| "sqlite:servebeat.db?mode=rwc".to_string());
        let retention_days = env::var("RETENTION_DAYS")
            .ok()
            .and_then(|d| d.parse::<i64>().ok())
            .unwrap_or(180);
        let rp_id = env::var("WEBAUTHN_RP_ID").unwrap_or_else(|_| "localhost".to_string());
        let rp_origin = env::var("WEBAUTHN_RP_ORIGIN")
            .unwrap_or_else(|_| format!("http://localhost:{port}"));

        Self {
            host,
            port,
            database_url,
            retention_days,
            rp_id,
            rp_origin,
        }
    }
}
