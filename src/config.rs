use std::env;

#[derive(Debug, Clone)]
pub struct Config {
    pub host: String,
    pub port: u16,
    pub database_url: String,
    pub retention_days: i64,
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

        Self {
            host,
            port,
            database_url,
            retention_days,
        }
    }
}
