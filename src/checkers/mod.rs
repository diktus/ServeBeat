pub mod dns;
pub mod http;
pub mod ping;
pub mod tcp;
pub mod telnet;
pub mod udp;

use anyhow::{anyhow, Result};
use async_trait::async_trait;

use crate::models::Monitor;

#[derive(Debug, Clone)]
pub struct CheckResult {
    pub is_up: bool,
    pub msg: String,
    pub ping_ms: Option<i64>,
}

#[async_trait]
pub trait MonitorChecker: Send + Sync {
    async fn check(&self, monitor: &Monitor) -> Result<CheckResult>;
}

pub async fn run_check(monitor: &Monitor) -> CheckResult {
    let raw = match monitor.monitor_type.as_str() {
        "http" | "keyword" => http::HttpChecker.check(monitor).await,
        "tcp" | "port" => tcp::TcpChecker.check(monitor).await,
        "udp" => udp::UdpChecker.check(monitor).await,
        "dns" => dns::DnsChecker.check(monitor).await,
        "ping" => ping::PingChecker.check(monitor).await,
        "telnet" => telnet::TelnetChecker.check(monitor).await,
        other => Err(anyhow!("Unsupported monitor_type: {other}")),
    };

    let mut result = match raw {
        Ok(res) => res,
        Err(err) => CheckResult {
            is_up: false,
            msg: err.to_string(),
            ping_ms: None,
        },
    };

    if monitor.upside_down {
        result.is_up = !result.is_up;
        result.msg = format!("[Upside Down] {}", result.msg);
    }

    result
}
