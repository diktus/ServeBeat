use std::time::{Duration, Instant};

use anyhow::{anyhow, Result};
use async_trait::async_trait;
use tokio::net::TcpStream;
use tokio::time::timeout;

use crate::checkers::{CheckResult, MonitorChecker};
use crate::models::Monitor;

pub struct TcpChecker;

#[async_trait]
impl MonitorChecker for TcpChecker {
    async fn check(&self, monitor: &Monitor) -> Result<CheckResult> {
        let host = monitor
            .hostname
            .as_deref()
            .filter(|h| !h.trim().is_empty())
            .ok_or_else(|| anyhow!("Hostname is required for TCP checks"))?;
        let port = monitor
            .port
            .filter(|&p| (1..=65535).contains(&p))
            .ok_or_else(|| anyhow!("Valid port (1-65535) is required for TCP checks"))?;

        let addr = format!("{host}:{port}");
        let start = Instant::now();
        let dur = Duration::from_secs(monitor.timeout_secs.max(1) as u64);

        match timeout(dur, TcpStream::connect(&addr)).await {
            Ok(Ok(_stream)) => Ok(CheckResult {
                is_up: true,
                msg: format!("TCP connection to {addr} succeeded"),
                ping_ms: Some(start.elapsed().as_millis() as i64),
            }),
            Ok(Err(err)) => Ok(CheckResult {
                is_up: false,
                msg: format!("TCP connect to {addr} failed: {err}"),
                ping_ms: None,
            }),
            Err(_) => Ok(CheckResult {
                is_up: false,
                msg: format!("TCP connect to {addr} timed out after {}s", dur.as_secs()),
                ping_ms: None,
            }),
        }
    }
}
