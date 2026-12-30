use std::io::ErrorKind;
use std::time::{Duration, Instant};

use anyhow::{anyhow, Result};
use async_trait::async_trait;
use tokio::net::UdpSocket;
use tokio::time::timeout;

use crate::checkers::{CheckResult, MonitorChecker};
use crate::models::Monitor;

pub struct UdpChecker;

#[async_trait]
impl MonitorChecker for UdpChecker {
    async fn check(&self, monitor: &Monitor) -> Result<CheckResult> {
        let host = monitor
            .hostname
            .as_deref()
            .map(str::trim)
            .filter(|h| !h.is_empty())
            .ok_or_else(|| anyhow!("Hostname is required for UDP checks"))?;
        let port = monitor
            .port
            .filter(|&p| (1..=65535).contains(&p))
            .ok_or_else(|| anyhow!("Valid port (1-65535) is required for UDP checks"))?;

        let target = format!("{host}:{port}");
        let dur = Duration::from_secs(monitor.timeout_secs.max(1) as u64).min(Duration::from_secs(5));

        let bind_addr = if host.contains(':') { "[::]:0" } else { "0.0.0.0:0" };
        let socket = UdpSocket::bind(bind_addr).await?;
        socket.connect(&target).await?;

        let start = Instant::now();
        socket.send(b"\x00").await?;

        let mut buf = [0u8; 1024];
        match timeout(dur, socket.recv(&mut buf)).await {
            Ok(Ok(n)) => {
                let ping_ms = start.elapsed().as_millis() as i64;
                let text = String::from_utf8_lossy(&buf[..n]).trim().to_string();
                if let Some(exp) = monitor
                    .expected_value
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    if !text.contains(exp) {
                        return Ok(CheckResult {
                            is_up: false,
                            msg: format!("UDP {target} reply did not contain '{exp}'"),
                            ping_ms: Some(ping_ms),
                        });
                    }
                }
                Ok(CheckResult {
                    is_up: true,
                    msg: format!("UDP {target} responded ({n} bytes)"),
                    ping_ms: Some(ping_ms),
                })
            }
            Ok(Err(err)) if err.kind() == ErrorKind::ConnectionRefused => Ok(CheckResult {
                is_up: false,
                msg: format!("UDP {target} closed (ICMP port unreachable)"),
                ping_ms: None,
            }),
            Ok(Err(err)) => Ok(CheckResult {
                is_up: false,
                msg: format!("UDP {target} error: {err}"),
                ping_ms: None,
            }),
            Err(_) => {
                // If expected_value was requested, no reply means failure;
                // otherwise no ICMP unreachable means UDP port is open|filtered.
                if monitor
                    .expected_value
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .is_some()
                {
                    Ok(CheckResult {
                        is_up: false,
                        msg: format!("UDP {target} timed out waiting for expected reply"),
                        ping_ms: None,
                    })
                } else {
                    Ok(CheckResult {
                        is_up: true,
                        msg: format!("UDP {target} open|filtered (no ICMP error)"),
                        ping_ms: Some(start.elapsed().as_millis() as i64),
                    })
                }
            }
        }
    }
}
