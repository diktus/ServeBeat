use std::time::{Duration, Instant};

use anyhow::{anyhow, Result};
use async_trait::async_trait;
use tokio::process::Command;
use tokio::time::timeout;

use crate::checkers::{CheckResult, MonitorChecker};
use crate::models::Monitor;

pub struct PingChecker;

#[async_trait]
impl MonitorChecker for PingChecker {
    async fn check(&self, monitor: &Monitor) -> Result<CheckResult> {
        let host = monitor
            .hostname
            .as_deref()
            .map(str::trim)
            .filter(|h| !h.is_empty())
            .ok_or_else(|| anyhow!("Hostname is required for Ping checks"))?;

        validate_hostname(host)?;

        let timeout_secs = monitor.timeout_secs.max(1) as u64;
        let start = Instant::now();

        let mut cmd = Command::new("ping");
        #[cfg(target_os = "macos")]
        {
            cmd.args(["-c", "1", "-t", &timeout_secs.to_string(), "--", host]);
        }
        #[cfg(not(target_os = "macos"))]
        {
            cmd.args(["-c", "1", "-W", &timeout_secs.to_string(), "--", host]);
        }

        let output = timeout(Duration::from_secs(timeout_secs + 2), cmd.output())
            .await
            .map_err(|_| anyhow!("Ping to {host} timed out after {timeout_secs}s"))??;

        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);

        if output.status.success() {
            let rtt = parse_ping_rtt_ms(&stdout).unwrap_or_else(|| start.elapsed().as_millis() as i64);
            Ok(CheckResult {
                is_up: true,
                msg: format!("PING {host} OK ({rtt} ms)"),
                ping_ms: Some(rtt),
            })
        } else {
            let detail = stderr.trim();
            let msg = if !detail.is_empty() {
                format!("PING {host} failed: {detail}")
            } else {
                format!("PING {host} unreachable")
            };
            Ok(CheckResult {
                is_up: false,
                msg,
                ping_ms: None,
            })
        }
    }
}

fn validate_hostname(host: &str) -> Result<()> {
    if host.starts_with('-')
        || !host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':'))
    {
        return Err(anyhow!("Invalid hostname for ping: '{host}'"));
    }
    Ok(())
}

pub fn parse_ping_rtt_ms(output: &str) -> Option<i64> {
    for token in output.split_whitespace() {
        if let Some(val) = token.strip_prefix("time=") {
            let num = val.trim_end_matches("ms");
            if let Ok(f) = num.parse::<f64>() {
                return Some(f.round() as i64);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::{parse_ping_rtt_ms, validate_hostname};

    #[test]
    fn parses_linux_ping_output() {
        let sample = "64 bytes from 127.0.0.1: icmp_seq=1 ttl=64 time=0.42 ms";
        assert_eq!(parse_ping_rtt_ms(sample), Some(0));
        let sample2 = "64 bytes from 1.1.1.1: icmp_seq=1 ttl=57 time=14.8 ms";
        assert_eq!(parse_ping_rtt_ms(sample2), Some(15));
    }

    #[test]
    fn rejects_invalid_ping_hostnames() {
        assert!(validate_hostname("1.1.1.1").is_ok());
        assert!(validate_hostname("example.com").is_ok());
        assert!(validate_hostname("::1").is_ok());
        assert!(validate_hostname("-c 100").is_err());
        assert!(validate_hostname("example.com; rm -rf /").is_err());
    }
}
