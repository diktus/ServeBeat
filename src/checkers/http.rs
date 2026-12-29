use std::str::FromStr;
use std::time::{Duration, Instant};

use anyhow::{anyhow, Result};
use async_trait::async_trait;
use reqwest::Method;

use crate::checkers::{CheckResult, MonitorChecker};
use crate::models::Monitor;

pub struct HttpChecker;

#[async_trait]
impl MonitorChecker for HttpChecker {
    async fn check(&self, monitor: &Monitor) -> Result<CheckResult> {
        let url = monitor
            .url
            .as_deref()
            .filter(|u| !u.trim().is_empty())
            .ok_or_else(|| anyhow!("Monitor URL is required for HTTP/keyword checks"))?;

        let method = Method::from_str(&monitor.method.to_uppercase())
            .map_err(|e| anyhow!("Invalid HTTP method '{}': {e}", monitor.method))?;

        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(monitor.timeout_secs.max(1) as u64))
            .danger_accept_invalid_certs(monitor.ignore_tls)
            .user_agent(concat!("ServeBeat/", env!("CARGO_PKG_VERSION")))
            .build()?;

        let mut req_builder = client.request(method, url);

        if let (Some(cf_id), Some(cf_secret)) = (
            monitor
                .cf_access_client_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty()),
            monitor
                .cf_access_client_secret
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty()),
        ) {
            req_builder = req_builder
                .header("CF-Access-Client-Id", cf_id)
                .header("CF-Access-Client-Secret", cf_secret);
        }

        let start = Instant::now();
        let resp = req_builder.send().await?;
        let status_code = resp.status().as_u16();
        let body = if monitor.monitor_type == "keyword"
            || !is_status_accepted(status_code, &monitor.accepted_statuscodes)
        {
            resp.text().await.unwrap_or_default()
        } else {
            String::new()
        };
        let ping_ms = start.elapsed().as_millis() as i64;

        if !is_status_accepted(status_code, &monitor.accepted_statuscodes) {
            let snippet: String = body
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
                .chars()
                .take(120)
                .collect();
            let msg = if snippet.is_empty() {
                format!(
                    "HTTP {status_code} not in accepted range ({})",
                    monitor.accepted_statuscodes
                )
            } else {
                format!("HTTP {status_code}: {snippet}")
            };
            return Ok(CheckResult {
                is_up: false,
                msg,
                ping_ms: Some(ping_ms),
            });
        }

        if monitor.monitor_type == "keyword" {
            let keyword = monitor.keyword.as_deref().unwrap_or("");
            if !keyword.is_empty() && !body.contains(keyword) {
                return Ok(CheckResult {
                    is_up: false,
                    msg: format!("HTTP {status_code}, but keyword '{keyword}' not found"),
                    ping_ms: Some(ping_ms),
                });
            }
        }

        Ok(CheckResult {
            is_up: true,
            msg: format!("{status_code} - OK"),
            ping_ms: Some(ping_ms),
        })
    }
}

pub fn is_status_accepted(code: u16, spec: &str) -> bool {
    for part in spec.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        if let Some((start, end)) = part.split_once('-') {
            if let (Ok(s), Ok(e)) = (start.trim().parse::<u16>(), end.trim().parse::<u16>()) {
                if code >= s && code <= e {
                    return true;
                }
            }
        } else if let Ok(exact) = part.parse::<u16>() {
            if code == exact {
                return true;
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::is_status_accepted;

    #[test]
    fn parses_status_ranges_and_exact_codes() {
        assert!(is_status_accepted(200, "200-299"));
        assert!(is_status_accepted(204, "200-299"));
        assert!(!is_status_accepted(500, "200-299"));
        assert!(is_status_accepted(301, "200-299, 301, 302"));
        assert!(!is_status_accepted(404, "200-299, 301, 302"));
    }
}
