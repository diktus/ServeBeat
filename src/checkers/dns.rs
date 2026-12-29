use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use anyhow::{anyhow, Result};
use async_trait::async_trait;
use hickory_resolver::config::{NameServerConfig, Protocol, ResolverConfig, ResolverOpts};
use hickory_resolver::proto::rr::RecordType;
use hickory_resolver::TokioAsyncResolver;

use crate::checkers::{CheckResult, MonitorChecker};
use crate::models::Monitor;

pub struct DnsChecker;

#[async_trait]
impl MonitorChecker for DnsChecker {
    async fn check(&self, monitor: &Monitor) -> Result<CheckResult> {
        let hostname = monitor
            .hostname
            .as_deref()
            .map(str::trim)
            .filter(|h| !h.is_empty())
            .ok_or_else(|| anyhow!("Hostname is required for DNS checks"))?;

        let record_type_str = monitor.dns_record_type.trim().to_uppercase();
        let record_type = parse_record_type(&record_type_str)?;

        let mut opts = ResolverOpts::default();
        opts.timeout = Duration::from_secs(monitor.timeout_secs.max(1) as u64);
        opts.attempts = 1;

        let resolver = if let Some(server) = monitor
            .dns_server
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let addr = parse_dns_server(server)?;
            let mut cfg = ResolverConfig::new();
            cfg.add_name_server(NameServerConfig::new(addr, Protocol::Udp));
            cfg.add_name_server(NameServerConfig::new(addr, Protocol::Tcp));
            TokioAsyncResolver::tokio(cfg, opts)
        } else {
            TokioAsyncResolver::tokio(ResolverConfig::default(), opts)
        };

        let start = Instant::now();
        let lookup = resolver.lookup(hostname, record_type).await?;
        let ping_ms = start.elapsed().as_millis() as i64;

        let records: Vec<String> = lookup.iter().map(|r| r.to_string()).collect();
        if records.is_empty() {
            return Ok(CheckResult {
                is_up: false,
                msg: format!("No {record_type_str} records returned for {hostname}"),
                ping_ms: Some(ping_ms),
            });
        }

        if let Some(expected) = monitor
            .expected_value
            .as_deref()
            .map(str::trim)
            .filter(|e| !e.is_empty())
        {
            if !records.iter().any(|r| r.contains(expected)) {
                return Ok(CheckResult {
                    is_up: false,
                    msg: format!(
                        "DNS {record_type_str} resolved [{}], expected '{expected}'",
                        records.join(", ")
                    ),
                    ping_ms: Some(ping_ms),
                });
            }
        }

        Ok(CheckResult {
            is_up: true,
            msg: format!("{record_type_str}: {}", records.join(", ")),
            ping_ms: Some(ping_ms),
        })
    }
}

fn parse_record_type(s: &str) -> Result<RecordType> {
    match s {
        "" | "A" => Ok(RecordType::A),
        "AAAA" => Ok(RecordType::AAAA),
        "CNAME" => Ok(RecordType::CNAME),
        "MX" => Ok(RecordType::MX),
        "TXT" => Ok(RecordType::TXT),
        "NS" => Ok(RecordType::NS),
        "PTR" => Ok(RecordType::PTR),
        "SOA" => Ok(RecordType::SOA),
        "SRV" => Ok(RecordType::SRV),
        other => Err(anyhow!("Unsupported DNS record type: {other}")),
    }
}

fn parse_dns_server(server: &str) -> Result<SocketAddr> {
    if let Ok(addr) = server.parse::<SocketAddr>() {
        return Ok(addr);
    }
    if let Ok(ip) = server.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, 53));
    }
    Err(anyhow!(
        "Invalid DNS server '{server}' (use IP like 1.1.1.1 or IP:port like 8.8.8.8:53)"
    ))
}

#[cfg(test)]
mod tests {
    use super::{parse_dns_server, parse_record_type};
    use hickory_resolver::proto::rr::RecordType;

    #[test]
    fn parses_dns_record_types_and_servers() {
        assert_eq!(parse_record_type("A").unwrap(), RecordType::A);
        assert_eq!(parse_record_type("MX").unwrap(), RecordType::MX);
        assert!(parse_record_type("INVALID").is_err());

        assert_eq!(parse_dns_server("1.1.1.1").unwrap().port(), 53);
        assert_eq!(parse_dns_server("8.8.8.8:5353").unwrap().port(), 5353);
    }
}
