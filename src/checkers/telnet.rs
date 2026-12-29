use std::time::{Duration, Instant};

use anyhow::{anyhow, Result};
use async_trait::async_trait;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

use crate::checkers::{CheckResult, MonitorChecker};
use crate::models::Monitor;

const IAC: u8 = 255;
const DONT: u8 = 254;
const DO: u8 = 253;
const WONT: u8 = 252;
const WILL: u8 = 251;
const SB: u8 = 250;
const SE: u8 = 240;

pub struct TelnetChecker;

#[async_trait]
impl MonitorChecker for TelnetChecker {
    async fn check(&self, monitor: &Monitor) -> Result<CheckResult> {
        let host = monitor
            .hostname
            .as_deref()
            .map(str::trim)
            .filter(|h| !h.is_empty())
            .ok_or_else(|| anyhow!("Hostname is required for Telnet checks"))?;
        let port = monitor.port.unwrap_or(23);
        if !(1..=65535).contains(&port) {
            return Err(anyhow!("Valid port (1-65535) is required for Telnet checks"));
        }

        let addr = format!("{host}:{port}");
        let dur = Duration::from_secs(monitor.timeout_secs.max(1) as u64);
        let start = Instant::now();

        let mut stream = match timeout(dur, TcpStream::connect(&addr)).await {
            Ok(Ok(s)) => s,
            Ok(Err(err)) => {
                return Ok(CheckResult {
                    is_up: false,
                    msg: format!("Telnet connect to {addr} failed: {err}"),
                    ping_ms: None,
                });
            }
            Err(_) => {
                return Ok(CheckResult {
                    is_up: false,
                    msg: format!("Telnet connect to {addr} timed out after {}s", dur.as_secs()),
                    ping_ms: None,
                });
            }
        };

        // Read initial Telnet banner & negotiate IAC commands (short bounded read)
        let mut buf = [0u8; 2048];
        let mut banner = String::new();
        let read_dur = Duration::from_millis(1500).min(dur);

        if let Ok(Ok(n)) = timeout(read_dur, stream.read(&mut buf)).await {
            if n > 0 {
                let (clean, reply) = process_telnet_bytes(&buf[..n]);
                if !reply.is_empty() {
                    let _ = timeout(Duration::from_millis(500), stream.write_all(&reply)).await;
                }
                banner = String::from_utf8_lossy(&clean).trim().to_string();
            }
        }

        let ping_ms = start.elapsed().as_millis() as i64;
        let expected = monitor
            .expected_value
            .as_deref()
            .or(monitor.keyword.as_deref())
            .map(str::trim)
            .filter(|e| !e.is_empty());

        if let Some(exp) = expected {
            if !banner.contains(exp) {
                return Ok(CheckResult {
                    is_up: false,
                    msg: format!("Telnet {addr} banner did not contain '{exp}'"),
                    ping_ms: Some(ping_ms),
                });
            }
        }

        let summary = if banner.is_empty() {
            format!("Telnet {addr} connected")
        } else {
            let first_line = banner.lines().next().unwrap_or("");
            let clipped: String = first_line.chars().take(80).collect();
            format!("Telnet {addr} OK: {clipped}")
        };

        Ok(CheckResult {
            is_up: true,
            msg: summary,
            ping_ms: Some(ping_ms),
        })
    }
}

/// Strips Telnet IAC negotiation bytes from received data and builds
/// minimal WONT/DONT replies for DO/WILL offers.
pub fn process_telnet_bytes(input: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let mut clean = Vec::with_capacity(input.len());
    let mut reply = Vec::new();
    let mut i = 0;

    while i < input.len() {
        if input[i] == IAC && i + 1 < input.len() {
            let cmd = input[i + 1];
            match cmd {
                DO | DONT | WILL | WONT if i + 2 < input.len() => {
                    let opt = input[i + 2];
                    if cmd == DO {
                        reply.extend_from_slice(&[IAC, WONT, opt]);
                    } else if cmd == WILL {
                        reply.extend_from_slice(&[IAC, DONT, opt]);
                    }
                    i += 3;
                }
                SB => {
                    // Skip subnegotiation until IAC SE
                    i += 2;
                    while i + 1 < input.len() {
                        if input[i] == IAC && input[i + 1] == SE {
                            i += 2;
                            break;
                        }
                        i += 1;
                    }
                }
                IAC => {
                    clean.push(IAC);
                    i += 2;
                }
                _ => {
                    i += 2;
                }
            }
        } else {
            clean.push(input[i]);
            i += 1;
        }
    }

    (clean, reply)
}

#[cfg(test)]
mod tests {
    use super::{process_telnet_bytes, DO, DONT, IAC, WILL, WONT};

    #[test]
    fn strips_iac_and_replies_wont_dont() {
        let raw = [IAC, DO, 1, IAC, WILL, 3, b'H', b'i', b'!'];
        let (clean, reply) = process_telnet_bytes(&raw);
        assert_eq!(clean, b"Hi!");
        assert_eq!(reply, vec![IAC, WONT, 1, IAC, DONT, 3]);
    }
}
