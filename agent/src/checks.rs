use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::Serialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::process::Command;
use tokio::time::timeout;

use crate::config::ChecksConfig;

#[derive(Debug, Clone, Serialize)]
pub struct ChecksPayload {
    pub interfaces: BTreeMap<String, String>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub wireguard_active_peers: BTreeMap<String, usize>,
    pub services: BTreeMap<String, String>,
    pub containers: Vec<ContainerStatus>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ContainerStatus {
    pub name: String,
    pub state: String,
    pub status: String,
}

pub async fn run_checks(cfg: &ChecksConfig) -> ChecksPayload {
    let (interfaces, wireguard_active_peers) = check_interfaces(cfg).await;
    let services = check_services(cfg).await;
    let containers = check_containers(&cfg.podman_socket).await;

    ChecksPayload {
        interfaces,
        wireguard_active_peers,
        services,
        containers,
    }
}

async fn check_interfaces(cfg: &ChecksConfig) -> (BTreeMap<String, String>, BTreeMap<String, usize>) {
    let mut interfaces = BTreeMap::new();
    let mut wg_peers = BTreeMap::new();

    if cfg.auto_discover_interfaces.is_empty() {
        return (interfaces, wg_peers);
    }

    let Ok(entries) = fs::read_dir("/sys/class/net") else {
        return (interfaces, wg_peers);
    };

    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if !cfg
            .auto_discover_interfaces
            .iter()
            .any(|pat| glob_match(pat, &name))
        {
            continue;
        }

        let operstate = fs::read_to_string(entry.path().join("operstate"))
            .unwrap_or_default()
            .trim()
            .to_lowercase();

        // WireGuard (wg*) and OpenVPN (tun*) interfaces often report operstate="unknown"
        // when up; check IFF_UP (0x1) in /sys/class/net/<iface>/flags as fallback.
        let is_up = if operstate == "up" {
            true
        } else if operstate == "unknown" {
            fs::read_to_string(entry.path().join("flags"))
                .ok()
                .and_then(|s| u32::from_str_radix(s.trim().trim_start_matches("0x"), 16).ok())
                .map(|flags| (flags & 0x1) != 0)
                .unwrap_or(false)
        } else {
            false
        };

        interfaces.insert(name.clone(), if is_up { "up" } else { "down" }.to_string());

        if cfg.wireguard_peers && is_up && name.starts_with("wg") {
            if let Some(count) = count_fresh_wg_peers(&name).await {
                wg_peers.insert(name, count);
            }
        }
    }

    (interfaces, wg_peers)
}

async fn count_fresh_wg_peers(iface: &str) -> Option<usize> {
    let out = timeout(
        Duration::from_secs(3),
        Command::new("wg")
            .args(["show", iface, "latest-handshakes"])
            .output(),
    )
    .await
    .ok()?
    .ok()?;

    if !out.status.success() {
        return None;
    }

    let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let mut active = 0usize;
    for line in stdout.lines() {
        let mut parts = line.split_whitespace();
        let _pubkey = parts.next();
        if let Some(ts_str) = parts.next() {
            if let Ok(ts) = ts_str.parse::<u64>() {
                if ts > 0 && now.saturating_sub(ts) < 180 {
                    active += 1;
                }
            }
        }
    }
    Some(active)
}

async fn check_services(cfg: &ChecksConfig) -> BTreeMap<String, String> {
    let mut results = BTreeMap::new();
    let mut units_to_check: BTreeSet<String> = BTreeSet::new();

    // Always check explicit extra_services
    for svc in &cfg.extra_services {
        let trimmed = svc.trim();
        if !trimmed.is_empty() {
            units_to_check.insert(trimmed.to_string());
        }
    }

    // Discover installed/loaded systemd service units matching auto_discover_services
    if !cfg.auto_discover_services.is_empty() {
        let discovered = list_systemd_services().await;
        for unit in discovered {
            let short = unit.strip_suffix(".service").unwrap_or(&unit);
            if cfg
                .auto_discover_services
                .iter()
                .any(|pat| glob_match(pat, short) || glob_match(pat, &unit))
            {
                units_to_check.insert(short.to_string());
            }
        }
    }

    for unit in units_to_check {
        let status = systemctl_is_active(&unit).await;
        results.insert(unit, status);
    }

    results
}

async fn list_systemd_services() -> Vec<String> {
    let mut found = BTreeSet::new();

    // Active / loaded units (captures template instances like wg-quick@wg0.service)
    if let Ok(Ok(out)) = timeout(
        Duration::from_secs(4),
        Command::new("systemctl")
            .args([
                "list-units",
                "--type=service",
                "--all",
                "--no-legend",
                "--no-pager",
            ])
            .output(),
    )
    .await
    {
        if out.status.success() {
            for line in String::from_utf8_lossy(&out.stdout).lines() {
                if let Some(unit) = line.split_whitespace().next() {
                    let clean = unit.trim_start_matches('●').trim();
                    if clean.ends_with(".service") {
                        found.insert(clean.to_string());
                    }
                }
            }
        }
    }

    // Installed unit files (non-template services)
    if let Ok(Ok(out)) = timeout(
        Duration::from_secs(4),
        Command::new("systemctl")
            .args([
                "list-unit-files",
                "--type=service",
                "--no-legend",
                "--no-pager",
            ])
            .output(),
    )
    .await
    {
        if out.status.success() {
            for line in String::from_utf8_lossy(&out.stdout).lines() {
                if let Some(unit) = line.split_whitespace().next() {
                    if unit.ends_with(".service") && !unit.contains("@.service") {
                        found.insert(unit.to_string());
                    }
                }
            }
        }
    }

    found.into_iter().collect()
}

async fn systemctl_is_active(unit: &str) -> String {
    match timeout(
        Duration::from_secs(3),
        Command::new("systemctl").args(["is-active", unit]).output(),
    )
    .await
    {
        Ok(Ok(out)) => {
            let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if s.is_empty() {
                "unknown".to_string()
            } else {
                s
            }
        }
        _ => "unknown".to_string(),
    }
}

async fn check_containers(socket_path: &str) -> Vec<ContainerStatus> {
    let sock = socket_path.trim();
    if sock.is_empty() || !Path::new(sock).exists() {
        return Vec::new();
    }

    let Ok(Ok(mut stream)) = timeout(Duration::from_secs(3), UnixStream::connect(sock)).await else {
        return Vec::new();
    };

    let req = "GET /v1.40/containers/json?all=true HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    if timeout(Duration::from_secs(3), stream.write_all(req.as_bytes()))
        .await
        .is_err()
    {
        return Vec::new();
    }

    let mut raw = Vec::new();
    if timeout(Duration::from_secs(4), stream.read_to_end(&mut raw))
        .await
        .is_err()
    {
        return Vec::new();
    }

    let text = String::from_utf8_lossy(&raw);
    let Some((headers, body)) = text.split_once("\r\n\r\n") else {
        return Vec::new();
    };

    let json_body = if headers.to_lowercase().contains("transfer-encoding: chunked") {
        decode_chunked(body)
    } else {
        body.to_string()
    };

    let Ok(items) = serde_json::from_str::<Vec<serde_json::Value>>(&json_body) else {
        return Vec::new();
    };

    items
        .into_iter()
        .map(|item| {
            let name = item
                .get("Names")
                .and_then(|v| v.as_array())
                .and_then(|arr| arr.first())
                .and_then(|v| v.as_str())
                .unwrap_or("unknown")
                .trim_start_matches('/')
                .to_string();
            let state = item
                .get("State")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown")
                .to_string();
            let status = item
                .get("Status")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            ContainerStatus { name, state, status }
        })
        .collect()
}

fn decode_chunked(body: &str) -> String {
    let mut out = String::new();
    let mut rest = body;
    while let Some((size_line, after)) = rest.split_once("\r\n") {
        let Ok(size) = usize::from_str_radix(size_line.trim(), 16) else {
            break;
        };
        if size == 0 || after.len() < size {
            break;
        }
        out.push_str(&after[..size]);
        rest = after[size..].strip_prefix("\r\n").unwrap_or("");
    }
    out
}

pub fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_idx, mut match_idx) = (None, 0usize);

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_idx = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if let Some(si) = star_idx {
            pi = si + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }

    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

#[cfg(test)]
mod tests {
    use super::glob_match;

    #[test]
    fn glob_matches_prefixes_and_templates() {
        assert!(glob_match("wg*", "wg0"));
        assert!(glob_match("tun*", "tun0"));
        assert!(glob_match("wg-quick@*", "wg-quick@wg0"));
        assert!(glob_match("caddy", "caddy"));
        assert!(!glob_match("wg*", "eth0"));
    }
}
