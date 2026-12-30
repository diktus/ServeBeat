use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr};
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
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub listen_ports: Vec<ListenPort>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct ListenPort {
    pub port: u16,
    pub proto: String,
    pub addr: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app: Option<String>,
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
    let listen_ports = if cfg.listen_ports {
        collect_listen_ports()
    } else {
        Vec::new()
    };

    ChecksPayload {
        interfaces,
        wireguard_active_peers,
        services,
        containers,
        listen_ports,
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

/// Reads listening TCP (state 0A) and bound/listening UDP (state 07, remote port 0)
/// sockets directly from Linux /proc/net/{tcp,tcp6,udp,udp6} and maps each socket inode
/// to its process name via /proc/<pid>/fd + /proc/<pid>/comm.
pub fn collect_listen_ports() -> Vec<ListenPort> {
    let inode_map = build_socket_inode_map();
    let mut ports = BTreeSet::new();
    for (path, proto, is_v6, is_tcp) in [
        ("/proc/net/tcp", "tcp", false, true),
        ("/proc/net/tcp6", "tcp6", true, true),
        ("/proc/net/udp", "udp", false, false),
        ("/proc/net/udp6", "udp6", true, false),
    ] {
        if let Ok(content) = fs::read_to_string(path) {
            for item in parse_proc_net(&content, proto, is_v6, is_tcp, &inode_map) {
                ports.insert(item);
            }
        }
    }
    ports.into_iter().collect()
}

/// Scans /proc/<pid>/fd/* to map socket:[<inode>] -> process comm name.
fn build_socket_inode_map() -> std::collections::HashMap<u64, String> {
    let mut map = std::collections::HashMap::new();
    let Ok(proc_entries) = fs::read_dir("/proc") else {
        return map;
    };

    for entry in proc_entries.flatten() {
        let name = entry.file_name();
        let Some(pid_str) = name.to_str() else {
            continue;
        };
        if !pid_str.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }

        let fd_dir = entry.path().join("fd");
        let Ok(fds) = fs::read_dir(&fd_dir) else {
            continue;
        };

        let mut comm: Option<String> = None;
        for fd_entry in fds.flatten() {
            let Ok(target) = fs::read_link(fd_entry.path()) else {
                continue;
            };
            let Some(target_str) = target.to_str() else {
                continue;
            };
            if let Some(rest) = target_str.strip_prefix("socket:[") {
                if let Some(inode_str) = rest.strip_suffix(']') {
                    if let Ok(inode) = inode_str.parse::<u64>() {
                        let app_name = comm.get_or_insert_with(|| {
                            fs::read_to_string(entry.path().join("comm"))
                                .map(|s| s.trim().to_string())
                                .unwrap_or_default()
                        });
                        if !app_name.is_empty() {
                            map.entry(inode).or_insert_with(|| app_name.clone());
                        }
                    }
                }
            }
        }
    }

    map
}

pub fn parse_proc_net(
    content: &str,
    proto: &str,
    is_v6: bool,
    is_tcp: bool,
    inode_map: &std::collections::HashMap<u64, String>,
) -> Vec<ListenPort> {
    let mut out = Vec::new();
    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 10 {
            continue;
        }
        let local = cols[1];
        let remote = cols[2];
        let state = cols[3];
        let inode: u64 = cols[9].parse().unwrap_or(0);

        // TCP_LISTEN = "0A"; unconnected listening UDP sockets use "07" with remote port 0000
        let is_listening = if is_tcp {
            state.eq_ignore_ascii_case("0A")
        } else {
            state.eq_ignore_ascii_case("07") && remote.ends_with(":0000")
        };
        if !is_listening {
            continue;
        }

        let Some((ip_hex, port_hex)) = local.split_once(':') else {
            continue;
        };
        let Ok(port) = u16::from_str_radix(port_hex, 16) else {
            continue;
        };
        if port == 0 {
            continue;
        }

        let addr = if is_v6 {
            parse_proc_ipv6(ip_hex).unwrap_or_else(|| "::".to_string())
        } else {
            parse_proc_ipv4(ip_hex).unwrap_or_else(|| "0.0.0.0".to_string())
        };

        let app = if inode > 0 {
            inode_map.get(&inode).cloned()
        } else {
            None
        };

        out.push(ListenPort {
            port,
            proto: proto.to_string(),
            addr,
            app,
        });
    }
    out
}

fn parse_proc_ipv4(hex: &str) -> Option<String> {
    let raw = u32::from_str_radix(hex, 16).ok()?;
    Some(Ipv4Addr::from(raw.to_le_bytes()).to_string())
}

fn parse_proc_ipv6(hex: &str) -> Option<String> {
    if hex.len() != 32 {
        return None;
    }
    let mut bytes = [0u8; 16];
    for chunk in 0..4 {
        let word = u32::from_str_radix(&hex[chunk * 8..(chunk + 1) * 8], 16).ok()?;
        let le = word.to_le_bytes();
        bytes[chunk * 4..chunk * 4 + 4].copy_from_slice(&le);
    }
    Some(Ipv6Addr::from(bytes).to_string())
}

#[cfg(test)]
mod tests {
    use super::{glob_match, parse_proc_net};

    #[test]
    fn glob_matches_prefixes_and_templates() {
        assert!(glob_match("wg*", "wg0"));
        assert!(glob_match("tun*", "tun0"));
        assert!(glob_match("wg-quick@*", "wg-quick@wg0"));
        assert!(glob_match("caddy", "caddy"));
        assert!(!glob_match("wg*", "eth0"));
    }

    #[test]
    fn parses_proc_net_tcp_and_udp_listening_ports() {
        let tcp_sample = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12345
   1: 0100007F:0BB9 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12346
   2: 0100007F:C350 0100007F:0BB9 01 00000000:00000000 00:00000000 00000000     0        0 12347
";
        let mut inodes = std::collections::HashMap::new();
        inodes.insert(12345u64, "sshd".to_string());
        inodes.insert(12346u64, "servebeat".to_string());
        inodes.insert(22222u64, "my-vpn".to_string());
        let ports = parse_proc_net(tcp_sample, "tcp", false, true, &inodes);
        assert_eq!(ports.len(), 2);
        assert_eq!(ports[0].port, 22);
        assert_eq!(ports[0].addr, "0.0.0.0");
        assert_eq!(ports[0].app.as_deref(), Some("sshd"));
        assert_eq!(ports[1].port, 3001);
        assert_eq!(ports[1].addr, "127.0.0.1");
        assert_eq!(ports[1].app.as_deref(), Some("servebeat"));

        let udp_sample = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:CA6C 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 22222
";
        let udp_ports = parse_proc_net(udp_sample, "udp", false, false, &inodes);
        assert_eq!(udp_ports.len(), 1);
        assert_eq!(udp_ports[0].port, 51820);
        assert_eq!(udp_ports[0].proto, "udp");
        assert_eq!(udp_ports[0].app.as_deref(), Some("my-vpn"));
    }
}
