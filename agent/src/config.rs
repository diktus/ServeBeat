use std::fs;
use std::path::Path;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentConfig {
    pub server: ServerConfig,
    #[serde(default)]
    pub collectors: CollectorsConfig,
    #[serde(default)]
    pub checks: ChecksConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerConfig {
    pub endpoint: String,
    pub token: String,
    #[serde(default)]
    pub agent_id: Option<String>,
    #[serde(default = "default_interval")]
    pub interval_sec: u64,
    #[serde(default = "default_timeout")]
    pub timeout_sec: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CollectorsConfig {
    #[serde(default = "default_true")]
    pub cpu: bool,
    #[serde(default = "default_true")]
    pub memory: bool,
    #[serde(default = "default_true")]
    pub disks: bool,
    #[serde(default = "default_true")]
    pub network: bool,
    #[serde(default)]
    pub temperature: bool,
}

impl Default for CollectorsConfig {
    fn default() -> Self {
        Self {
            cpu: true,
            memory: true,
            disks: true,
            network: true,
            temperature: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChecksConfig {
    #[serde(default = "default_interfaces")]
    pub auto_discover_interfaces: Vec<String>,
    #[serde(default = "default_services")]
    pub auto_discover_services: Vec<String>,
    #[serde(default)]
    pub extra_services: Vec<String>,
    #[serde(default = "default_ignore_mounts")]
    pub ignore_mounts: Vec<String>,
    #[serde(default)]
    pub podman_socket: String,
    #[serde(default)]
    pub wireguard_peers: bool,
    #[serde(default = "default_true")]
    pub listen_ports: bool,
}

impl Default for ChecksConfig {
    fn default() -> Self {
        Self {
            auto_discover_interfaces: default_interfaces(),
            auto_discover_services: default_services(),
            extra_services: Vec::new(),
            ignore_mounts: default_ignore_mounts(),
            podman_socket: String::new(),
            wireguard_peers: false,
            listen_ports: true,
        }
    }
}

fn default_true() -> bool {
    true
}
fn default_interval() -> u64 {
    30
}
fn default_timeout() -> u64 {
    10
}
fn default_interfaces() -> Vec<String> {
    vec!["wg*".to_string(), "tun*".to_string()]
}
fn default_services() -> Vec<String> {
    vec![
        "caddy".to_string(),
        "stalwart".to_string(),
        "nginx".to_string(),
        "openvpn*".to_string(),
        "wg-quick@*".to_string(),
        "podman".to_string(),
        "docker".to_string(),
    ]
}
fn default_ignore_mounts() -> Vec<String> {
    vec!["/boot".to_string(), "/boot/efi".to_string()]
}

impl AgentConfig {
    pub fn default_dry_run() -> Self {
        Self {
            server: ServerConfig {
                endpoint: String::new(),
                token: String::new(),
                agent_id: None,
                interval_sec: default_interval(),
                timeout_sec: default_timeout(),
            },
            collectors: CollectorsConfig::default(),
            checks: ChecksConfig::default(),
        }
    }

    pub fn load(path: &Path) -> Result<Self> {
        let raw = fs::read_to_string(path)
            .with_context(|| format!("Failed to read config file {}", path.display()))?;
        let cfg: Self = toml::from_str(&raw)
            .with_context(|| format!("Failed to parse TOML config {}", path.display()))?;
        Ok(cfg)
    }

    pub fn save_secure(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).with_context(|| {
                    format!("Failed to create config directory {}", parent.display())
                })?;
            }
        }
        let body = toml::to_string_pretty(self)?;
        fs::write(path, body)
            .with_context(|| format!("Failed to write config file {}", path.display()))?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(0o600)).with_context(|| {
                format!("Failed to set 0600 permissions on {}", path.display())
            })?;
        }

        Ok(())
    }
}
