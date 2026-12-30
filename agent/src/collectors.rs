use std::fs;
use std::time::Instant;

use serde::Serialize;
use sysinfo::{Disks, Networks, System};

use crate::config::{ChecksConfig, CollectorsConfig};

#[derive(Debug, Clone, Serialize)]
pub struct SystemMetrics {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpu_percent: Option<f32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub load_avg: Option<[f64; 3]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ram_used_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ram_available_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ram_total_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub swap_used_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub swap_total_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub disks: Vec<DiskMetric>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub net: Option<NetMetric>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpu_temp_c: Option<f32>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DiskMetric {
    pub mount: String,
    pub used_percent: f64,
    pub free_bytes: u64,
    pub total_bytes: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct NetMetric {
    pub rx_bytes_per_sec: u64,
    pub tx_bytes_per_sec: u64,
}

pub struct SystemCollector {
    sys: System,
    disks: Disks,
    networks: Networks,
    last_net_sample: Option<(Instant, u64, u64)>,
}

const PSEUDO_FS_TYPES: &[&str] = &[
    "tmpfs",
    "devtmpfs",
    "squashfs",
    "overlay",
    "proc",
    "sysfs",
    "cgroup",
    "cgroup2",
    "autofs",
    "devpts",
    "mqueue",
    "fusectl",
    "debugfs",
    "tracefs",
    "securityfs",
    "pstore",
    "nsfs",
    "ramfs",
    "hugetlbfs",
    "configfs",
    "efivarfs",
    "binfmt_misc",
];

impl SystemCollector {
    pub fn new() -> Self {
        let mut sys = System::new();
        sys.refresh_cpu_usage();
        sys.refresh_memory();
        let disks = Disks::new_with_refreshed_list();
        let networks = Networks::new_with_refreshed_list();
        let (rx, tx) = sum_physical_net_bytes(&networks);

        Self {
            sys,
            disks,
            networks,
            last_net_sample: Some((Instant::now(), rx, tx)),
        }
    }

    pub fn collect(&mut self, cfg: &CollectorsConfig, checks: &ChecksConfig) -> (u64, SystemMetrics) {
        let uptime_sec = System::uptime();

        let (cpu_percent, load_avg) = if cfg.cpu {
            self.sys.refresh_cpu_usage();
            let cpu = (self.sys.global_cpu_usage() * 10.0).round() / 10.0;
            let la = System::load_average();
            (
                Some(cpu),
                Some([
                    round2(la.one),
                    round2(la.five),
                    round2(la.fifteen),
                ]),
            )
        } else {
            (None, None)
        };

        let (ram_used_bytes, ram_available_bytes, ram_total_bytes, swap_used_bytes, swap_total_bytes) =
            if cfg.memory {
                self.sys.refresh_memory();
                (
                    Some(self.sys.used_memory()),
                    Some(self.sys.available_memory()),
                    Some(self.sys.total_memory()),
                    Some(self.sys.used_swap()),
                    Some(self.sys.total_swap()),
                )
            } else {
                (None, None, None, None, None)
            };

        let disks = if cfg.disks {
            self.disks.refresh(true);
            let mut seen_mounts = std::collections::HashSet::new();
            let mut seen_devices = std::collections::HashSet::new();
            let mut out = Vec::new();
            for disk in self.disks.list() {
                let fs_type = disk.file_system().to_string_lossy().to_lowercase();
                if PSEUDO_FS_TYPES.contains(&fs_type.as_str()) {
                    continue;
                }
                let dev_name = disk.name().to_string_lossy().to_string();
                if dev_name.starts_with("/dev/loop") {
                    continue;
                }
                let mount = disk.mount_point().to_string_lossy().to_string();
                if mount.starts_with("/var/lib/docker/")
                    || mount.starts_with("/var/lib/containers/")
                    || mount.starts_with("/snap/")
                    || mount.starts_with("/run/")
                {
                    continue;
                }
                if checks.ignore_mounts.iter().any(|m| m == &mount) {
                    continue;
                }
                if !seen_mounts.insert(mount.clone()) {
                    continue;
                }
                if !dev_name.is_empty() && !seen_devices.insert(dev_name) {
                    continue;
                }
                let total = disk.total_space();
                if total == 0 {
                    continue;
                }
                let free = disk.available_space();
                let used = total.saturating_sub(free);
                let used_pct = round1((used as f64 / total as f64) * 100.0);
                out.push(DiskMetric {
                    mount,
                    used_percent: used_pct,
                    free_bytes: free,
                    total_bytes: total,
                });
            }
            out
        } else {
            Vec::new()
        };

        let net = if cfg.network {
            self.networks.refresh(true);
            let (rx, tx) = sum_physical_net_bytes(&self.networks);
            let now = Instant::now();
            let metric = if let Some((prev_t, prev_rx, prev_tx)) = self.last_net_sample {
                let dt = now.duration_since(prev_t).as_secs_f64().max(0.001);
                let drx = rx.saturating_sub(prev_rx);
                let dtx = tx.saturating_sub(prev_tx);
                NetMetric {
                    rx_bytes_per_sec: (drx as f64 / dt).round() as u64,
                    tx_bytes_per_sec: (dtx as f64 / dt).round() as u64,
                }
            } else {
                NetMetric {
                    rx_bytes_per_sec: 0,
                    tx_bytes_per_sec: 0,
                }
            };
            self.last_net_sample = Some((now, rx, tx));
            Some(metric)
        } else {
            None
        };

        let cpu_temp_c = if cfg.temperature {
            read_cpu_temperature_c()
        } else {
            None
        };

        (
            uptime_sec,
            SystemMetrics {
                cpu_percent,
                load_avg,
                ram_used_bytes,
                ram_available_bytes,
                ram_total_bytes,
                swap_used_bytes,
                swap_total_bytes,
                disks,
                net,
                cpu_temp_c,
            },
        )
    }
}

fn sum_physical_net_bytes(networks: &Networks) -> (u64, u64) {
    let mut rx: u64 = 0;
    let mut tx: u64 = 0;
    for (name, data) in networks.iter() {
        if is_virtual_iface(name) {
            continue;
        }
        rx = rx.saturating_add(data.total_received());
        tx = tx.saturating_add(data.total_transmitted());
    }
    (rx, tx)
}

fn is_virtual_iface(name: &str) -> bool {
    name == "lo"
        || name.starts_with("veth")
        || name.starts_with("docker")
        || name.starts_with("br-")
        || name.starts_with("virbr")
        || name.starts_with("podman")
        || name.starts_with("cni")
}

fn read_cpu_temperature_c() -> Option<f32> {
    let entries = fs::read_dir("/sys/class/thermal").ok()?;
    let mut max_temp: Option<f32> = None;
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if !name.starts_with("thermal_zone") {
            continue;
        }
        let temp_path = entry.path().join("temp");
        if let Ok(raw) = fs::read_to_string(temp_path) {
            if let Ok(milli) = raw.trim().parse::<f32>() {
                let c = if milli > 1000.0 { milli / 1000.0 } else { milli };
                if (0.0..150.0).contains(&c) {
                    max_temp = Some(match max_temp {
                        Some(prev) => prev.max(c),
                        None => c,
                    });
                }
            }
        }
    }
    max_temp.map(|t| (t * 10.0).round() / 10.0)
}

fn round1(v: f64) -> f64 {
    (v * 10.0).round() / 10.0
}

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}
