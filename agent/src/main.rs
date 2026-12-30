mod checks;
mod collectors;
mod config;
mod updater;

use std::fs;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, Context, Result};
use reqwest::StatusCode;
use serde::{Deserialize, Serialize};
use sysinfo::System;
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;
use uuid::Uuid;

use crate::checks::ChecksPayload;
use crate::collectors::{SystemCollector, SystemMetrics};
use crate::config::{AgentConfig, ChecksConfig, CollectorsConfig, ServerConfig};

const AGENT_VERSION: &str = env!("CARGO_PKG_VERSION");
const DEFAULT_CONFIG_PATH: &str = "/etc/servebeat/agent.toml";
const MAX_BACKOFF_SECS: u64 = 300;

#[derive(Debug, Default)]
struct CliArgs {
    config_path: PathBuf,
    register: bool,
    endpoint: Option<String>,
    enroll_token: Option<String>,
    dry_run: bool,
    show_version: bool,
    show_help: bool,
}

fn parse_args() -> Result<CliArgs> {
    let mut cli = CliArgs {
        config_path: PathBuf::from(DEFAULT_CONFIG_PATH),
        ..Default::default()
    };

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--config" => {
                let val = args.next().ok_or_else(|| anyhow!("--config requires a path"))?;
                cli.config_path = PathBuf::from(val);
            }
            "--register" => cli.register = true,
            "--endpoint" => {
                cli.endpoint = Some(
                    args.next()
                        .ok_or_else(|| anyhow!("--endpoint requires a URL"))?,
                );
            }
            "--enroll-token" => {
                cli.enroll_token = Some(
                    args.next()
                        .ok_or_else(|| anyhow!("--enroll-token requires a token"))?,
                );
            }
            "--dry-run" => cli.dry_run = true,
            "--version" | "-V" => cli.show_version = true,
            "--help" | "-h" => cli.show_help = true,
            other => return Err(anyhow!("Unknown argument: {other} (use --help)")),
        }
    }

    Ok(cli)
}

#[derive(Debug, Serialize)]
struct RegisterRequest {
    machine_id: String,
    hostname: String,
    os: String,
    kernel: String,
    arch: String,
    agent_version: String,
}

#[derive(Debug, Deserialize)]
struct RegisterResponse {
    agent_id: String,
    agent_token: String,
    interval_sec: u64,
}

#[derive(Debug, Deserialize)]
struct PushCommand {
    action: String,
    #[serde(default)]
    target_version: String,
}

#[derive(Debug, Deserialize)]
struct PushResponse {
    #[serde(default)]
    command: Option<PushCommand>,
}

#[derive(Debug, Serialize)]
struct PushPayload {
    agent_version: String,
    hostname: String,
    timestamp: u64,
    uptime_sec: u64,
    system: SystemMetrics,
    checks: ChecksPayload,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = parse_args()?;

    if cli.show_version {
        println!("servebeat-agent {AGENT_VERSION}");
        return Ok(());
    }

    if cli.show_help {
        println!(
            "servebeat-agent {AGENT_VERSION}\n\n\
             Usage:\n\
               servebeat-agent --register --endpoint https://<server> --enroll-token <token> [--config <path>]\n\
               servebeat-agent [--config <path>]\n\
               servebeat-agent --dry-run [--config <path>]\n\
               servebeat-agent --version\n"
        );
        return Ok(());
    }

    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("servebeat_agent=info")),
        )
        .init();

    if cli.register {
        return run_register(&cli).await;
    }

    if cli.dry_run {
        return run_dry_run(&cli).await;
    }

    run_daemon(&cli).await
}

fn read_machine_id() -> String {
    for path in ["/etc/machine-id", "/var/lib/dbus/machine-id"] {
        if let Ok(raw) = fs::read_to_string(path) {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
    }
    Uuid::new_v4().to_string()
}

async fn run_register(cli: &CliArgs) -> Result<()> {
    let endpoint = cli
        .endpoint
        .as_deref()
        .map(|s| s.trim().trim_end_matches('/').to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("--endpoint is required with --register"))?;

    let enroll_token = cli
        .enroll_token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("--enroll-token is required with --register"))?;

    let hostname = System::host_name().unwrap_or_else(|| "unknown".to_string());
    // Combine /etc/machine-id with hostname so cloned VMs / Armbian images with
    // identical /etc/machine-id do not overwrite each other on the server.
    let machine_id = format!("{}:{}", read_machine_id(), hostname);

    let req_body = RegisterRequest {
        machine_id,
        hostname,
        os: System::long_os_version().unwrap_or_else(|| std::env::consts::OS.to_string()),
        kernel: System::kernel_version().unwrap_or_else(|| "unknown".to_string()),
        arch: std::env::consts::ARCH.to_string(),
        agent_version: AGENT_VERSION.to_string(),
    };

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .user_agent(format!("ServeBeat-Agent/{AGENT_VERSION}"))
        .build()?;

    let url = format!("{endpoint}/api/agent/register");
    info!(url = %url, hostname = %req_body.hostname, "Registering agent with ServeBeat server...");

    let resp = client
        .post(&url)
        .bearer_auth(enroll_token)
        .json(&req_body)
        .send()
        .await
        .with_context(|| format!("Failed to reach {url}"))?;

    if !resp.status().is_success() {
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        return Err(anyhow!("Registration failed (HTTP {status}): {text}"));
    }

    let reg: RegisterResponse = resp.json().await?;
    let cfg = AgentConfig {
        server: ServerConfig {
            endpoint,
            token: reg.agent_token,
            agent_id: Some(reg.agent_id.clone()),
            interval_sec: reg.interval_sec.max(5),
            timeout_sec: 10,
        },
        collectors: CollectorsConfig::default(),
        checks: ChecksConfig::default(),
    };

    cfg.save_secure(&cli.config_path)?;
    info!(
        agent_id = %reg.agent_id,
        config = %cli.config_path.display(),
        "Agent registered and config saved (0600)."
    );
    Ok(())
}

async fn run_dry_run(cli: &CliArgs) -> Result<()> {
    let cfg = if cli.config_path.exists() {
        AgentConfig::load(&cli.config_path)?
    } else {
        AgentConfig::default_dry_run()
    };

    let mut collector = SystemCollector::new();
    // Brief sleep so CPU usage delta is non-zero
    tokio::time::sleep(Duration::from_millis(250)).await;

    let (uptime_sec, system) = collector.collect(&cfg.collectors, &cfg.checks);
    let checks = checks::run_checks(&cfg.checks).await;
    let payload = PushPayload {
        agent_version: AGENT_VERSION.to_string(),
        hostname: System::host_name().unwrap_or_else(|| "unknown".to_string()),
        timestamp: now_unix_secs(),
        uptime_sec,
        system,
        checks,
    };

    println!("{}", serde_json::to_string_pretty(&payload)?);
    Ok(())
}

async fn run_daemon(cli: &CliArgs) -> Result<()> {
    let cfg = AgentConfig::load(&cli.config_path)?;
    let endpoint = cfg.server.endpoint.trim_end_matches('/').to_string();
    if endpoint.is_empty() || cfg.server.token.trim().is_empty() {
        return Err(anyhow!(
            "Missing server.endpoint or server.token in {}",
            cli.config_path.display()
        ));
    }

    let interval_sec = cfg.server.interval_sec.max(5);
    let timeout_sec = cfg.server.timeout_sec.max(2);
    let push_url = format!("{endpoint}/api/agent/push");

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(timeout_sec))
        .user_agent(format!("ServeBeat-Agent/{AGENT_VERSION}"))
        .build()?;

    let mut collector = SystemCollector::new();
    let mut consecutive_failures: u32 = 0;

    info!(
        version = AGENT_VERSION,
        endpoint = %endpoint,
        interval_sec,
        "Starting servebeat-agent daemon (zero open ports)"
    );

    // Allow initial CPU baseline sample
    tokio::time::sleep(Duration::from_millis(250)).await;

    loop {
        let (uptime_sec, system) = collector.collect(&cfg.collectors, &cfg.checks);
        let checks_payload = checks::run_checks(&cfg.checks).await;

        let payload = PushPayload {
            agent_version: AGENT_VERSION.to_string(),
            hostname: System::host_name().unwrap_or_else(|| "unknown".to_string()),
            timestamp: now_unix_secs(),
            uptime_sec,
            system,
            checks: checks_payload,
        };

        let sleep_secs = match client
            .post(&push_url)
            .bearer_auth(&cfg.server.token)
            .json(&payload)
            .send()
            .await
        {
            Ok(resp) if resp.status().is_success() => {
                if consecutive_failures > 0 {
                    info!("Connection to ServeBeat server restored.");
                }
                consecutive_failures = 0;

                if let Ok(body) = resp.json::<PushResponse>().await {
                    if let Some(cmd) = body.command {
                        if cmd.action == "self_update" {
                            let target = if cmd.target_version.trim().is_empty() {
                                "latest".to_string()
                            } else {
                                cmd.target_version.clone()
                            };
                            info!(target = %target, "Received remote self_update command from server");
                            match updater::self_update(&target).await {
                                Ok(()) => {
                                    // Exit cleanly so systemd (Restart=always) launches the new binary
                                    return Ok(());
                                }
                                Err(err) => {
                                    error!(error = %err, "Self-update failed");
                                    let status_url = format!("{endpoint}/api/agent/update-status");
                                    let _ = client
                                        .post(&status_url)
                                        .bearer_auth(&cfg.server.token)
                                        .json(&serde_json::json!({
                                            "status": format!("failed: {err}")
                                        }))
                                        .send()
                                        .await;
                                }
                            }
                        }
                    }
                }

                interval_sec
            }
            Ok(resp) if resp.status() == StatusCode::UNAUTHORIZED => {
                error!(
                    "Server returned 401 Unauthorized (agent token revoked or invalid). \
                     Stopping agent — please re-register with --register."
                );
                return Err(anyhow!("Agent token rejected with 401 Unauthorized"));
            }
            Ok(resp) => {
                consecutive_failures = consecutive_failures.saturating_add(1);
                let backoff = calc_backoff(interval_sec, consecutive_failures);
                warn!(
                    status = %resp.status(),
                    consecutive_failures,
                    next_retry_sec = backoff,
                    "Server returned error on push; backing off"
                );
                backoff
            }
            Err(err) => {
                consecutive_failures = consecutive_failures.saturating_add(1);
                let backoff = calc_backoff(interval_sec, consecutive_failures);
                warn!(
                    error = %err,
                    consecutive_failures,
                    next_retry_sec = backoff,
                    "Failed to push metrics to server; backing off"
                );
                backoff
            }
        };

        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(sleep_secs)) => {}
            _ = tokio::signal::ctrl_c() => {
                info!("Received shutdown signal, exiting servebeat-agent.");
                break;
            }
        }
    }

    Ok(())
}

fn calc_backoff(base_interval: u64, failures: u32) -> u64 {
    let shift = failures.saturating_sub(1).min(4);
    base_interval
        .saturating_mul(1u64 << shift)
        .min(MAX_BACKOFF_SECS)
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
