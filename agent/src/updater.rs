use std::env;
use std::fs;
use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use sha2::{Digest, Sha256};
use tracing::info;

const DEFAULT_REPO: &str = "diktus/ServeBeat";

pub async fn self_update(target_version: &str) -> Result<()> {
    let arch = match env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => return Err(anyhow!("Unsupported architecture for self-update: {other}")),
    };

    let repo = env::var("SERVEBEAT_REPO").unwrap_or_else(|_| DEFAULT_REPO.to_string());
    let asset = format!("servebeat-agent-linux-{arch}");
    let ver = target_version.trim();

    let base_url = if ver.is_empty() || ver.eq_ignore_ascii_case("latest") {
        format!("https://github.com/{repo}/releases/latest/download")
    } else {
        let tag = if ver.starts_with('v') {
            ver.to_string()
        } else {
            format!("v{ver}")
        };
        format!("https://github.com/{repo}/releases/download/{tag}")
    };

    let bin_url = format!("{base_url}/{asset}");
    let sum_url = format!("{base_url}/checksums.txt");

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(120))
        .user_agent(concat!("ServeBeat-Agent/", env!("CARGO_PKG_VERSION")))
        .build()?;

    info!(url = %bin_url, "Downloading updated servebeat-agent binary...");
    let bin_resp = client.get(&bin_url).send().await?;
    if !bin_resp.status().is_success() {
        return Err(anyhow!(
            "Failed to download {bin_url} (HTTP {})",
            bin_resp.status()
        ));
    }
    let bytes = bin_resp.bytes().await?;
    if bytes.len() < 100_000 {
        return Err(anyhow!("Downloaded binary is unexpectedly small ({} bytes)", bytes.len()));
    }

    // Verify SHA256 against checksums.txt
    if let Ok(sum_resp) = client.get(&sum_url).send().await {
        if sum_resp.status().is_success() {
            if let Ok(sum_text) = sum_resp.text().await {
                if let Some(expected) = sum_text
                    .lines()
                    .find(|l| l.ends_with(&format!(" {asset}")))
                    .and_then(|l| l.split_whitespace().next())
                {
                    let mut hasher = Sha256::new();
                    hasher.update(&bytes);
                    let actual = hex::encode(hasher.finalize());
                    if !actual.eq_ignore_ascii_case(expected) {
                        return Err(anyhow!(
                            "SHA256 mismatch for {asset}: expected {expected}, got {actual}"
                        ));
                    }
                    info!("SHA256 checksum verified for {asset}");
                }
            }
        }
    }

    let current_exe = env::current_exe().context("Failed to locate current executable")?;
    let real_exe = fs::canonicalize(&current_exe).unwrap_or(current_exe);
    let parent = real_exe
        .parent()
        .ok_or_else(|| anyhow!("Cannot determine parent directory of executable"))?;
    let tmp_path = parent.join(".servebeat-agent.update.tmp");

    fs::write(&tmp_path, &bytes).with_context(|| {
        format!(
            "Cannot write temp binary at {} (ensure directory is writable by agent user)",
            tmp_path.display()
        )
    })?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o755))?;
    }

    fs::rename(&tmp_path, &real_exe).with_context(|| {
        let _ = fs::remove_file(&tmp_path);
        format!("Failed to atomically replace {}", real_exe.display())
    })?;

    info!(path = %real_exe.display(), "Self-update complete; exiting for systemd restart.");
    Ok(())
}
