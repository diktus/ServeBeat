use std::time::Duration;

use anyhow::{anyhow, Result};
use async_trait::async_trait;
use lettre::message::Mailbox;
use lettre::transport::smtp::authentication::Credentials;
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};
use serde::Deserialize;

use crate::models::Notification;
use crate::notifications::{AlertMessage, NotificationProvider};

#[derive(Debug, Deserialize)]
pub struct SmtpConfig {
    pub host: String,
    #[serde(default = "default_smtp_port")]
    pub port: u16,
    #[serde(default = "default_security")]
    pub security: String, // "starttls" | "tls" | "none"
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    pub from: String,
    pub to: String, // comma-separated recipient emails
}

fn default_smtp_port() -> u16 {
    587
}

fn default_security() -> String {
    "starttls".to_string()
}

pub struct SmtpProvider;

#[async_trait]
impl NotificationProvider for SmtpProvider {
    async fn send_alert(&self, notification: &Notification, alert: &AlertMessage) -> Result<()> {
        let cfg: SmtpConfig = serde_json::from_str(&notification.config_json)
            .map_err(|e| anyhow!("Invalid SMTP config JSON: {e}"))?;

        let host = cfg.host.trim();
        if host.is_empty() {
            return Err(anyhow!("SMTP host is required"));
        }

        let from_mb: Mailbox = cfg
            .from
            .trim()
            .parse()
            .map_err(|e| anyhow!("Invalid From email '{}': {e}", cfg.from))?;

        let recipients: Vec<Mailbox> = cfg
            .to
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|addr| {
                addr.parse::<Mailbox>()
                    .map_err(|e| anyhow!("Invalid To email '{addr}': {e}"))
            })
            .collect::<Result<Vec<_>>>()?;

        if recipients.is_empty() {
            return Err(anyhow!("At least one recipient email (to) is required"));
        }

        let mut builder = Message::builder()
            .from(from_mb)
            .subject(&alert.title);

        for rcpt in recipients {
            builder = builder.to(rcpt);
        }

        let email = builder
            .body(alert.body.clone())
            .map_err(|e| anyhow!("Failed to build email: {e}"))?;

        let security = cfg.security.trim().to_lowercase();
        let mut transport_builder = match security.as_str() {
            "tls" | "smtps" => AsyncSmtpTransport::<Tokio1Executor>::relay(host)
                .map_err(|e| anyhow!("SMTP TLS relay init failed: {e}"))?
                .port(cfg.port),
            "none" | "plain" => AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(host)
                .port(cfg.port),
            _ => AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(host)
                .map_err(|e| anyhow!("SMTP STARTTLS relay init failed: {e}"))?
                .port(cfg.port),
        }
        .timeout(Some(Duration::from_secs(15)));

        if !cfg.username.trim().is_empty() {
            transport_builder = transport_builder.credentials(Credentials::new(
                cfg.username.trim().to_string(),
                cfg.password.clone(),
            ));
        }

        let mailer = transport_builder.build();
        mailer
            .send(email)
            .await
            .map_err(|e| anyhow!("SMTP send failed: {e}"))?;

        Ok(())
    }
}
