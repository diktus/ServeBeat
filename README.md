# ServeBeat

Lightweight, single-binary self-hosted uptime monitoring service written in Rust.

## Features

- **Single Binary**: Embedded Dashboard UI, SQLite (WAL mode) with auto-migrations, and all checkers compiled into one standalone executable — no Docker or Node.js required.
- **Checkers**:
  - `http` / `keyword` — HTTP(S) status code ranges, custom methods, keyword matching, TLS ignore, upside-down mode, and **Cloudflare Access Service Auth** (`CF-Access-Client-Id` / `CF-Access-Client-Secret`)
  - `tcp` — TCP port connectivity
  - `dns` — Async DNS lookups (`A`, `AAAA`, `CNAME`, `MX`, `TXT`, `NS`, custom DNS server, expected record check)
  - `ping` — ICMP ping with RTT parsing
  - `telnet` — Telnet connect with IAC negotiation handling and optional banner matching
- **Authentication & MFA**:
  - Argon2id password hashing + `HttpOnly` DB-backed sessions
  - **TOTP MFA** (Google Authenticator / Authy / 1Password) with built-in QR code generation
  - **Passkeys (WebAuthn / FIDO2)** for both passwordless sign-in and MFA second factor
- **Real-Time Dashboard**: Live heartbeat updates over WebSocket (`/ws`), 24h/30d uptime stats, and heartbeat pill history
- **Notifications**: Extensible provider architecture with built-in JSON Webhook alerts
- **Prometheus Metrics**: Built-in `/metrics` endpoint (`monitor_status`, `monitor_response_time`)

## Quick Install (Linux Single Binary)

Install the latest release binary + `systemd` service automatically:

```bash
curl -fsSL https://github.com/diktus/ServeBeat/releases/latest/download/installer.sh | sudo bash
```

Binary-only (without `systemd`):

```bash
curl -fsSL https://github.com/diktus/ServeBeat/releases/latest/download/installer.sh | sudo bash -s -- --no-systemd
```

Releases & binaries: https://github.com/diktus/ServeBeat/releases

## ServeBeat Agent (`servebeat-agent`)

Lightweight, zero-open-port static musl binary for monitoring host health (CPU, Load, RAM, Disk, Network RX/TX, optional CPU Temp) and local services/interfaces (`wg*`, `tun*`, `systemd`, optional Podman/Docker socket).

1. Open the ServeBeat Dashboard → click **Agents** → **Create Token** to generate an enrollment token (`sb_enroll_...`).
2. Run the one-liner on any target Linux host (`amd64` / `arm64`):

```bash
curl -fsSL https://github.com/diktus/ServeBeat/releases/latest/download/installer-agent.sh | \
  sudo bash -s -- --endpoint https://monitor.example.com --enroll-token sb_enroll_xxxx
```

Test locally without pushing:
```bash
servebeat-agent --dry-run
```

## Build from Source (Single Binary)

```bash
cargo build --release
./target/release/servebeat
```

Then open **http://localhost:3001** in your browser to create the initial admin account.

### Optional systemd Service

```ini
[Unit]
Description=ServeBeat Uptime Monitor
After=network.target

[Service]
ExecStart=/usr/local/bin/servebeat
WorkingDirectory=/var/lib/servebeat
Environment=HOST=0.0.0.0
Environment=PORT=3001
Environment=DATABASE_URL=sqlite:/var/lib/servebeat/servebeat.db?mode=rwc
Environment=WEBAUTHN_RP_ID=monitor.example.com
Environment=WEBAUTHN_RP_ORIGIN=https://monitor.example.com
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

## Configuration

| Environment Variable | Default | Description |
|---|---|---|
| `HOST` | `0.0.0.0` | Bind address |
| `PORT` | `3001` | HTTP server port |
| `DATABASE_URL` | `sqlite:servebeat.db?mode=rwc` | SQLite database path |
| `RETENTION_DAYS` | `180` | Days to retain heartbeat history |
| `WEBAUTHN_RP_ID` | `localhost` | Relying Party ID (domain) for Passkeys |
| `WEBAUTHN_RP_ORIGIN` | `http://localhost:<PORT>` | Full origin URL for Passkeys |
| `RUST_LOG` | `servebeat=info,tower_http=info` | Tracing log filter |

## API Endpoints

### Auth & MFA
- `GET /api/auth/status` — Check setup/auth/MFA state
- `POST /api/auth/setup` — Create initial admin account
- `POST /api/auth/login` / `POST /api/auth/logout`
- `POST /api/auth/mfa/totp` — Verify TOTP code during login
- `POST /api/auth/totp/setup` / `enable` / `disable` — Manage TOTP authenticator
- `GET /api/auth/passkeys` / `DELETE /api/auth/passkeys/{id}` — Manage registered Passkeys
- `POST /api/auth/passkey/register/start` & `finish` — Register a WebAuthn Passkey
- `POST /api/auth/passkey/login/start` & `finish` — Passwordless or MFA Passkey authentication

### Monitoring & Metrics
- `GET /` — Embedded Dashboard UI
- `GET /health` — Server health check
- `GET /metrics` — Prometheus exposition metrics
- `GET /ws` — Live heartbeat WebSocket stream (authenticated)
- `GET/POST /api/monitors`, `GET/PUT/DELETE /api/monitors/{id}`, `POST /api/monitors/{id}/pause|resume|reset`
- `GET/POST /api/groups`, `DELETE /api/groups/{id}`
- `GET/POST /api/cf-profiles`, `DELETE /api/cf-profiles/{id}`
- `GET /api/monitors/{id}/heartbeats?limit=50`, `GET /api/monitors/{id}/stats`
- `GET/POST /api/notifications`, `DELETE /api/notifications/{id}`
