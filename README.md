# ServeBeat

Lightweight, self-hosted uptime monitoring service written in Rust.

## Features

- **Monitors**: HTTP/HTTPS, Keyword matching, and TCP port checks (with custom intervals, retries, accepted status code ranges, TLS ignore, and upside-down mode)
- **Live Updates**: Real-time heartbeat stream over WebSocket (`/ws`)
- **Uptime & Latency Stats**: 24-hour and 30-day uptime percentage + average ping latency
- **Notifications**: Extensible provider architecture with built-in JSON Webhook notifications
- **Prometheus Metrics**: Built-in `/metrics` endpoint (`monitor_status`, `monitor_response_time`)
- **Storage**: Embedded SQLite (WAL mode) with automatic migrations and periodic retention cleanup

## Quick Start

### Local (Cargo)

```bash
PORT=3001 DATABASE_URL="sqlite:servebeat.db?mode=rwc" cargo run
```

### Docker Compose

```bash
docker compose up -d --build
```

## Configuration

| Environment Variable | Default | Description |
|---|---|---|
| `HOST` | `0.0.0.0` | Bind address |
| `PORT` | `3001` | HTTP server port |
| `DATABASE_URL` | `sqlite:servebeat.db?mode=rwc` | SQLite database path |
| `RETENTION_DAYS` | `180` | Days to retain heartbeat history |
| `RUST_LOG` | `servebeat=info,tower_http=info` | Tracing log filter |

## API Endpoints

| Method | Path | Description |
|---|---|---|
| `GET` | `/health` | Server health check |
| `GET` | `/metrics` | Prometheus exposition metrics |
| `GET` | `/ws` | WebSocket stream for live heartbeat events |
| `GET` | `/api/monitors` | List all monitors |
| `POST` | `/api/monitors` | Create and start a monitor |
| `GET` | `/api/monitors/{id}` | Get monitor details |
| `DELETE` | `/api/monitors/{id}` | Stop and delete a monitor |
| `POST` | `/api/monitors/{id}/pause` | Pause a monitor |
| `POST` | `/api/monitors/{id}/resume` | Resume a monitor |
| `GET` | `/api/monitors/{id}/heartbeats?limit=50` | List recent heartbeats |
| `GET` | `/api/monitors/{id}/stats` | Get 24h/30d uptime and avg latency |
| `GET` | `/api/notifications` | List notification channels |
| `POST` | `/api/notifications` | Create a notification channel |
| `DELETE` | `/api/notifications/{id}` | Delete a notification channel |

### Example: Create an HTTP Monitor

```bash
curl -X POST http://localhost:3001/api/monitors \
  -H "Content-Type: application/json" \
  -d '{
    "name": "Example Site",
    "monitor_type": "http",
    "url": "https://example.com",
    "interval_secs": 60,
    "max_retries": 2
  }'
```

### Example: Create a Webhook Notification

```bash
curl -X POST http://localhost:3001/api/notifications \
  -H "Content-Type: application/json" \
  -d '{
    "name": "Alerts Webhook",
    "provider_type": "webhook",
    "config": { "url": "https://hooks.example.com/notify" }
  }'
```
