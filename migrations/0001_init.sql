-- ServeBeat initial SQLite schema

CREATE TABLE IF NOT EXISTS monitor (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    active INTEGER NOT NULL DEFAULT 1,
    monitor_type TEXT NOT NULL DEFAULT 'http', -- 'http', 'keyword', 'tcp'
    url TEXT,
    hostname TEXT,
    port INTEGER,
    method TEXT NOT NULL DEFAULT 'GET',
    keyword TEXT,
    interval_secs INTEGER NOT NULL DEFAULT 60,
    retry_interval_secs INTEGER NOT NULL DEFAULT 20,
    max_retries INTEGER NOT NULL DEFAULT 0,
    timeout_secs INTEGER NOT NULL DEFAULT 10,
    ignore_tls INTEGER NOT NULL DEFAULT 0,
    upside_down INTEGER NOT NULL DEFAULT 0,
    accepted_statuscodes TEXT NOT NULL DEFAULT '200-299',
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);

CREATE TABLE IF NOT EXISTS heartbeat (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    monitor_id INTEGER NOT NULL,
    status INTEGER NOT NULL, -- 0 = DOWN, 1 = UP, 2 = PENDING, 3 = MAINTENANCE
    important INTEGER NOT NULL DEFAULT 0,
    msg TEXT NOT NULL DEFAULT '',
    ping_ms INTEGER,
    duration_secs INTEGER NOT NULL DEFAULT 0,
    down_count INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    FOREIGN KEY (monitor_id) REFERENCES monitor(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_heartbeat_monitor_time
    ON heartbeat (monitor_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_heartbeat_monitor_important_time
    ON heartbeat (monitor_id, important, created_at DESC);

CREATE TABLE IF NOT EXISTS notification (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    provider_type TEXT NOT NULL DEFAULT 'webhook',
    config_json TEXT NOT NULL,
    active INTEGER NOT NULL DEFAULT 1,
    is_default INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);
