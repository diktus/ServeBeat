-- Monitor Groups and Reusable Cloudflare Access Token Profiles

CREATE TABLE IF NOT EXISTS monitor_group (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);

CREATE TABLE IF NOT EXISTS cf_profile (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    client_id TEXT NOT NULL,
    client_secret TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);

ALTER TABLE monitor ADD COLUMN group_id INTEGER REFERENCES monitor_group(id) ON DELETE SET NULL;
ALTER TABLE monitor ADD COLUMN cf_profile_id INTEGER REFERENCES cf_profile(id) ON DELETE SET NULL;
