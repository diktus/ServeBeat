-- Key-value runtime settings persisted in SQLite (e.g. WebAuthn RP ID / Origin)

CREATE TABLE IF NOT EXISTS setting (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
