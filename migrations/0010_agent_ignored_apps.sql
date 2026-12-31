-- Per-agent permanently excluded/ignored listening apps (prevents on-demand/dynamic-port re-entry & alert spam)

ALTER TABLE agent ADD COLUMN ignored_apps_json TEXT NOT NULL DEFAULT '[]';
