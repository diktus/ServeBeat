-- Add grouping and known listening apps tracking to Host Agents

ALTER TABLE agent ADD COLUMN group_id INTEGER REFERENCES monitor_group(id) ON DELETE SET NULL;
ALTER TABLE agent ADD COLUMN known_apps_json TEXT NOT NULL DEFAULT '{}';
CREATE INDEX IF NOT EXISTS idx_agent_group ON agent (group_id);
