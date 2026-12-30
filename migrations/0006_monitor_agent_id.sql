-- Link active probe monitors optionally to a registered Host Agent

ALTER TABLE monitor ADD COLUMN agent_id TEXT REFERENCES agent(id) ON DELETE SET NULL;
CREATE INDEX IF NOT EXISTS idx_monitor_agent ON monitor (agent_id);
