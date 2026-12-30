-- Remote agent self-update tracking

ALTER TABLE agent ADD COLUMN pending_update_version TEXT;
ALTER TABLE agent ADD COLUMN update_status TEXT;
ALTER TABLE agent ADD COLUMN update_updated_at TEXT;
