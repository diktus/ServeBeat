-- Add Cloudflare Access Service Token authentication fields to monitor

ALTER TABLE monitor ADD COLUMN cf_access_client_id TEXT;
ALTER TABLE monitor ADD COLUMN cf_access_client_secret TEXT;
