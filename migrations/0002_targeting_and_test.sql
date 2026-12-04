-- Add OS type, version targeting, and single-device test mode
ALTER TABLE notices ADD COLUMN os_type TEXT NOT NULL DEFAULT 'all';
ALTER TABLE notices ADD COLUMN version_rule TEXT NOT NULL DEFAULT 'all'; -- 'all' | 'lte' | 'neq' | 'eq'
ALTER TABLE notices ADD COLUMN target_version TEXT NOT NULL DEFAULT '';
ALTER TABLE notices ADD COLUMN test_device_id TEXT NOT NULL DEFAULT '';
