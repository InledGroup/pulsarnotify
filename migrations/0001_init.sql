-- Pulsar OS Global Notices & Analytics D1 Schema
CREATE TABLE IF NOT EXISTS notices (
    id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    markdown_body TEXT NOT NULL,
    image_url TEXT DEFAULT '',
    actions_json TEXT NOT NULL DEFAULT '[]',
    target_type TEXT NOT NULL DEFAULT 'all', -- 'all' | 'not_clicked' | 'clicked_action'
    target_notice_id TEXT DEFAULT '',
    target_action_id TEXT DEFAULT '',
    branch TEXT NOT NULL DEFAULT 'all',
    active INTEGER NOT NULL DEFAULT 1,
    created_at INTEGER NOT NULL,
    expires_at INTEGER DEFAULT NULL
);

CREATE TABLE IF NOT EXISTS notice_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    notice_id TEXT NOT NULL,
    device_id TEXT NOT NULL,
    event_type TEXT NOT NULL, -- 'view' | 'click' | 'dismiss'
    action_id TEXT NOT NULL DEFAULT '',
    os_version TEXT DEFAULT '',
    branch TEXT DEFAULT '',
    created_at INTEGER NOT NULL,
    UNIQUE(notice_id, device_id, event_type, action_id)
);

CREATE INDEX IF NOT EXISTS idx_notices_active ON notices(active, created_at);
CREATE INDEX IF NOT EXISTS idx_events_notice ON notice_events(notice_id, event_type, action_id);
CREATE INDEX IF NOT EXISTS idx_events_device ON notice_events(device_id, notice_id);
