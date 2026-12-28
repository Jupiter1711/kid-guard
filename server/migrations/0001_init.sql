CREATE TABLE IF NOT EXISTS parents (
    id INTEGER NOT NULL,
    email VARCHAR(254) NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    role VARCHAR(16) NOT NULL,
    failed_logins INTEGER NOT NULL,
    locked_until DATETIME,
    totp_secret VARCHAR(64),
    created_at DATETIME NOT NULL,
    PRIMARY KEY (id),
    UNIQUE (email)
);

CREATE TABLE IF NOT EXISTS children (
    id INTEGER NOT NULL,
    parent_id INTEGER NOT NULL,
    name VARCHAR(50) NOT NULL,
    birth_year INTEGER,
    created_at DATETIME NOT NULL,
    PRIMARY KEY (id),
    FOREIGN KEY(parent_id) REFERENCES parents (id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS ix_children_parent_id ON children (parent_id);

CREATE TABLE IF NOT EXISTS web_sessions (
    token_hash VARCHAR(64) NOT NULL,
    parent_id INTEGER NOT NULL,
    csrf_token VARCHAR(64) NOT NULL,
    created_at DATETIME NOT NULL,
    expires_at DATETIME NOT NULL,
    ip VARCHAR(45),
    PRIMARY KEY (token_hash),
    FOREIGN KEY(parent_id) REFERENCES parents (id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS ix_web_sessions_parent_id ON web_sessions (parent_id);

CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER NOT NULL,
    ts DATETIME NOT NULL,
    parent_id INTEGER,
    child_id INTEGER,
    ip VARCHAR(45),
    action VARCHAR(40) NOT NULL,
    old_value TEXT,
    new_value TEXT,
    PRIMARY KEY (id),
    FOREIGN KEY(parent_id) REFERENCES parents (id) ON DELETE SET NULL,
    FOREIGN KEY(child_id) REFERENCES children (id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS ix_audit_log_child_id ON audit_log (child_id);

CREATE INDEX IF NOT EXISTS ix_audit_log_ts ON audit_log (ts);

CREATE TABLE IF NOT EXISTS child_view_tokens (
    token_hash VARCHAR(64) NOT NULL,
    child_id INTEGER NOT NULL,
    kind VARCHAR(8) NOT NULL,
    expires_at DATETIME NOT NULL,
    PRIMARY KEY (token_hash),
    FOREIGN KEY(child_id) REFERENCES children (id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS devices (
    id VARCHAR(40) NOT NULL,
    child_id INTEGER NOT NULL,
    name VARCHAR(64) NOT NULL,
    fingerprint_hash VARCHAR(64) NOT NULL,
    enrolled_at DATETIME NOT NULL,
    last_seen_at DATETIME,
    revoked_at DATETIME,
    PRIMARY KEY (id),
    FOREIGN KEY(child_id) REFERENCES children (id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS ix_devices_child_id ON devices (child_id);

CREATE TABLE IF NOT EXISTS pairing_codes (
    code_hash VARCHAR(64) NOT NULL,
    child_id INTEGER NOT NULL,
    expires_at DATETIME NOT NULL,
    used_at DATETIME,
    PRIMARY KEY (code_hash),
    FOREIGN KEY(child_id) REFERENCES children (id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS policies (
    id INTEGER NOT NULL,
    child_id INTEGER NOT NULL,
    version INTEGER NOT NULL,
    body_json TEXT NOT NULL,
    created_at DATETIME NOT NULL,
    created_by INTEGER,
    PRIMARY KEY (id),
    UNIQUE (child_id, version),
    FOREIGN KEY(child_id) REFERENCES children (id) ON DELETE CASCADE,
    FOREIGN KEY(created_by) REFERENCES parents (id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS ix_policies_child_id ON policies (child_id);

CREATE TABLE IF NOT EXISTS child_requests (
    id INTEGER NOT NULL,
    device_id VARCHAR(40) NOT NULL,
    child_id INTEGER NOT NULL,
    client_id VARCHAR(36) NOT NULL,
    kind VARCHAR(16) NOT NULL,
    minutes INTEGER,
    subject VARCHAR(253),
    reason_enc TEXT NOT NULL,
    state VARCHAR(8) NOT NULL,
    granted_minutes INTEGER,
    message_enc TEXT,
    created_at DATETIME NOT NULL,
    decided_at DATETIME,
    PRIMARY KEY (id),
    UNIQUE (device_id, client_id),
    FOREIGN KEY(device_id) REFERENCES devices (id) ON DELETE CASCADE,
    FOREIGN KEY(child_id) REFERENCES children (id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS ix_child_requests_child_id ON child_requests (child_id);

CREATE TABLE IF NOT EXISTS commands (
    id INTEGER NOT NULL,
    device_id VARCHAR(40) NOT NULL,
    type VARCHAR(16) NOT NULL,
    value INTEGER,
    created_at DATETIME NOT NULL,
    acked_at DATETIME,
    PRIMARY KEY (id),
    FOREIGN KEY(device_id) REFERENCES devices (id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS ix_commands_device_id ON commands (device_id);

CREATE TABLE IF NOT EXISTS daily_usage (
    device_id VARCHAR(40) NOT NULL,
    day DATE NOT NULL,
    child_id INTEGER NOT NULL,
    used_sec INTEGER NOT NULL,
    PRIMARY KEY (device_id, day),
    FOREIGN KEY(device_id) REFERENCES devices (id) ON DELETE CASCADE,
    FOREIGN KEY(child_id) REFERENCES children (id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS ix_daily_usage_child_id ON daily_usage (child_id);

CREATE TABLE IF NOT EXISTS device_security_log (
    id INTEGER NOT NULL,
    ts DATETIME NOT NULL,
    device_id VARCHAR(40) NOT NULL,
    child_id INTEGER NOT NULL,
    type VARCHAR(20) NOT NULL,
    value INTEGER,
    PRIMARY KEY (id),
    FOREIGN KEY(device_id) REFERENCES devices (id) ON DELETE CASCADE,
    FOREIGN KEY(child_id) REFERENCES children (id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS ix_security_child_ts ON device_security_log (child_id, ts);

CREATE TABLE IF NOT EXISTS device_status (
    device_id VARCHAR(40) NOT NULL,
    state VARCHAR(8) NOT NULL,
    used_sec_today INTEGER NOT NULL,
    policy_version INTEGER NOT NULL,
    clock_skew_sec INTEGER NOT NULL,
    updated_at DATETIME NOT NULL,
    PRIMARY KEY (device_id),
    FOREIGN KEY(device_id) REFERENCES devices (id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS device_tokens (
    id INTEGER NOT NULL,
    device_id VARCHAR(40) NOT NULL,
    kind VARCHAR(8) NOT NULL,
    token_hash VARCHAR(64) NOT NULL,
    expires_at DATETIME NOT NULL,
    revoked_at DATETIME,
    PRIMARY KEY (id),
    FOREIGN KEY(device_id) REFERENCES devices (id) ON DELETE CASCADE,
    UNIQUE (token_hash)
);

CREATE INDEX IF NOT EXISTS ix_device_tokens_device_id ON device_tokens (device_id);

CREATE TABLE IF NOT EXISTS event_receipts (
    device_id VARCHAR(40) NOT NULL,
    event_id VARCHAR(36) NOT NULL,
    received_at DATETIME NOT NULL,
    PRIMARY KEY (device_id, event_id),
    FOREIGN KEY(device_id) REFERENCES devices (id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS ix_event_receipts_received_at ON event_receipts (received_at);

CREATE TABLE IF NOT EXISTS events (
    id INTEGER NOT NULL,
    ts DATETIME NOT NULL,
    device_id VARCHAR(40) NOT NULL,
    child_id INTEGER NOT NULL,
    type VARCHAR(20) NOT NULL,
    subject VARCHAR(253),
    duration_sec INTEGER,
    policy_id INTEGER,
    PRIMARY KEY (id),
    FOREIGN KEY(device_id) REFERENCES devices (id) ON DELETE CASCADE,
    FOREIGN KEY(child_id) REFERENCES children (id) ON DELETE CASCADE,
    FOREIGN KEY(policy_id) REFERENCES policies (id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS ix_events_child_ts ON events (child_id, ts);
