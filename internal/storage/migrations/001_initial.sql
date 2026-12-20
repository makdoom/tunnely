CREATE TABLE IF NOT EXISTS server_profiles (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    host TEXT NOT NULL,
    port INTEGER NOT NULL DEFAULT 22,
    username TEXT NOT NULL,
    auth_method TEXT NOT NULL,
    private_key_path TEXT NOT NULL DEFAULT '',
    passphrase_secret_key TEXT NOT NULL DEFAULT '',
    tags_json TEXT NOT NULL DEFAULT '[]',
    is_favorite INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS trusted_host_keys (
    id TEXT PRIMARY KEY,
    host TEXT NOT NULL,
    port INTEGER NOT NULL,
    key_type TEXT NOT NULL,
    fingerprint_sha256 TEXT NOT NULL,
    public_key BLOB NOT NULL,
    trusted_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    UNIQUE(host, port, key_type)
);

CREATE TABLE IF NOT EXISTS saved_commands (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    command TEXT NOT NULL,
    category TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS command_executions (
    id TEXT PRIMARY KEY,
    server_profile_id TEXT NOT NULL,
    saved_command_id TEXT NOT NULL DEFAULT '',
    command TEXT NOT NULL,
    exit_code INTEGER NOT NULL,
    duration_ms INTEGER NOT NULL,
    executed_at TEXT NOT NULL,
    FOREIGN KEY (server_profile_id) REFERENCES server_profiles(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_command_executions_server_time
    ON command_executions(server_profile_id, executed_at DESC);
