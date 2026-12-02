-- 同一外发网关区分模型与原生 HTTP 用途。既有服务、记录保持模型语义。
-- protocol 是既有模型配置；HTTP 使用 transport/purpose，不解释 protocol 列。
ALTER TABLE outbound_service ADD COLUMN transport TEXT NOT NULL DEFAULT 'model'
    CHECK (transport IN ('model', 'http'));
ALTER TABLE outbound_service ADD COLUMN purpose TEXT NOT NULL DEFAULT 'model'
    CHECK ((transport = 'model' AND purpose = 'model') OR
           (transport = 'http' AND purpose IN ('asset_search', 'oob')));
ALTER TABLE outbound_record ADD COLUMN purpose TEXT NOT NULL DEFAULT 'model'
    CHECK (purpose IN ('model', 'asset_search', 'oob'));
-- 只保存绑定摘要，不保存未脱敏的请求或凭据。领取时原子删除，防止重复放行。
CREATE TABLE outbound_http_preview (
    id TEXT PRIMARY KEY,
    content_sha256 TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    used_bytes INTEGER NOT NULL CHECK (used_bytes >= 0),
    created_at INTEGER NOT NULL
);
UPDATE schema_meta SET value = '7' WHERE key = 'schema_version';
