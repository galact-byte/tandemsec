-- Pending runtime requests contain a redacted preview, never protocol credentials.
CREATE TABLE outbound_http_pending (
    id TEXT PRIMARY KEY REFERENCES outbound_http_preview(id) ON DELETE CASCADE,
    run_id TEXT NOT NULL,
    preview_json TEXT NOT NULL,
    decision TEXT CHECK (decision IN ('approve', 'reject')),
    reason TEXT,
    CHECK ((decision IS NULL AND reason IS NULL) OR (decision IS NOT NULL AND reason IS NOT NULL))
);
UPDATE schema_meta SET value = '8' WHERE key = 'schema_version';
