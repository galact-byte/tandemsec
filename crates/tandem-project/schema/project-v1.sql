-- tandemsec 项目数据库 schema 迁移：v0 → v1（M2 块11 外发网关）。
-- 新建项目先执行 project-v0.sql 再执行本文件；已有 v0 项目在打开时于单个事务内执行本文件。
-- 决策与取舍见 docs/adr/0006-outbound-gateway.md。

-- 项目级外发服务白名单：只有人工添加的服务能收到外发内容（design §5.3）。
-- local 只允许回环地址端点，内容不离开本机；external 必须是 https。
CREATE TABLE outbound_service (
    id          TEXT PRIMARY KEY,
    name        TEXT NOT NULL UNIQUE,
    endpoint    TEXT NOT NULL,
    locality    TEXT NOT NULL CHECK (locality IN ('local', 'external')),
    status      TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
    origin      TEXT NOT NULL CHECK (origin = 'human'),
    created_at  INTEGER NOT NULL,
    updated_at  INTEGER NOT NULL
) STRICT;

-- 外发上限（字节，按脱敏后实际发出的文本计）。本库只有一行。
CREATE TABLE outbound_limit (
    id                 INTEGER PRIMARY KEY CHECK (id = 1),
    per_request_bytes  INTEGER NOT NULL CHECK (per_request_bytes > 0),
    total_bytes        INTEGER NOT NULL CHECK (total_bytes > 0),
    updated_at         INTEGER NOT NULL
) STRICT;

INSERT INTO outbound_limit (id, per_request_bytes, total_bytes, updated_at)
VALUES (1, 65536, 2097152, 0);

-- 可逆一致性脱敏映射：同一原值在本项目内始终换成同一占位符。
-- 只存本地，从不外发，也不写进审计日志。
CREATE TABLE redaction_entry (
    placeholder  TEXT PRIMARY KEY,               -- 如 SECRET_001
    kind         TEXT NOT NULL CHECK (kind IN ('secret', 'email', 'ip', 'host')),
    value        TEXT NOT NULL,                  -- 原值；host 存小写
    created_at   INTEGER NOT NULL,
    UNIQUE (kind, value)
) STRICT;

-- 外发记录补充：服务位置（累计上限只计 external）与决定理由。
ALTER TABLE outbound_record ADD COLUMN locality TEXT NOT NULL DEFAULT 'external'
    CHECK (locality IN ('local', 'external'));
ALTER TABLE outbound_record ADD COLUMN reason TEXT;

UPDATE schema_meta SET value = '1' WHERE key = 'schema_version';
