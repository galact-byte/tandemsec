-- tandemsec 项目数据库 schema 迁移：v2 → v3（M2 块12 脱敏映射表加密）。
-- 新建项目依次执行 project-v0.sql 至本文件；已有项目在打开时于单个事务内补齐。
-- 决策与取舍见 docs/adr/0009-redaction-mapping-encryption.md。

-- 项目数据密钥的校验值（由密钥派生的 HMAC），用于识别交来的密钥是否属于本项目。
-- 密钥本身不进数据库：保存在系统凭据存储里，并可导出为恢复文本备份。
CREATE TABLE redaction_key (
    id           INTEGER PRIMARY KEY CHECK (id = 1),
    check_value  TEXT NOT NULL,
    created_at   INTEGER NOT NULL
) STRICT;

-- 映射原值改为加密存储。v2 的明文行原样搬入 value 列，
-- 绑定项目数据密钥时在同一事务内加密并清空 value。
CREATE TABLE redaction_entry_v3 (
    placeholder  TEXT PRIMARY KEY,               -- 如 SECRET_001
    kind         TEXT NOT NULL CHECK (kind IN ('secret', 'email', 'ip', 'host')),
    lookup       TEXT,                           -- HMAC-SHA256 查找键（十六进制），代替按原值比较
    sealed       BLOB,                           -- nonce(12) ‖ ChaCha20-Poly1305 密文 ‖ tag(16)
    value        TEXT,                           -- 仅 v2 遗留的明文；host 存小写
    created_at   INTEGER NOT NULL,
    CHECK ((value IS NULL) = (sealed IS NOT NULL)),
    CHECK ((lookup IS NULL) = (sealed IS NULL)),
    UNIQUE (kind, lookup),
    UNIQUE (kind, value)
) STRICT;

INSERT INTO redaction_entry_v3 (placeholder, kind, value, created_at)
    SELECT placeholder, kind, value, created_at FROM redaction_entry;
DROP TABLE redaction_entry;
ALTER TABLE redaction_entry_v3 RENAME TO redaction_entry;

UPDATE schema_meta SET value = '3' WHERE key = 'schema_version';
