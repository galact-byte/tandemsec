-- tandemsec 项目数据库 schema 迁移：v1 → v2（M2 块12 模型接入）。
-- 新建项目依次执行 project-v0.sql、project-v1.sql 与本文件；已有项目在打开时于单个事务内补齐。
-- 决策与取舍见 docs/adr/0007-model-clients.md。

-- 外发服务使用的模型接口。v1 中已有的服务按最常见的 OpenAI 兼容接口处理。
ALTER TABLE outbound_service ADD COLUMN protocol TEXT NOT NULL DEFAULT 'openai'
    CHECK (protocol IN ('ollama', 'openai', 'anthropic'));

UPDATE schema_meta SET value = '2' WHERE key = 'schema_version';
