-- tandemsec 项目数据库 schema 迁移：v4 → v5（M2 块14 模型费用统计与预算）。
-- 新建项目依次执行 project-v0.sql 至本文件；已有项目在打开时于单个事务内补齐。
-- 决策与取舍见 docs/adr/0011-model-cost-budget.md。

-- 人工登记的模型单价：每百万 token 的金额，单位为百万分之一货币单位（与 usage_record.cost_micros 一致）。
CREATE TABLE model_price (
    service_id             TEXT NOT NULL REFERENCES outbound_service (id),
    model                  TEXT NOT NULL CHECK (length(model) > 0),
    input_micros_per_mtok  INTEGER NOT NULL CHECK (input_micros_per_mtok >= 0),
    output_micros_per_mtok INTEGER NOT NULL CHECK (output_micros_per_mtok >= 0),
    created_at             INTEGER NOT NULL,
    updated_at             INTEGER NOT NULL,
    PRIMARY KEY (service_id, model)
) STRICT;

-- 项目的模型费用预算；total_micros 为 NULL 表示不设预算。
CREATE TABLE cost_budget (
    id           INTEGER PRIMARY KEY CHECK (id = 1),
    total_micros INTEGER CHECK (total_micros IS NULL OR total_micros >= 0),
    updated_at   INTEGER NOT NULL
) STRICT;

INSERT INTO cost_budget (id, total_micros, updated_at) VALUES (1, NULL, 0);

-- 每条用量对应一条已放行的外发记录，一条外发记录至多记一次用量。
ALTER TABLE usage_record ADD COLUMN outbound_record_id TEXT REFERENCES outbound_record (id);

CREATE UNIQUE INDEX usage_record_outbound ON usage_record (outbound_record_id);

UPDATE schema_meta SET value = '5' WHERE key = 'schema_version';
