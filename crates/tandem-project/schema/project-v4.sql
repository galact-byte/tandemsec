-- tandemsec 项目数据库 schema 迁移：v3 → v4（M2 块13 Copilot Agent 循环）。
-- 新建项目依次执行 project-v0.sql 至本文件；已有项目在打开时于单个事务内补齐。
-- 决策与取舍见 docs/adr/0010-copilot-agent-loop.md。

-- 一轮对话：人工提问与模型回复（回复按收到的样子保存，可能带占位符）。
-- 每轮必须对应一条已放行的外发记录，且一条记录只能对应一轮。
CREATE TABLE agent_turn (
    id                 TEXT PRIMARY KEY,
    session_id         TEXT NOT NULL REFERENCES session (id),
    outbound_record_id TEXT NOT NULL UNIQUE REFERENCES outbound_record (id),
    prompt             TEXT NOT NULL,
    reply              TEXT NOT NULL,
    created_at         INTEGER NOT NULL
) STRICT;

CREATE INDEX agent_turn_session ON agent_turn (session_id, created_at);

-- 模型提出、等待人工确认的 HTTP 请求。request 为 JSON（method、url、headers、body），
-- 保留占位符；批准后才还原并交给重放发送，由它做授权校验。
CREATE TABLE agent_proposal (
    id           TEXT PRIMARY KEY,
    turn_id      TEXT NOT NULL REFERENCES agent_turn (id),
    kind         TEXT NOT NULL CHECK (kind IN ('http_request')),
    request      TEXT NOT NULL,
    rationale    TEXT,
    status       TEXT NOT NULL DEFAULT 'pending'
                 CHECK (status IN ('pending', 'approved', 'rejected', 'executed', 'failed')),
    reason       TEXT,                           -- 人工批准或拒绝的原因
    exchange_id  TEXT REFERENCES http_exchange (id),
    error        TEXT,
    created_at   INTEGER NOT NULL,
    updated_at   INTEGER NOT NULL,
    CHECK (status <> 'executed' OR exchange_id IS NOT NULL)
) STRICT;

CREATE INDEX agent_proposal_turn ON agent_proposal (turn_id);

UPDATE schema_meta SET value = '4' WHERE key = 'schema_version';
