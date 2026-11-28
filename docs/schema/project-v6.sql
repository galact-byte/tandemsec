-- tandemsec 项目数据库 schema 迁移：v5 → v6（M4 Autonomous 受控自动化）。
-- 新建项目依次执行 project-v0.sql 至本文件；已有项目在打开时于单个事务内补齐。
-- 决策与取舍见 docs/adr/0015-autonomous-runs.md。

-- 自动执行复用 task 表（kind = 'agent'）：停止或暂停的原因，以及本次运行的截止时间（毫秒）。
ALTER TABLE task ADD COLUMN stop_reason TEXT;
ALTER TABLE task ADD COLUMN deadline_at INTEGER;

-- 由自动执行批准的提议记下所属任务，用于计算该任务已执行的请求数；人工批准的提议为 NULL。
ALTER TABLE agent_proposal ADD COLUMN run_id TEXT REFERENCES task (id);

CREATE INDEX agent_proposal_run ON agent_proposal (run_id);

UPDATE schema_meta SET value = '6' WHERE key = 'schema_version';
