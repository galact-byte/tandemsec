-- tandemsec 项目数据库 schema 初稿（v0，M0）
-- 决策与取舍见 docs/adr/0001-project-data-model.md。
-- 每个项目一个独立的 SQLite 文件：<project-dir>/project.db。
-- 约定：
--   * 主键为应用生成的 UUIDv7 文本（按时间有序，可跨文件合并而不冲突）。
--   * 时间为 UTC 毫秒时间戳（INTEGER）。
--   * 大段内容（流量正文、截图、工具原始输出、外发内容）不进数据库，
--     存进内容寻址存储 <project-dir>/blobs/<sha256 前 2 位>/<sha256>，表里只存哈希。
--   * 审计日志按 design §8.4 是只追加的哈希链 JSONL，不在本库。

PRAGMA foreign_keys = ON;

-- ---------------------------------------------------------------------------
-- 元数据与项目
-- ---------------------------------------------------------------------------

CREATE TABLE schema_meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
) STRICT;

INSERT INTO schema_meta (key, value) VALUES ('schema_version', '0');

-- 本库只有一行：项目归属由数据库文件本身表达（见 ADR 0001 决策 2）。
CREATE TABLE project (
    id               TEXT PRIMARY KEY,
    singleton        INTEGER NOT NULL DEFAULT 1 UNIQUE CHECK (singleton = 1),
    name             TEXT NOT NULL,
    scenario         TEXT NOT NULL CHECK (scenario IN ('pentest', 'src', 'whitebox', 'research')),
    autonomy_level   TEXT NOT NULL CHECK (autonomy_level IN ('manual', 'copilot', 'autonomous')),
    outbound_level   TEXT NOT NULL CHECK (outbound_level IN ('strict', 'controlled', 'open')),  -- design §5.2
    status           TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'archived')),
    created_at       INTEGER NOT NULL,
    updated_at       INTEGER NOT NULL
) STRICT;

-- ---------------------------------------------------------------------------
-- 横切：内容寻址存储索引、状态历史、字段锁定
-- ---------------------------------------------------------------------------

CREATE TABLE blob (
    sha256      TEXT PRIMARY KEY CHECK (length(sha256) = 64),
    size        INTEGER NOT NULL CHECK (size >= 0),
    media_type  TEXT,
    created_at  INTEGER NOT NULL
) STRICT;

-- 所有对象的状态变更都追加到这里（design §9.2 状态变更历史、§10.2 记录操作者与理由）。
CREATE TABLE state_change (
    id           TEXT PRIMARY KEY,
    object_type  TEXT NOT NULL,
    object_id    TEXT NOT NULL,
    field        TEXT NOT NULL DEFAULT 'status',
    old_value    TEXT,
    new_value    TEXT NOT NULL,
    actor        TEXT NOT NULL CHECK (actor IN ('tool', 'ai', 'human')),
    actor_detail TEXT,                       -- JSON：工具名与版本 / 模型名与版本 / 用户
    reason       TEXT,
    changed_at   INTEGER NOT NULL
) STRICT;

CREATE INDEX state_change_object ON state_change (object_type, object_id, changed_at);

-- 审计日志 audit.jsonl 的锚点（design §8.4、ADR 0003）：最后一条已提交记录的序号、
-- 哈希与文件长度。与被审计的写操作同事务更新，日志尾部被截掉时可据此发现。
CREATE TABLE audit_anchor (
    id        INTEGER PRIMARY KEY CHECK (id = 1),
    seq       INTEGER NOT NULL CHECK (seq >= 0),
    hash      TEXT NOT NULL CHECK (length(hash) = 64),
    file_len  INTEGER NOT NULL CHECK (file_len >= 0)
) STRICT;

INSERT INTO audit_anchor (id, seq, hash, file_len)
VALUES (1, 0, '0000000000000000000000000000000000000000000000000000000000000000', 0);

-- 人工调整过的字段加锁，工具与 AI 后续写入时跳过（design §6.7）。
CREATE TABLE field_lock (
    object_type  TEXT NOT NULL,
    object_id    TEXT NOT NULL,
    field        TEXT NOT NULL,
    locked_at    INTEGER NOT NULL,
    PRIMARY KEY (object_type, object_id, field)
) STRICT, WITHOUT ROWID;

-- ---------------------------------------------------------------------------
-- 授权与资产
-- ---------------------------------------------------------------------------

CREATE TABLE asset (
    id             TEXT PRIMARY KEY,
    kind           TEXT NOT NULL CHECK (kind IN ('host', 'domain', 'url', 'repository')),
    value          TEXT NOT NULL,            -- 规范化后的主机、域名、URL 或仓库标识
    origin         TEXT NOT NULL CHECK (origin IN ('tool', 'ai', 'human')),
    origin_detail  TEXT,
    trust          TEXT NOT NULL DEFAULT 'untrusted' CHECK (trust IN ('trusted', 'untrusted')),
    status         TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'out_of_scope', 'retired')),
    created_at     INTEGER NOT NULL,
    updated_at     INTEGER NOT NULL,
    UNIQUE (kind, value)
) STRICT;

CREATE TABLE authorization_rule (
    id             TEXT PRIMARY KEY,
    effect         TEXT NOT NULL CHECK (effect IN ('allow', 'deny')),
    target_kind    TEXT NOT NULL CHECK (target_kind IN ('host', 'domain', 'url_prefix', 'cidr', 'repository')),
    target         TEXT NOT NULL,
    operations     TEXT NOT NULL DEFAULT '["*"]',  -- JSON 数组：passive / active_scan / exploit / ...
    window_start   INTEGER,                        -- 授权时间窗，NULL 为不限
    window_end     INTEGER,
    rate_limit_rps REAL,
    origin         TEXT NOT NULL CHECK (origin = 'human'),  -- 授权规则只能由人工建立
    origin_detail  TEXT,
    status         TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
    created_at     INTEGER NOT NULL,
    updated_at     INTEGER NOT NULL,
    CHECK (window_end IS NULL OR window_start IS NULL OR window_end > window_start)
) STRICT;

CREATE TABLE code_repository (
    id             TEXT PRIMARY KEY,
    asset_id       TEXT REFERENCES asset (id),
    name           TEXT NOT NULL,
    snapshot_path  TEXT NOT NULL,            -- 项目目录内的只读快照
    commit_hash    TEXT,
    origin         TEXT NOT NULL CHECK (origin IN ('tool', 'ai', 'human')),
    origin_detail  TEXT,
    created_at     INTEGER NOT NULL,
    updated_at     INTEGER NOT NULL
) STRICT;

-- ---------------------------------------------------------------------------
-- 流量
-- ---------------------------------------------------------------------------

CREATE TABLE http_exchange (
    id                    TEXT PRIMARY KEY,
    asset_id              TEXT REFERENCES asset (id),
    source                TEXT NOT NULL CHECK (source IN ('proxy', 'replay', 'tool', 'har_import')),
    started_at            INTEGER NOT NULL,
    duration_ms           INTEGER,
    client_addr           TEXT,
    method                TEXT NOT NULL,
    url                   TEXT NOT NULL,
    http_version          TEXT NOT NULL,
    request_headers       TEXT NOT NULL,     -- JSON [[name, value], ...]，保留顺序与重复项
    request_body_sha256   TEXT REFERENCES blob (sha256),
    request_body_size     INTEGER,           -- 原始大小；只存了开头时大于 blob.size
    status                INTEGER,
    response_headers      TEXT,
    response_body_sha256  TEXT REFERENCES blob (sha256),
    response_body_size    INTEGER,
    error                 TEXT,
    in_scope              INTEGER CHECK (in_scope IN (0, 1)),  -- 记录时的授权判定，NULL 为未判定
    origin                TEXT NOT NULL CHECK (origin IN ('tool', 'ai', 'human')),
    origin_detail         TEXT,
    trust                 TEXT NOT NULL DEFAULT 'untrusted' CHECK (trust = 'untrusted'),  -- 目标内容一律不可信
    created_at            INTEGER NOT NULL,
    updated_at            INTEGER NOT NULL
) STRICT;

CREATE INDEX http_exchange_time ON http_exchange (started_at);
CREATE INDEX http_exchange_asset ON http_exchange (asset_id);

-- ---------------------------------------------------------------------------
-- 任务、会话与操作记录
-- ---------------------------------------------------------------------------

CREATE TABLE task (
    id             TEXT PRIMARY KEY,
    parent_id      TEXT REFERENCES task (id),
    title          TEXT NOT NULL,
    kind           TEXT NOT NULL,            -- tool_run / agent / manual
    status         TEXT NOT NULL CHECK (status IN ('pending', 'running', 'paused', 'succeeded', 'failed', 'cancelled', 'timed_out')),
    params         TEXT,                     -- JSON
    started_at     INTEGER,
    finished_at    INTEGER,
    origin         TEXT NOT NULL CHECK (origin IN ('tool', 'ai', 'human')),
    origin_detail  TEXT,
    created_at     INTEGER NOT NULL,
    updated_at     INTEGER NOT NULL
) STRICT;

CREATE TABLE session (
    id             TEXT PRIMARY KEY,
    task_id        TEXT REFERENCES task (id),
    title          TEXT,
    model          TEXT,                     -- JSON：供应商、模型名与版本
    transcript_sha256 TEXT REFERENCES blob (sha256),
    status         TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'closed')),
    origin         TEXT NOT NULL CHECK (origin IN ('ai', 'human')),
    origin_detail  TEXT,
    created_at     INTEGER NOT NULL,
    updated_at     INTEGER NOT NULL
) STRICT;

-- 删除会话不删除证据（design §9.5）：引用会话的列一律 ON DELETE SET NULL。
CREATE TABLE activity (
    id             TEXT PRIMARY KEY,
    task_id        TEXT REFERENCES task (id),
    session_id     TEXT REFERENCES session (id) ON DELETE SET NULL,
    action         TEXT NOT NULL,
    detail         TEXT,                     -- JSON
    origin         TEXT NOT NULL CHECK (origin IN ('tool', 'ai', 'human')),
    origin_detail  TEXT,
    created_at     INTEGER NOT NULL,
    updated_at     INTEGER NOT NULL
) STRICT;

-- ---------------------------------------------------------------------------
-- 位置：黑盒与白盒共用（design §9.3）
-- ---------------------------------------------------------------------------

CREATE TABLE location (
    id                TEXT PRIMARY KEY,
    kind              TEXT NOT NULL CHECK (kind IN ('http', 'code')),
    asset_id          TEXT REFERENCES asset (id),
    -- 黑盒
    url               TEXT,
    method            TEXT,
    parameter         TEXT,
    http_exchange_id  TEXT REFERENCES http_exchange (id) ON DELETE SET NULL,
    -- 白盒
    repository_id     TEXT REFERENCES code_repository (id),
    commit_hash       TEXT,
    file_path         TEXT,
    start_line        INTEGER,
    start_column      INTEGER,
    end_line          INTEGER,
    end_column        INTEGER,
    -- 去重键里的位置部分，由应用规范化生成（design §9.4）
    dedup_key         TEXT NOT NULL,
    created_at        INTEGER NOT NULL,
    CHECK (
        (kind = 'http' AND url IS NOT NULL AND repository_id IS NULL AND file_path IS NULL)
        OR
        (kind = 'code' AND repository_id IS NOT NULL AND file_path IS NOT NULL AND url IS NULL
            AND (start_line IS NULL OR start_line >= 1)
            AND (end_line IS NULL OR start_line IS NULL OR end_line >= start_line))
    )
) STRICT;

-- ---------------------------------------------------------------------------
-- 观察、证据、发现、复核
-- ---------------------------------------------------------------------------

CREATE TABLE finding (
    id             TEXT PRIMARY KEY,
    asset_id       TEXT REFERENCES asset (id),
    vuln_class     TEXT NOT NULL,            -- CWE-xxx 或内部分类
    location_id    TEXT REFERENCES location (id),
    dedup_key      TEXT NOT NULL UNIQUE,     -- 资产 + 漏洞类型 + 位置，由应用生成
    title          TEXT NOT NULL,
    severity       TEXT NOT NULL CHECK (severity IN ('info', 'low', 'medium', 'high', 'critical')),
    description    TEXT,
    remediation    TEXT,
    -- design §10.2；confirmed / false_positive 只能由人工设定，由应用在写 state_change 时校验
    status         TEXT NOT NULL DEFAULT 'triage' CHECK (status IN (
                       'triage', 'pending_review', 'confirmed', 'false_positive',
                       'not_applicable', 'insufficient_evidence', 'fixed', 'pending_retest')),
    origin         TEXT NOT NULL CHECK (origin IN ('tool', 'ai', 'human')),
    origin_detail  TEXT,
    trust          TEXT NOT NULL DEFAULT 'untrusted' CHECK (trust IN ('trusted', 'untrusted')),
    created_at     INTEGER NOT NULL,
    updated_at     INTEGER NOT NULL
) STRICT;

CREATE TABLE observation (
    id             TEXT PRIMARY KEY,
    task_id        TEXT REFERENCES task (id),
    session_id     TEXT REFERENCES session (id) ON DELETE SET NULL,
    finding_id     TEXT REFERENCES finding (id) ON DELETE SET NULL,  -- 去重合并后挂到的发现
    asset_id       TEXT REFERENCES asset (id),
    vuln_class     TEXT,
    location_id    TEXT REFERENCES location (id),
    title          TEXT NOT NULL,
    severity       TEXT CHECK (severity IN ('info', 'low', 'medium', 'high', 'critical')),
    confidence     TEXT CHECK (confidence IN ('low', 'medium', 'high')),
    detail         TEXT,
    status         TEXT NOT NULL DEFAULT 'new' CHECK (status IN ('new', 'merged', 'dismissed')),
    origin         TEXT NOT NULL CHECK (origin IN ('tool', 'ai', 'human')),
    origin_detail  TEXT,
    trust          TEXT NOT NULL DEFAULT 'untrusted' CHECK (trust IN ('trusted', 'untrusted')),
    created_at     INTEGER NOT NULL,
    updated_at     INTEGER NOT NULL
) STRICT;

-- 原始证据，与分析结果分离（design §9.5）；不随会话或观察删除。
CREATE TABLE evidence (
    id                TEXT PRIMARY KEY,
    kind              TEXT NOT NULL CHECK (kind IN ('http_exchange', 'screenshot', 'code_snippet', 'tool_output', 'file')),
    http_exchange_id  TEXT REFERENCES http_exchange (id),
    blob_sha256       TEXT REFERENCES blob (sha256),
    location_id       TEXT REFERENCES location (id),
    caption           TEXT,
    origin            TEXT NOT NULL CHECK (origin IN ('tool', 'ai', 'human')),
    origin_detail     TEXT,
    trust             TEXT NOT NULL DEFAULT 'untrusted' CHECK (trust IN ('trusted', 'untrusted')),
    created_at        INTEGER NOT NULL,
    updated_at        INTEGER NOT NULL,
    CHECK (http_exchange_id IS NOT NULL OR blob_sha256 IS NOT NULL)
) STRICT;

CREATE TABLE finding_evidence (
    finding_id   TEXT NOT NULL REFERENCES finding (id) ON DELETE CASCADE,
    evidence_id  TEXT NOT NULL REFERENCES evidence (id),
    position     INTEGER NOT NULL DEFAULT 0,  -- 报告中的展示顺序
    PRIMARY KEY (finding_id, evidence_id)
) STRICT, WITHOUT ROWID;

CREATE TABLE observation_evidence (
    observation_id TEXT NOT NULL REFERENCES observation (id) ON DELETE CASCADE,
    evidence_id    TEXT NOT NULL REFERENCES evidence (id),
    PRIMARY KEY (observation_id, evidence_id)
) STRICT, WITHOUT ROWID;

CREATE TABLE review (
    id             TEXT PRIMARY KEY,
    finding_id     TEXT NOT NULL REFERENCES finding (id) ON DELETE CASCADE,
    verdict        TEXT NOT NULL CHECK (verdict IN ('confirmed', 'false_positive', 'not_applicable', 'insufficient_evidence', 'needs_work')),
    comment        TEXT,
    origin         TEXT NOT NULL CHECK (origin IN ('ai', 'human')),
    origin_detail  TEXT,
    created_at     INTEGER NOT NULL,
    updated_at     INTEGER NOT NULL
) STRICT;

CREATE TABLE note (
    id             TEXT PRIMARY KEY,
    object_type    TEXT,                     -- 可挂在任意对象上，NULL 为项目级备注
    object_id      TEXT,
    body           TEXT NOT NULL,
    origin         TEXT NOT NULL CHECK (origin = 'human'),
    origin_detail  TEXT,
    created_at     INTEGER NOT NULL,
    updated_at     INTEGER NOT NULL,
    CHECK ((object_type IS NULL) = (object_id IS NULL))
) STRICT;

-- ---------------------------------------------------------------------------
-- 报告、外发、用量
-- ---------------------------------------------------------------------------

CREATE TABLE report_template (
    id             TEXT PRIMARY KEY,
    name           TEXT NOT NULL,
    docx_sha256    TEXT NOT NULL REFERENCES blob (sha256),
    field_mapping  TEXT NOT NULL DEFAULT '{}',  -- JSON：模板占位符 → 数据路径
    origin         TEXT NOT NULL CHECK (origin = 'human'),
    origin_detail  TEXT,
    created_at     INTEGER NOT NULL,
    updated_at     INTEGER NOT NULL
) STRICT;

CREATE TABLE outbound_record (
    id                 TEXT PRIMARY KEY,
    session_id         TEXT REFERENCES session (id) ON DELETE SET NULL,
    provider           TEXT NOT NULL,
    model              TEXT NOT NULL,
    content_sha256     TEXT NOT NULL REFERENCES blob (sha256),  -- 脱敏后实际发出的内容
    redaction_version  INTEGER,                                 -- 脱敏映射版本；映射本身只存本地
    decision           TEXT NOT NULL CHECK (decision IN ('allowed', 'denied', 'approved', 'rejected')),
    decided_by         TEXT NOT NULL CHECK (decided_by IN ('policy', 'human')),
    bytes_sent         INTEGER NOT NULL DEFAULT 0,
    created_at         INTEGER NOT NULL
) STRICT;

CREATE TABLE usage_record (
    id              TEXT PRIMARY KEY,
    session_id      TEXT REFERENCES session (id) ON DELETE SET NULL,
    task_id         TEXT REFERENCES task (id),
    provider        TEXT,
    model           TEXT,
    input_tokens    INTEGER,
    output_tokens   INTEGER,
    cost_micros     INTEGER,                 -- 金额，百万分之一货币单位，避免浮点误差
    duration_ms     INTEGER,
    created_at      INTEGER NOT NULL
) STRICT;
