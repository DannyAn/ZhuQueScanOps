-- Zhuque SecGuard Governance H2 In-Memory Schema (Flyway V1)

CREATE TABLE IF NOT EXISTS shedlock (
    name       VARCHAR(64)  NOT NULL,
    lock_until TIMESTAMP(3) NOT NULL,
    locked_at  TIMESTAMP(3) NOT NULL,
    locked_by  VARCHAR(255) NOT NULL,
    PRIMARY KEY (name)
);

CREATE TABLE IF NOT EXISTS git_tokens (
    id                VARCHAR(32)  NOT NULL PRIMARY KEY,
    name              VARCHAR(128) NOT NULL,
    provider          VARCHAR(32)  NOT NULL,
    host_domain       VARCHAR(255) NOT NULL,
    username          VARCHAR(128) NOT NULL DEFAULT 'secguard-bot',
    masked_token      VARCHAR(64)  NOT NULL,
    encrypted_secret  CLOB         NOT NULL,
    scope             VARCHAR(128) NOT NULL DEFAULT 'read_repository',
    created_at        TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    last_used_at      TIMESTAMP(3) NULL
);

CREATE TABLE IF NOT EXISTS dts_settings (
    id                   SMALLINT     NOT NULL DEFAULT 1 PRIMARY KEY,
    api_base_url         VARCHAR(512) NOT NULL,
    default_project_key  VARCHAR(64)  NOT NULL,
    masked_api_token     VARCHAR(64)  NOT NULL,
    encrypted_api_token  CLOB         NOT NULL,
    auto_submit_enabled  BOOLEAN      NOT NULL DEFAULT FALSE,
    webhook_mode         VARCHAR(32)  NOT NULL DEFAULT 'INTERNAL_LEDGER',
    updated_at           TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3)
);

CREATE TABLE IF NOT EXISTS repo_branches (
    id                            VARCHAR(32)  NOT NULL PRIMARY KEY,
    repo_name                     VARCHAR(128) NOT NULL,
    subsystem                     VARCHAR(128) NOT NULL DEFAULT '通用模块',
    git_url                       VARCHAR(512) NOT NULL,
    branch                        VARCHAR(128) NOT NULL,
    version_code                  VARCHAR(64)  NOT NULL,
    dev_owner                     VARCHAR(128) NOT NULL,
    security_owner                VARCHAR(128) NOT NULL,
    dts_project_key               VARCHAR(64)  NOT NULL,
    dts_default_assignee          VARCHAR(128) NOT NULL,
    token_id                      VARCHAR(32)  NULL,
    auto_dts_enabled              BOOLEAN      NOT NULL DEFAULT FALSE,
    auto_dts_min_severity         VARCHAR(16)  NOT NULL DEFAULT 'CRITICAL',
    scan_cron                     VARCHAR(64)  NOT NULL DEFAULT '0 2 * * *',
    last_commit_sha               VARCHAR(64)  NOT NULL DEFAULT '0000000000000000000000000000000000000000',
    last_scan_id                  VARCHAR(32)  NULL,
    last_scan_at                  TIMESTAMP(3) NULL,
    last_scan_status              VARCHAR(32)  NULL,
    ci_push_enabled               BOOLEAN      NOT NULL DEFAULT TRUE,
    inherited_from_version        VARCHAR(64)  NULL,
    inherited_from_repo_branch_id VARCHAR(32)  NULL,
    inherited_at                  TIMESTAMP(3) NULL,
    created_at                    TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    CONSTRAINT uk_repo_branch_version UNIQUE (repo_name, branch, version_code),
    CONSTRAINT fk_rb_token FOREIGN KEY (token_id) REFERENCES git_tokens(id) ON DELETE SET NULL
);
CREATE INDEX IF NOT EXISTS idx_rb_version ON repo_branches (version_code);

CREATE TABLE IF NOT EXISTS version_inheritance_records (
    id              VARCHAR(32)  NOT NULL PRIMARY KEY,
    source_version  VARCHAR(64)  NOT NULL,
    target_version  VARCHAR(64)  NOT NULL,
    total_requested INT          NOT NULL,
    created_count   INT          NOT NULL,
    failed_count    INT          NOT NULL,
    status          VARCHAR(32)  NOT NULL,
    created_by      VARCHAR(128) NOT NULL,
    results         CLOB         NOT NULL,
    created_at      TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3)
);

CREATE TABLE IF NOT EXISTS scan_schedules (
    id                  VARCHAR(32)  NOT NULL PRIMARY KEY,
    name                VARCHAR(255) NOT NULL,
    scope_type          VARCHAR(24)  NOT NULL,
    version_code        VARCHAR(64)  NOT NULL,
    repo_branch_id      VARCHAR(32)  NULL,
    repo_name           VARCHAR(128) NULL,
    target_branch       VARCHAR(128) NULL,
    frequency           VARCHAR(24)  NOT NULL,
    cron_expression     VARCHAR(64)  NOT NULL,
    run_time            VARCHAR(16)  NOT NULL,
    day_of_week         INT          NOT NULL DEFAULT 1,
    timezone            VARCHAR(64)  NOT NULL DEFAULT 'Asia/Shanghai',
    enabled             BOOLEAN      NOT NULL DEFAULT TRUE,
    concurrency_limit   INT          NOT NULL DEFAULT 3,
    timeout_minutes     INT          NOT NULL DEFAULT 30,
    stagger_seconds     INT          NOT NULL DEFAULT 0,
    overlap_policy      VARCHAR(32)  NOT NULL DEFAULT 'SKIP_IF_RUNNING',
    max_retries         INT          NOT NULL DEFAULT 2,
    last_run_at         TIMESTAMP(3) NULL,
    next_run_at         TIMESTAMP(3) NULL,
    last_task_id        VARCHAR(32)  NULL,
    last_triggered_slot VARCHAR(32)  NULL,
    created_by          VARCHAR(128) NOT NULL,
    created_at          TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    updated_at          TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    CONSTRAINT fk_sched_rb FOREIGN KEY (repo_branch_id) REFERENCES repo_branches(id) ON DELETE SET NULL
);
CREATE INDEX IF NOT EXISTS idx_sched_enabled_next ON scan_schedules (enabled, next_run_at);

CREATE TABLE IF NOT EXISTS scan_tasks (
    id                      VARCHAR(32)  NOT NULL PRIMARY KEY,
    task_name               VARCHAR(255) NOT NULL,
    is_batch_parent         BOOLEAN      NOT NULL DEFAULT FALSE,
    parent_task_id          VARCHAR(32)  NULL,
    schedule_id             VARCHAR(32)  NULL,
    execution_mode          VARCHAR(24)  NOT NULL,
    status                  VARCHAR(24)  NOT NULL,
    version_code            VARCHAR(64)  NOT NULL,
    repo_branch_id          VARCHAR(32)  NULL,
    repo_name               VARCHAR(128) NOT NULL,
    git_url                 VARCHAR(512) NOT NULL,
    target_branch           VARCHAR(128) NOT NULL,
    target_snapshot         CLOB         NULL,
    token_id                VARCHAR(32)  NULL,
    token_name              VARCHAR(128) NULL,
    scan_run_id             VARCHAR(32)  NULL,
    previous_scan_run_id    VARCHAR(32)  NULL,
    findings_total_reported INT          NULL,
    findings_new_open       INT          NULL,
    findings_inherited_fp   INT          NULL,
    findings_fixed          INT          NULL,
    total_subtasks          INT          NOT NULL DEFAULT 0,
    completed_subtasks      INT          NOT NULL DEFAULT 0,
    failed_subtasks         INT          NOT NULL DEFAULT 0,
    cancelled_subtasks      INT          NOT NULL DEFAULT 0,
    retry_count             INT          NOT NULL DEFAULT 0,
    max_retries             INT          NOT NULL DEFAULT 2,
    concurrency_limit       INT          NOT NULL DEFAULT 3,
    timeout_minutes         INT          NOT NULL DEFAULT 30,
    timeout_at              TIMESTAMP(3) NULL,
    duration_ms             BIGINT       NULL,
    execution_backend       VARCHAR(32)  NOT NULL DEFAULT 'QUEUE_ADAPTER',
    worker_id               VARCHAR(128) NULL,
    last_heartbeat_at       TIMESTAMP(3) NULL,
    status_message          CLOB         NOT NULL,
    error_message           CLOB         NULL,
    created_by              VARCHAR(128) NOT NULL,
    created_at              TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    started_at              TIMESTAMP(3) NULL,
    completed_at            TIMESTAMP(3) NULL,
    CONSTRAINT fk_task_parent FOREIGN KEY (parent_task_id) REFERENCES scan_tasks(id) ON DELETE CASCADE,
    CONSTRAINT fk_task_sched FOREIGN KEY (schedule_id) REFERENCES scan_schedules(id) ON DELETE SET NULL,
    CONSTRAINT fk_task_rb FOREIGN KEY (repo_branch_id) REFERENCES repo_branches(id) ON DELETE SET NULL
);
CREATE INDEX IF NOT EXISTS idx_tasks_parent ON scan_tasks (parent_task_id);
CREATE INDEX IF NOT EXISTS idx_tasks_queue ON scan_tasks (is_batch_parent, status, created_at);
CREATE INDEX IF NOT EXISTS idx_tasks_rb_status ON scan_tasks (repo_branch_id, status);

CREATE TABLE IF NOT EXISTS scan_runs (
    id                  VARCHAR(32)  NOT NULL PRIMARY KEY,
    repo_branch_id      VARCHAR(32)  NOT NULL,
    repo_name           VARCHAR(128) NOT NULL,
    branch              VARCHAR(128) NOT NULL,
    version_code        VARCHAR(64)  NOT NULL,
    commit_sha          VARCHAR(64)  NOT NULL,
    previous_commit_sha VARCHAR(64)  NULL,
    trigger_mode        VARCHAR(32)  NOT NULL,
    status              VARCHAR(32)  NOT NULL,
    total_reported      INT          NOT NULL DEFAULT 0,
    new_open_count      INT          NOT NULL DEFAULT 0,
    inherited_fp_count  INT          NOT NULL DEFAULT 0,
    fixed_count         INT          NOT NULL DEFAULT 0,
    auto_dts_count      INT          NOT NULL DEFAULT 0,
    duration_ms         BIGINT       NOT NULL DEFAULT 0,
    summary_note        CLOB         NOT NULL,
    created_at          TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    CONSTRAINT fk_scan_run_rb FOREIGN KEY (repo_branch_id) REFERENCES repo_branches(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_scan_runs_rb ON scan_runs (repo_branch_id, created_at DESC);

CREATE TABLE IF NOT EXISTS fp_ledger_entries (
    id                 VARCHAR(32)  NOT NULL PRIMARY KEY,
    repo_name          VARCHAR(128) NOT NULL,
    branch             VARCHAR(128) NOT NULL,
    fingerprint        VARCHAR(128) NOT NULL,
    rule_id            VARCHAR(128) NOT NULL,
    file_path          VARCHAR(512) NOT NULL,
    function_name      VARCHAR(255) NOT NULL,
    fp_reason_category VARCHAR(32)  NOT NULL,
    triage_note        CLOB         NOT NULL,
    triaged_by         VARCHAR(128) NOT NULL,
    source_scan_id     VARCHAR(32)  NOT NULL,
    hit_count          INT          NOT NULL DEFAULT 0,
    created_at         TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    last_inherited_at  TIMESTAMP(3) NULL,
    CONSTRAINT uk_fp_repo_fingerprint UNIQUE (repo_name, fingerprint)
);

CREATE TABLE IF NOT EXISTS findings (
    id                     VARCHAR(32)  NOT NULL PRIMARY KEY,
    repo_branch_id         VARCHAR(32)  NOT NULL,
    repo_name              VARCHAR(128) NOT NULL,
    branch                 VARCHAR(128) NOT NULL,
    version_code           VARCHAR(64)  NOT NULL,
    fingerprint            VARCHAR(128) NOT NULL,
    rule_id                VARCHAR(128) NOT NULL,
    severity               VARCHAR(16)  NOT NULL,
    file_path              VARCHAR(512) NOT NULL,
    start_line             INT          NOT NULL,
    end_line               INT          NOT NULL,
    function_name          VARCHAR(255) NOT NULL,
    message                CLOB         NOT NULL,
    code_snippet           CLOB         NOT NULL,
    agent_reasoning        CLOB         NOT NULL,
    status                 VARCHAR(24)  NOT NULL,
    fp_reason_category     VARCHAR(32)  NULL,
    triage_note            CLOB         NOT NULL,
    triaged_by             VARCHAR(128) NULL,
    triaged_at             TIMESTAMP(3) NULL,
    inherited_from_scan_id VARCHAR(32)  NULL,
    first_seen_scan_id     VARCHAR(32)  NOT NULL,
    last_seen_scan_id      VARCHAR(32)  NOT NULL,
    dts_ticket_id          VARCHAR(32)  NULL,
    created_at             TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    updated_at             TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    CONSTRAINT fk_finding_rb FOREIGN KEY (repo_branch_id) REFERENCES repo_branches(id) ON DELETE CASCADE,
    CONSTRAINT uk_finding_rb_fp UNIQUE (repo_branch_id, fingerprint)
);
CREATE INDEX IF NOT EXISTS idx_findings_query ON findings (version_code, status, severity, rule_id);

CREATE TABLE IF NOT EXISTS dts_tickets (
    id             VARCHAR(32)  NOT NULL PRIMARY KEY,
    ticket_key     VARCHAR(64)  NOT NULL,
    finding_id     VARCHAR(32)  NOT NULL,
    repo_branch_id VARCHAR(32)  NOT NULL,
    repo_name      VARCHAR(128) NOT NULL,
    branch         VARCHAR(128) NOT NULL,
    version_code   VARCHAR(64)  NOT NULL,
    project_key    VARCHAR(64)  NOT NULL,
    assignee       VARCHAR(128) NOT NULL,
    reporter       VARCHAR(128) NOT NULL,
    priority       VARCHAR(8)   NOT NULL,
    status         VARCHAR(24)  NOT NULL,
    title          VARCHAR(512) NOT NULL,
    description    CLOB         NOT NULL,
    rule_id        VARCHAR(128) NOT NULL,
    file_path      VARCHAR(512) NOT NULL,
    start_line     INT          NOT NULL,
    created_at     TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    updated_at     TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    CONSTRAINT uk_dts_ticket_key UNIQUE (ticket_key),
    CONSTRAINT fk_dts_finding FOREIGN KEY (finding_id) REFERENCES findings(id) ON DELETE CASCADE,
    CONSTRAINT fk_dts_rb FOREIGN KEY (repo_branch_id) REFERENCES repo_branches(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_dts_version_status ON dts_tickets (version_code, status);
