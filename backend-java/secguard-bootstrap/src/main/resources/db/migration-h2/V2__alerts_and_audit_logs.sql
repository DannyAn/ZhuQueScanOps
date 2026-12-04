-- Zhuque ScanOps Governance H2 In-Memory Schema (Flyway V2: Alerts & Audit Logs)

CREATE TABLE IF NOT EXISTS alert_notifications (
    id               VARCHAR(32)  NOT NULL PRIMARY KEY,
    category         VARCHAR(32)  NOT NULL,
    severity         VARCHAR(16)  NOT NULL,
    title            VARCHAR(255) NOT NULL,
    message          CLOB         NOT NULL,
    source_type      VARCHAR(32)  NOT NULL,
    source_id        VARCHAR(64)  NULL,
    version_code     VARCHAR(64)  NULL,
    repo_branch_id   VARCHAR(32)  NULL,
    target_route     VARCHAR(128) NOT NULL,
    dedup_key        VARCHAR(128) NULL,
    status           VARCHAR(24)  NOT NULL DEFAULT 'UNREAD',
    acknowledged_by  VARCHAR(128) NULL,
    acknowledged_at  TIMESTAMP(3) NULL,
    created_at       TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3)
);
CREATE INDEX IF NOT EXISTS idx_alerts_status_created ON alert_notifications (status, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_dedup_status ON alert_notifications (dedup_key, status);
CREATE INDEX IF NOT EXISTS idx_alerts_version_created ON alert_notifications (version_code, created_at DESC);

CREATE TABLE IF NOT EXISTS audit_logs (
    id            VARCHAR(32)  NOT NULL PRIMARY KEY,
    actor         VARCHAR(128) NOT NULL,
    actor_role    VARCHAR(32)  NOT NULL,
    action        VARCHAR(64)  NOT NULL,
    action_label  VARCHAR(128) NOT NULL,
    module        VARCHAR(32)  NOT NULL,
    target_type   VARCHAR(32)  NOT NULL,
    target_id     VARCHAR(64)  NOT NULL,
    target_name   VARCHAR(255) NOT NULL,
    result        VARCHAR(16)  NOT NULL DEFAULT 'SUCCESS',
    client_ip     VARCHAR(64)  NOT NULL DEFAULT '127.0.0.1',
    request_path  VARCHAR(255) NOT NULL DEFAULT '',
    summary       CLOB         NOT NULL,
    before_state  CLOB         NULL,
    after_state   CLOB         NULL,
    created_at    TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3)
);
CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_logs (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_module_result_created ON audit_logs (module, result, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_actor_created ON audit_logs (actor, created_at DESC);
