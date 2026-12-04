-- Zhuque ScanOps Governance MySQL 8.0+ Schema (Flyway V2: Persistent Alert Notifications & Append-Only Audit Logs)

CREATE TABLE IF NOT EXISTS alert_notifications (
    id               VARCHAR(32)  NOT NULL PRIMARY KEY,
    category         VARCHAR(32)  NOT NULL,
    severity         VARCHAR(16)  NOT NULL,
    title            VARCHAR(255) NOT NULL,
    message          TEXT         NOT NULL,
    source_type      VARCHAR(32)  NOT NULL,
    source_id        VARCHAR(64)  NULL,
    version_code     VARCHAR(64)  NULL,
    repo_branch_id   VARCHAR(32)  NULL,
    target_route     VARCHAR(128) NOT NULL,
    dedup_key        VARCHAR(128) NULL,
    status           VARCHAR(24)  NOT NULL DEFAULT 'UNREAD',
    acknowledged_by  VARCHAR(128) NULL,
    acknowledged_at  DATETIME(3)  NULL,
    created_at       DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    INDEX idx_alerts_status_created (status, created_at DESC),
    INDEX idx_alerts_dedup_status (dedup_key, status),
    INDEX idx_alerts_version_created (version_code, created_at DESC)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Append-only security & governance audit log table (no UPDATE/DELETE endpoints exposed)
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
    summary       TEXT         NOT NULL,
    before_state  JSON         NULL,
    after_state   JSON         NULL,
    created_at    DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    INDEX idx_audit_created (created_at DESC),
    INDEX idx_audit_module_result_created (module, result, created_at DESC),
    INDEX idx_audit_actor_created (actor, created_at DESC)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
