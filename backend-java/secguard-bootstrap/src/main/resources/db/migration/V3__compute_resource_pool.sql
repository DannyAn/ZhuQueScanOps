-- Zhuque ScanOps Governance MySQL 8.0+ Schema (Flyway V3: AI Agent Compute Resource Pool)

CREATE TABLE IF NOT EXISTS compute_accounts (
    id                VARCHAR(32)  NOT NULL PRIMARY KEY,
    name              VARCHAR(128) NOT NULL,
    account_tier      VARCHAR(24)  NOT NULL,
    provider          VARCHAR(64)  NOT NULL,
    model_name        VARCHAR(128) NOT NULL,
    api_base_url      VARCHAR(512) NOT NULL,
    owner_name        VARCHAR(128) NOT NULL,
    team_name         VARCHAR(255) NOT NULL DEFAULT '',
    masked_api_key    VARCHAR(64)  NOT NULL,
    encrypted_secret  TEXT         NOT NULL,
    max_concurrency   INT          NOT NULL DEFAULT 2,
    daily_quota_limit INT          NOT NULL DEFAULT 150,
    used_today        INT          NOT NULL DEFAULT 0,
    status            VARCHAR(24)  NOT NULL DEFAULT 'ACTIVE',
    is_default        TINYINT(1)   NOT NULL DEFAULT 0,
    note              TEXT         NULL,
    last_used_at      DATETIME(3)  NULL,
    created_at        DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    INDEX idx_compute_tier_status (account_tier, status),
    INDEX idx_compute_default (is_default, status)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

ALTER TABLE repo_branches
    ADD COLUMN compute_account_id VARCHAR(32) NULL AFTER token_id,
    ADD CONSTRAINT fk_rb_compute FOREIGN KEY (compute_account_id) REFERENCES compute_accounts(id) ON DELETE SET NULL,
    ADD INDEX idx_rb_compute (compute_account_id);

ALTER TABLE scan_tasks
    ADD COLUMN compute_account_id   VARCHAR(32)  NULL AFTER token_name,
    ADD COLUMN compute_account_name VARCHAR(128) NULL AFTER compute_account_id,
    ADD COLUMN compute_resolve_mode VARCHAR(24)  NULL AFTER compute_account_name;
