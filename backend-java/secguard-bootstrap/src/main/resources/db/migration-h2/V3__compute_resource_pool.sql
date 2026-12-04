-- Zhuque ScanOps Governance H2 In-Memory Schema (Flyway V3: Compute Resource Pool)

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
    encrypted_secret  CLOB         NOT NULL,
    max_concurrency   INT          NOT NULL DEFAULT 2,
    daily_quota_limit INT          NOT NULL DEFAULT 150,
    used_today        INT          NOT NULL DEFAULT 0,
    status            VARCHAR(24)  NOT NULL DEFAULT 'ACTIVE',
    is_default        BOOLEAN      NOT NULL DEFAULT FALSE,
    note              CLOB         NULL,
    last_used_at      TIMESTAMP(3) NULL,
    created_at        TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3)
);
CREATE INDEX IF NOT EXISTS idx_compute_tier_status ON compute_accounts (account_tier, status);
CREATE INDEX IF NOT EXISTS idx_compute_default ON compute_accounts (is_default, status);

ALTER TABLE repo_branches ADD COLUMN IF NOT EXISTS compute_account_id VARCHAR(32) NULL;
ALTER TABLE repo_branches ADD CONSTRAINT fk_rb_compute FOREIGN KEY (compute_account_id) REFERENCES compute_accounts(id) ON DELETE SET NULL;
CREATE INDEX IF NOT EXISTS idx_rb_compute ON repo_branches (compute_account_id);

ALTER TABLE scan_tasks ADD COLUMN IF NOT EXISTS compute_account_id VARCHAR(32) NULL;
ALTER TABLE scan_tasks ADD COLUMN IF NOT EXISTS compute_account_name VARCHAR(128) NULL;
ALTER TABLE scan_tasks ADD COLUMN IF NOT EXISTS compute_resolve_mode VARCHAR(24) NULL;
