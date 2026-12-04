-- Zhuque ScanOps Governance H2 In-Memory Schema (Flyway V7: Two-Tier secguard.toml Configurations)

CREATE TABLE IF NOT EXISTS secguard_toml_configs (
    id              VARCHAR(128) NOT NULL PRIMARY KEY,
    scope_type      VARCHAR(16)  NOT NULL,
    scope_key       VARCHAR(128) NOT NULL,
    override_mode   VARCHAR(32)  NOT NULL DEFAULT 'PLATFORM_OVERWRITE',
    inject_enabled  BOOLEAN      NOT NULL DEFAULT TRUE,
    raw_toml        CLOB         NOT NULL,
    structured_json CLOB         NOT NULL,
    updated_at      TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    updated_by      VARCHAR(128) NOT NULL DEFAULT '系统默认基线',
    CONSTRAINT uk_secguard_toml_scope UNIQUE (scope_type, scope_key)
);
CREATE INDEX IF NOT EXISTS idx_secguard_toml_type ON secguard_toml_configs (scope_type);
