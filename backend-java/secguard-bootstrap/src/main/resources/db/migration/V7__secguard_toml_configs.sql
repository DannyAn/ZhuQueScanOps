-- Zhuque ScanOps Governance MySQL 8.0+ Schema (Flyway V7: Two-Tier secguard.toml Configurations)

CREATE TABLE IF NOT EXISTS secguard_toml_configs (
    id              VARCHAR(128)  NOT NULL PRIMARY KEY,
    scope_type      VARCHAR(16)   NOT NULL,
    scope_key       VARCHAR(128)  NOT NULL,
    override_mode   VARCHAR(32)   NOT NULL DEFAULT 'PLATFORM_OVERWRITE',
    inject_enabled  TINYINT(1)    NOT NULL DEFAULT 1,
    raw_toml        MEDIUMTEXT    NOT NULL,
    structured_json MEDIUMTEXT    NOT NULL,
    updated_at      DATETIME(3)   NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    updated_by      VARCHAR(128)  NOT NULL DEFAULT '系统默认基线',
    UNIQUE KEY uk_secguard_toml_scope (scope_type, scope_key),
    INDEX idx_secguard_toml_type (scope_type)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
