-- Zhuque ScanOps Governance MySQL 8.0+ Schema (Flyway V4: AI Agent 29 Skills Governance Configs)

CREATE TABLE IF NOT EXISTS skill_governance_configs (
    skill_id                   VARCHAR(64)   NOT NULL PRIMARY KEY,
    mode                       VARCHAR(16)   NOT NULL DEFAULT 'ENFORCED',
    confidence_threshold       DECIMAL(4, 2) NOT NULL DEFAULT 0.78,
    custom_prompt_hint         TEXT          NULL,
    treesitter_exempt_macros   TEXT          NULL,
    updated_at                 DATETIME(3)   NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    updated_by                 VARCHAR(128)  NOT NULL DEFAULT '系统默认基线',
    INDEX idx_skill_mode (mode)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
