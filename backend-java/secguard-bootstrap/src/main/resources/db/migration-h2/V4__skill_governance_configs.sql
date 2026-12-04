-- Zhuque ScanOps Governance H2 In-Memory Schema (Flyway V4: Skill Governance Configs)

CREATE TABLE IF NOT EXISTS skill_governance_configs (
    skill_id                   VARCHAR(64)   NOT NULL PRIMARY KEY,
    mode                       VARCHAR(16)   NOT NULL DEFAULT 'ENFORCED',
    confidence_threshold       DECIMAL(4, 2) NOT NULL DEFAULT 0.78,
    custom_prompt_hint         CLOB          NULL,
    treesitter_exempt_macros   CLOB          NULL,
    updated_at                 TIMESTAMP(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    updated_by                 VARCHAR(128)  NOT NULL DEFAULT '系统默认基线'
);
CREATE INDEX IF NOT EXISTS idx_skill_mode ON skill_governance_configs (mode);
