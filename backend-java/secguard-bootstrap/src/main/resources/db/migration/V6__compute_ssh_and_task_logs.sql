-- Zhuque ScanOps Governance MySQL 8.0+ Schema (Flyway V6: Phase 1 SSH Execution Hosts & Task Live Logs)

ALTER TABLE compute_accounts
    ADD COLUMN ssh_host               VARCHAR(255) NOT NULL DEFAULT '' AFTER note,
    ADD COLUMN ssh_port               INT          NOT NULL DEFAULT 22 AFTER ssh_host,
    ADD COLUMN ssh_username           VARCHAR(64)  NOT NULL DEFAULT 'secguard' AFTER ssh_port,
    ADD COLUMN masked_ssh_password    VARCHAR(64)  NOT NULL DEFAULT '' AFTER ssh_username,
    ADD COLUMN encrypted_ssh_password TEXT         NULL AFTER masked_ssh_password,
    ADD COLUMN agent_cli              VARCHAR(32)  NOT NULL DEFAULT 'codeagent' AFTER encrypted_ssh_password,
    ADD COLUMN secguard_bin           VARCHAR(255) NOT NULL DEFAULT '/secguard-clang/secguard' AFTER agent_cli,
    ADD COLUMN ssh_work_dir           VARCHAR(255) NOT NULL DEFAULT '/tmp/secguard-runs' AFTER secguard_bin,
    ADD COLUMN ssh_verified_at        DATETIME(3)  NULL AFTER ssh_work_dir,
    ADD COLUMN ssh_probe_summary      VARCHAR(512) NULL AFTER ssh_verified_at;

ALTER TABLE scan_tasks
    ADD COLUMN execution_phase        VARCHAR(32)  NULL AFTER execution_backend,
    ADD COLUMN ssh_host               VARCHAR(255) NULL AFTER execution_phase,
    ADD COLUMN agent_cli              VARCHAR(32)  NULL AFTER ssh_host,
    ADD COLUMN remote_pid             BIGINT       NULL AFTER agent_cli,
    ADD COLUMN remote_work_dir        VARCHAR(512) NULL AFTER remote_pid,
    ADD COLUMN log_offset             BIGINT       NOT NULL DEFAULT 0 AFTER remote_work_dir,
    ADD COLUMN execution_log_tail     MEDIUMTEXT   NULL AFTER log_offset,
    ADD COLUMN force_full_scan        TINYINT(1)   NOT NULL DEFAULT 0 AFTER execution_log_tail,
    ADD INDEX idx_scan_tasks_ssh_backend (execution_backend, status);
