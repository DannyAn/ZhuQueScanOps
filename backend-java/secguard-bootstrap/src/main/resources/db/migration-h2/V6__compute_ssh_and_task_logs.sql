-- Zhuque ScanOps Governance H2 In-Memory Schema (Flyway V6: SSH Execution Hosts & Task Live Logs)

ALTER TABLE compute_accounts ADD COLUMN IF NOT EXISTS ssh_host VARCHAR(255) NOT NULL DEFAULT '';
ALTER TABLE compute_accounts ADD COLUMN IF NOT EXISTS ssh_port INT NOT NULL DEFAULT 22;
ALTER TABLE compute_accounts ADD COLUMN IF NOT EXISTS ssh_username VARCHAR(64) NOT NULL DEFAULT 'secguard';
ALTER TABLE compute_accounts ADD COLUMN IF NOT EXISTS masked_ssh_password VARCHAR(64) NOT NULL DEFAULT '';
ALTER TABLE compute_accounts ADD COLUMN IF NOT EXISTS encrypted_ssh_password CLOB NULL;
ALTER TABLE compute_accounts ADD COLUMN IF NOT EXISTS agent_cli VARCHAR(32) NOT NULL DEFAULT 'codeagent';
ALTER TABLE compute_accounts ADD COLUMN IF NOT EXISTS secguard_bin VARCHAR(255) NOT NULL DEFAULT '/secguard-clang/secguard';
ALTER TABLE compute_accounts ADD COLUMN IF NOT EXISTS ssh_work_dir VARCHAR(255) NOT NULL DEFAULT '/tmp/secguard-runs';
ALTER TABLE compute_accounts ADD COLUMN IF NOT EXISTS ssh_verified_at TIMESTAMP(3) NULL;
ALTER TABLE compute_accounts ADD COLUMN IF NOT EXISTS ssh_probe_summary VARCHAR(512) NULL;

ALTER TABLE scan_tasks ADD COLUMN IF NOT EXISTS execution_phase VARCHAR(32) NULL;
ALTER TABLE scan_tasks ADD COLUMN IF NOT EXISTS ssh_host VARCHAR(255) NULL;
ALTER TABLE scan_tasks ADD COLUMN IF NOT EXISTS agent_cli VARCHAR(32) NULL;
ALTER TABLE scan_tasks ADD COLUMN IF NOT EXISTS remote_pid BIGINT NULL;
ALTER TABLE scan_tasks ADD COLUMN IF NOT EXISTS remote_work_dir VARCHAR(512) NULL;
ALTER TABLE scan_tasks ADD COLUMN IF NOT EXISTS log_offset BIGINT NOT NULL DEFAULT 0;
ALTER TABLE scan_tasks ADD COLUMN IF NOT EXISTS execution_log_tail CLOB NULL;
ALTER TABLE scan_tasks ADD COLUMN IF NOT EXISTS force_full_scan BOOLEAN NOT NULL DEFAULT FALSE;
CREATE INDEX IF NOT EXISTS idx_scan_tasks_ssh_backend ON scan_tasks (execution_backend, status);
