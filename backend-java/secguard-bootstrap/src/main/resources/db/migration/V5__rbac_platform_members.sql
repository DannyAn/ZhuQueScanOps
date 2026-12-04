-- Zhuque ScanOps Governance MySQL 8.0+ Schema (Flyway V5: Enterprise RBAC Platform Members)

CREATE TABLE IF NOT EXISTS platform_members (
    id            VARCHAR(64)  NOT NULL PRIMARY KEY,
    username      VARCHAR(128) NOT NULL,
    display_name  VARCHAR(128) NOT NULL,
    email         VARCHAR(255) NOT NULL DEFAULT '',
    department    VARCHAR(128) NOT NULL DEFAULT '',
    emp_no        VARCHAR(64)  NOT NULL DEFAULT '',
    role          VARCHAR(32)  NOT NULL DEFAULT 'VIEWER',
    auth_source   VARCHAR(32)  NOT NULL DEFAULT 'SSO_SYNC',
    enabled       TINYINT(1)   NOT NULL DEFAULT 1,
    note          TEXT         NULL,
    created_at    DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    updated_at    DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    last_login_at DATETIME(3)  NULL,
    CONSTRAINT uk_pm_username UNIQUE (username),
    INDEX idx_pm_role_enabled (role, enabled)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

INSERT IGNORE INTO platform_members (
    id, username, display_name, email, department, emp_no, role, auth_source, enabled, note
) VALUES
    ('mbr-admin', 'secguard-admin', '安全治理管理员', 'secguard-admin@corp.internal', '平台安全治理组', 'E00001', 'ADMIN', 'LOCAL_DEV', 1, '平台内置系统管理员，拥有全部权限'),
    ('mbr-sec-anjun', 'sec-anjun', '安俊', 'anjun@corp.internal', '安全架构与扫描中心', 'E01024', 'SECURITY_ENGINEER', 'SSO_SYNC', 1, '专职安全研判工程师，具备全局扫描调度、Skills 策略调优及问题研判权限'),
    ('mbr-dev-zhangwei', 'zhangwei', '张伟', 'zhangwei@corp.internal', 'RTOS 内核研发部', 'E02108', 'VIEWER', 'SSO_SYNC', 1, '默认普通访客，因担任 rtos-kernel-core 等仓库责任人自动继承对应分支执行/研判权'),
    ('mbr-dev-limin', 'limin', '李敏', 'limin@corp.internal', '外设驱动研发部', 'E02315', 'VIEWER', 'SSO_SYNC', 1, '默认普通访客，仅对名下负责的驱动仓库具备执行/研判权'),
    ('mbr-auditor-wang', 'audit-wang', '王审计', 'audit-wang@corp.internal', '信息安全合规审计部', 'E00880', 'AUDITOR', 'SSO_SYNC', 1, '专职日志审计员，可只读查看操作审计日志与权限台账'),
    ('mbr-viewer-lihua', 'lihua', '李华', 'lihua@corp.internal', '研发质量部', 'E03512', 'VIEWER', 'SSO_SYNC', 1, '普通只读访客，未担任任何仓库责任人，仅具备全站查看权限');
