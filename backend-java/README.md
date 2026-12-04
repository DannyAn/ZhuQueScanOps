# 朱雀安全治理中枢 · Java DDD 后端服务 (`backend-java`)

基于 **Java 21 + Spring Boot 3.3 + MySQL 8.0+ + Flyway + ShedLock** 实现的领域驱动设计（DDD）管控面，与现有前端 `src/lib/api.ts` 保持 100% 协议兼容（Jackson 全局 `SNAKE_CASE`），并为 20 万行 Go `secguard-clang` 执行面提供标准 Worker 协议。

## 一、DDD 分层与限界上下文架构

```text
backend-java/
├── secguard-shared-kernel          # 共享内核：AggregateRoot、DomainEvent、Published Language 枚举、跨上下文 Port、AES-256-GCM SecretCipher、企业 SSO 端口 SsoProviderPort
├── secguard-asset-context          # 资产与凭证上下文：RepoBranch、GitToken、VersionInheritanceRecord、YAML/CSV 批量导入
├── secguard-orchestration-context  # 扫描编排与调度上下文：ScanTask（父子批次状态机）、ScanSchedule、ShedLock 调度、MySQL 8 FOR UPDATE SKIP LOCKED Worker 抢占
├── secguard-governance-context     # 缺陷治理与规则上下文：SarifParser、误报继承账本 FpLedgerEntry、Finding 研判、DtsTicket 闭环、规则演进
└── secguard-bootstrap              # 启动与装配层：Flyway V1 (MySQL 8 InnoDB) DDL、WorkerAuthFilter、EnterpriseSsoAuthFilter、SsoAuthController、GlobalExceptionHandler、Docker 部署
```

### DDD 关键隔离约束
1. **跨上下文零实体耦合**：`asset`、`orchestration`、`governance` 三个上下文之间仅通过 `secguard-shared-kernel` 中的防腐层 Port（`RepoAssetQueryPort`、`SarifIngestionPort`、`GovernanceQueryPort`、`ScanTaskQueryPort`、`SsoProviderPort`）通信，不直接引用彼此的 JPA Entity 或 Repository。
2. **充血聚合根**：业务逻辑内聚于 `RepoBranch.inheritTo(...)`、`ScanTask.claim(...) / rollupFromChildren(...)`、`Finding.markFalsePositive(...) / applyInheritedFalsePositive(...)`、`ScanSchedule.isDueForSlot(...)` 中，ApplicationService 仅负责事务边界与编排。
3. **无循环依赖**：每个上下文提供独立只读 `QueryAdapter`（仅依赖本上下文 Repository），保证 Spring Bean 依赖图为严格有向无环图（DAG）。

## 二、快速启动

### 1. Docker Compose 一键启动（MySQL 8.0 + Java Backend）
```bash
cd backend-java
export SECGUARD_MASTER_KEY="your-production-master-key"
export DB_PASSWORD="your-mysql-password"
docker compose up --build
```

### 2. 本地内存数据库一键启动与前后端联调（推荐开发调试，无需安装 MySQL）

后端已内置 **H2 内存数据库（MySQL 兼容模式）** 与 `local` Spring Profile（对应专属 `db/migration-h2` Flyway 脚本、便携式任务抢占查询、CORS 本地放行以及幂等初始示例数据 `LocalDevDataSeeder`）：

```bash
cd backend-java
mvn -pl secguard-bootstrap spring-boot:run -Dspring-boot.run.profiles=local
```

或先打包后以 `local` Profile 运行：
```bash
cd backend-java
mvn clean package -DskipTests
java -jar secguard-bootstrap/target/secguard-bootstrap-1.0.0.jar --spring.profiles.active=local
```

启动后特性说明：
- **零外部依赖**：自动在内存中初始化 `jdbc:h2:mem:secguard_local`，执行 `V1`–`V7` 建表并写入 3 个示例仓库、2 个算力池账号（含示例 SSH 执行机配置）、1 次扫描记录、2 条示例漏洞、默认 `~/.codeagent/secguard.toml` 基线及操作审计日志；每次重启自动重置为干净状态。
- **H2 控制台查看实时表数据**：浏览器访问 `http://localhost:8080/h2-console`
  - JDBC URL：`jdbc:h2:mem:secguard_local`
  - User Name：`sa`（Password 留空）
- **验证健康检查**：`curl http://localhost:8080/api/health`

### 3. 连接 MySQL 8.0+ 运行（生产/准生产）
确保本地已启动 MySQL 8.0+ 并创建数据库 `secguard_governance`（字符集 `utf8mb4`）：
```bash
cd backend-java
mvn clean package -DskipTests
java -jar secguard-bootstrap/target/secguard-bootstrap-1.0.0.jar
```

### 4. 前端 Vite 代理切换（前后端双终端一键联调冒烟）
在仓库根目录运行纯前端 Vite 并通过 `VITE_API_PROXY_TARGET` 将全部 `/api/*` 请求代理至本地 Java `local` Profile（`8080` 端口）：

```bash
# 终端 1：启动 Java 后端（H2 内存数据库，无需安装 MySQL）
cd backend-java
mvn -pl secguard-bootstrap spring-boot:run -Dspring-boot.run.profiles=local

# 终端 2：启动前端并代理 /api 到 :8080
npm install
VITE_API_PROXY_TARGET=http://localhost:8080 npx vite --port 3000
```

打开浏览器访问 `http://localhost:3000` 即可验证全部界面、H2 数据初始化及接口契约（`local` Profile 已内置本地免登管理员上下文与 `LocalDevDataSeeder` 示例数据）。


## 三、企业 SSO 登录预留接入指南

系统默认处于本地开发免登模式（`SECGUARD_SSO_ENABLED=false`），未配置 SSO 时 `EnterpriseSsoAuthFilter` 会自动注入 `localDevAdmin()` 上下文，不影响现有功能联调。

### 1. 预留接口端点
- `GET /api/auth/sso/config`：返回当前是否开启 SSO、认证模式与登录入口 URL
- `GET /api/auth/sso/login`：生成带 HMAC 签名的防 CSRF `state` 并重定向至企业 IdP（支持 `?json=true` 返回 JSON）
- `GET /api/auth/sso/callback`：校验 `state`、换取企业用户身份并签发 HttpOnly 会话 Cookie（`SECGUARD_SSO_SESSION`）
- `GET /api/auth/me`：返回当前登录态与 `AuthenticatedPrincipal`（含角色 `ADMIN / SECURITY_ENGINEER / DEVELOPER / AUDITOR`）
- `POST /api/auth/logout`：清除本地会话 Cookie 并返回 IdP 登出跳转地址

### 2. 支持三种企业集成方式（环境变量切换）
- **OIDC / OAuth2 授权码模式**（`SECGUARD_SSO_ENABLED=true`, `SECGUARD_SSO_PROVIDER=OIDC` 或 `OAUTH2`）：
  配置 `SECGUARD_SSO_CLIENT_ID`、`SECGUARD_SSO_CLIENT_SECRET`、`SECGUARD_SSO_AUTHORIZE_URL`、`SECGUARD_SSO_TOKEN_URL`、`SECGUARD_SSO_USERINFO_URL`、`SECGUARD_SSO_REDIRECT_URI` 及 `SECGUARD_SESSION_SECRET`。
- **企业统一网关透传模式**（`SECGUARD_SSO_ENABLED=true`, `SECGUARD_SSO_PROVIDER=TRUSTED_HEADER`）：
  从内部网关透传的 `X-SSO-User`、`X-SSO-Name`、`X-SSO-Email`、`X-SSO-Roles` 解析身份，并可选校验 `SECGUARD_SSO_GATEWAY_SECRET`（对应请求头 `X-SSO-Gateway-Secret`）。
- **自定义私有协议适配**：
  在 Spring 容器中注册自定义 `@Component` 实现 `secguard-shared-kernel` 中的 `SsoProviderPort` 接口，将自动覆盖默认的 `DefaultOidcSsoAdapter`（`@ConditionalOnMissingBean(SsoProviderPort.class)`）。

所有写操作（版本继承、扫描下发、定时计划、问题研判、DTS 提单）均会通过 `UserContextHolder.currentActorOrDefault(...)` 自动记录当前 SSO 用户的操作人审计标识。

## 四、Go `secguard-clang` Worker 对接流程

1. **领取任务**：`POST /api/scan-tasks/claim`（携带 `X-Worker-Token` 与 `{ "worker_id": "go-worker-01" }`），服务端基于 MySQL 8.0+ `FOR UPDATE SKIP LOCKED` 原子分配子任务并下发按需解密的 Git 凭证。
2. **心跳续约**：每 30 秒调用 `POST /api/scan-tasks/{id}/heartbeat`；若返回 `should_abort: true` 则终止本地分析进程。
3. **完成回调**：`POST /api/scan-tasks/{id}/complete` 回传 `SUCCEEDED` + `sarif_payload`、`SKIPPED_UNCHANGED` 或 `FAILED`，自动触发误报继承账本与父批次回写汇总。

## 五、系统告警通知与只读安全操作审计（Flyway V2）

Flyway `V2__alerts_and_audit_logs.sql` 新增两张核心治理表：`alert_notifications` 与 `audit_logs`，并通过 `secguard-shared-kernel` 中的防腐端口 `AlertNotificationPort` 与 `AuditLogPort` 解耦接入各限界上下文。

### 1. 告警通知中心 (`/api/notifications`)
- **自动触发源**：SARIF 入库检出 `CRITICAL` 待研判漏洞（按 `crit-open:{repo_branch_id}` 对未读告警去重合并）、扫描任务最终失败或调度看门狗超时失败（`task-failed:{task_id}`）。
- **接口端点**：
  - `GET /api/notifications`：支持 `status`、`severity`、`category`、`version`、`limit` 筛选并返回 `unread_count`。
  - `POST /api/notifications/{id}/read` 与 `POST /api/notifications/read-all`：标记已读。
  - `POST /api/notifications/{id}/acknowledge`：确认告警并写入一条 `ALERT_ACKNOWLEDGE` 审计记录。

### 2. 仅追加操作审计日志 (`/api/audit-logs`)
- **严格仅追加（Append-Only）**：`AuditLogRepository` 与 `AuditLogController` 仅提供写入端口与 `GET /api/audit-logs` 只读查询接口，不暴露任何修改或删除端点；`AuditLogService.record(...)` 使用 `Propagation.REQUIRES_NEW` 独立事务确保失败/越权事件同样落盘。
- **敏感信息脱敏**：Git Token、DTS API Token 与 SSO Secret 仅记录掩码或变更标记，绝不落库明文。
- **审计员 RBAC 约束**：当开启 `SECGUARD_SSO_ENABLED=true` 时，仅拥有 `AUDITOR` 或 `ADMIN` 角色的用户可查询操作日志；越权访问将返回 HTTP `403` 并自动记入 `AUDIT_LOG_READ_DENIED (DENIED)` 审计流水。

## 六、AI Agent 算力资源池与三级兜底调度（Flyway V3）

Flyway `V3__compute_resource_pool.sql` 新增 `compute_accounts` 表，并在 `repo_branches` 与 `scan_tasks` 中扩展算力映射与解析轨迹字段，解决多仓库并发扫描时的账号限流与分阶段落地问题。

### 1. 三级账号分层与解析优先级
- **分层定义（`ComputeAccountTier`）**：
  - `DEV_DEFAULT`：研发调试/上线兜底账号（1–2 个，支持 `is_default=true` 主兜底与备用账号）。
  - `TEAM_SHARED`：团队共享资源池账号（通过 `team_name` 逗号分隔子系统关键字自动匹配仓库所属 `subsystem`）。
  - `DEDICATED`：员工/仓库独立账号（支持 50+ 规模阶段一仓一账号独立配额隔离）。
- **调度解析链（`ComputeResolveMode`）**：
  1. `REPO_BOUND`：优先使用仓库显式绑定的 `ACTIVE` 算力账号；若绑定账号为 `QUOTA_EXHAUSTED` 或 `DISABLED`，写入 `CREDENTIAL_ALERT` 告警并自动降级；
  2. `TEAM_POOL`：按 `repo.subsystem` 自动匹配所属团队的 `ACTIVE` 共享池账号；
  3. `GLOBAL_DEFAULT`：兜底使用全局默认研发调试账号（适合新接入仓库和流水线调试初期）。

### 2. 算力池管理与策略一键切换接口 (`/api/compute-accounts`)
- `GET /api/compute-accounts`：按 `tier`、`status`、`search` 查询账号列表（仅返回 `masked_api_key`）、实时并发槽位、日配额消耗汇总及默认账号信息。
- `POST /api/compute-accounts` & `PATCH /api/compute-accounts/{id}`：新增/更新算力账号（AES-256-GCM 加密存储 `encrypted_secret`，校验 `api_base_url` 防 SSRF）。
- `POST /api/compute-accounts/{id}/set-default` & `POST /api/compute-accounts/{id}/reset-quota`：切换全局默认兜底账号 / 重置当日调用计数并恢复 `ACTIVE`。
- `POST /api/compute-accounts/batch-assign`：支持按 `ALL / VERSION / REPO_IDS` 范围一键切换 `USE_GLOBAL_DEFAULT`（全部切回默认调试账号）、`USE_TEAM_POOL`（切回团队共享池）、`AUTO_DEDICATED_1V1`（自动为每仓分配独立员工账号）或 `BIND_SPECIFIC`。
- `DELETE /api/compute-accounts/{id}`：删除非默认账号并自动解绑关联仓库。

### 3. Worker 领用算力凭证租约
- `POST /api/scan-tasks/claim` 在返回 `git_credential` 的同时，通过 `RepoAssetQueryPort.resolveAndLeaseComputeCredential(...)` 使用行级锁扣减当日配额（超限自动切换为 `QUOTA_EXHAUSTED` 并发出 `CREDENTIAL_ALERT` 告警），并返回临时解密的 `compute_credential` 供 Go `secguard-clang` 调用大模型网关。

