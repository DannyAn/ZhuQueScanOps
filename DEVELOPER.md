# DEVELOPER.md —— 本地开发与调试指南

面向开发者的本机（macOS）开发、联调与调试手册。配合 `scripts/` 下的本地脚本使用，几分钟即可把前端 + Java 后端跑起来。

> 生产构建、CI/CD 与部署拓扑见 [`项目仓库管理和构建部署指导.md`](项目仓库管理和构建部署指导.md)；项目整体介绍见 [`README.md`](README.md)。

---

## 一、先搞清楚：本仓库有两套后端

| 后端 | 位置 | 启动方式 | 数据存储 | 用途 |
| :--- | :--- | :--- | :--- | :--- |
| **Express 原型后端** | `server/` + `server.ts` | `npm run dev` | 本地 JSON 文件 `data/secguard-db.json` | 纯前端快速体验，**不经过 Java** |
| **Java 管控面** | `backend-java/` | `scripts/dev-backend.sh`（或 `scripts/dev-all.sh`） | H2 内存库（默认）/ MySQL 8 | 前后端真实联调、验证接口契约 |

> ⚠️ 最容易踩的坑：想联调 Java 后端时，**不要**用 `npm run dev`（它启动的是 Express 原型），而要用 `scripts/dev-frontend.sh` 或 `scripts/dev-all.sh`（Vite + `/api` 代理到 Java）。

---

## 二、环境准备

```bash
# 一键自检：Node / npm / JDK / Maven / Docker 版本 + 端口占用
npm run env:check      # 等价于 bash scripts/check-env.sh
```

要求：Node 18+、JDK 21+（本机 JDK 23 也可）、Maven 3.8+；Docker Desktop 仅「Docker MySQL」方式需要（且需手动启动 daemon）。

---

## 三、本地脚本一览

全部脚本位于 `scripts/`，可在仓库根目录直接运行，也有对应 npm 别名：

| 脚本 | npm 别名 | 作用 |
| :--- | :--- | :--- |
| `scripts/check-env.sh` | `npm run env:check` | 环境自检（工具版本 + 端口 + Docker 状态） |
| `scripts/dev-backend.sh` | `npm run dev:backend` | 启动 Java 后端（默认 H2 内存库） |
| `scripts/dev-frontend.sh` | `npm run dev:frontend` | 启动前端 Vite，并把 `/api` 代理到后端 |
| `scripts/dev-all.sh` | `npm run dev:all` | **一键启动**：后端后台 + 前端前台，Ctrl-C 同时停止 |
| `scripts/stop.sh` | `npm run dev:stop` | 停止本地前端(3000) / 后端(8080) 进程 |

### 脚本参数

```bash
# 后端：默认 H2 内存库；--mysql 用 Docker 起 MySQL 8；--rebuild 强制重新构建多模块
bash scripts/dev-backend.sh [--mysql] [--rebuild]

# 前端：--install 强制重装依赖；可用 PORT / VITE_API_PROXY_TARGET 覆盖端口与后端地址
bash scripts/dev-frontend.sh [--install]

# 一键：参数透传给 dev-backend，例如用 Docker MySQL 联调
bash scripts/dev-all.sh --mysql

# 停止：--mysql 额外停止 Docker MySQL 容器
bash scripts/stop.sh [--mysql]
```

---

## 四、三种开发模式

### 模式 A：纯前端原型（无需 Java / 数据库）

```bash
npm install --legacy-peer-deps
npm run dev            # Express 原型 + Vite 中间件，http://localhost:3000
```

适合只改 UI、快速预览。数据存于 `data/secguard-db.json`（删除即重置）。

### 模式 B：前端 + Java 后端（推荐，一键）

```bash
# 首次运行会先构建后端多模块并自动安装前端依赖，耐心等待
npm run dev:all        # 或 bash scripts/dev-all.sh
```

- 后端日志输出到 `.dev-backend.log`（`tail -f .dev-backend.log`）。
- 后端就绪后自动启动前端，浏览器访问 **http://localhost:3000**。
- 按 `Ctrl-C` 会同时停止前端与后端。

如需两个终端分开看日志：

```bash
# 终端 1
npm run dev:backend
# 终端 2
npm run dev:frontend
```

### 模式 C：前端 + Java 后端 + Docker MySQL（贴近生产）

先启动 Docker Desktop，再：

```bash
bash scripts/dev-all.sh --mysql     # 自动 docker compose up -d mysql 并等待 healthy
# 结束后
bash scripts/stop.sh --mysql        # 一并停止 MySQL 容器
```

MySQL 连接默认：`jdbc:mysql://localhost:3306/secguard_governance`（user `secguard` / pass `secguard_dev_pass`），详见 `backend-java/docker-compose.yml`。

---

## 五、调试技巧

### 1. 前端

- Vite 支持 HMR，改 `src/` 即时生效。
- 接口请求统一在 `src/lib/api.ts`，按 `snake_case` 契约与后端交互；领域类型在 `src/shared/types.ts`。
- 打开浏览器 DevTools 的 Network 面板，可看到所有 `/api/*` 请求经 Vite 代理到 `:8080`。

### 2. 后端

- 本地默认使用 **H2 内存库** 与 `local` Profile，启动时自动执行 `db/migration-h2` 下 `V1`–`V7` 并注入示例数据（3 仓库、2 算力账号、2 示例漏洞等），**每次重启重置**。
- **H2 控制台**：`http://localhost:8080/h2-console`
  - JDBC URL：`jdbc:h2:mem:secguard_local`
  - User：`sa`，Password 留空
- 后端日志：`npm run dev:all` 时写入 `.dev-backend.log`；单独启动时直接输出到终端。
- 改了后端源码后需重建：`bash scripts/dev-backend.sh --rebuild`。

### 3. 登录身份与权限调试

后端默认 `SECGUARD_SSO_ENABLED=false`（本地免登）。启动后当前身份为本地管理员 `secguard-admin`（`ADMIN`）。前端顶栏可切换不同调试身份（对应 `/api/auth/me` 返回的 `dev_switchable_users`：管理员 / 安全工程师 / 仓库责任人 / 审计员 / 只读访客），用于验证 RBAC 与仓库责任人越权拦截。

### 4. 常用接口自测（经前端 3000 代理或直接打 8080）

```bash
curl -s http://localhost:8080/api/health          # {"status":"UP",...}
curl -s http://localhost:8080/api/auth/me         # 当前身份与权限
curl -s http://localhost:8080/api/versions        # 版本矩阵
curl -s http://localhost:8080/api/repos           # 仓库资产
curl -s http://localhost:8080/api/overview        # 治理总览
# 经前端代理（应返回一致结果，证明代理联通）
curl -s http://localhost:3000/api/health
```

### 5. 前端质量检查

```bash
npm run lint           # tsc --noEmit 类型检查
npm run build          # 生产构建，产物在 dist/
```

---

## 六、端口与环境变量约定

| 项 | 默认值 | 覆盖方式 |
| :--- | :--- | :--- |
| 前端端口 | `3000` | `PORT=3001 npm run dev:frontend` |
| 后端端口 | `8080` | `SERVER_PORT=8081 npm run dev:backend` |
| 后端地址（前端代理目标） | `http://localhost:8080` | `VITE_API_PROXY_TARGET=... npm run dev:frontend` |
| MySQL 端口 | `3306` | `docker-compose.yml` |
| H2 内存库 | `jdbc:h2:mem:secguard_local` | `local` Profile 内置 |

---

## 七、常见问题

| 现象 | 处理 |
| :--- | :--- |
| `npm install` 报 `ERESOLVE` | 使用 `npm install --legacy-peer-deps`（脚本已内置） |
| `spring-boot:run` 报 `Unable to find a suitable main class` | 不要用 `-am`；脚本已改为先 `mvn install` 再运行 `secguard-bootstrap`（或用 fat jar `java -jar`） |
| 端口被占用 | `npm run dev:stop` 停止，或改 `PORT` / `SERVER_PORT` |
| Docker 方式报 `Cannot connect to the Docker daemon` | 先启动 Docker Desktop |
| 打开页面接口 404 / 连接被拒 | 确认是用 `scripts/dev-frontend.sh`（而非 `npm run dev`）且后端已启动 |
| 改了后端代码没生效 | 加 `--rebuild` 重新构建 |
| Java 版本相关异常 | 切换到 JDK 21（与 Dockerfile 一致） |

---

## 八、说明：后端启动相关的既有修复

为确保本机 `local` Profile 能正常启动，`backend-java` 中已做以下修正（使用最新代码即可直接启动，无需额外操作）：

1. 默认 SSO 适配器的条件装配改由 `@Bean + @ConditionalOnMissingBean` 完成（避免 `@ConditionalOnMissingBean` 误用于 `@Component` 导致 `SsoProviderPort` bean 缺失）。
2. `GovernanceAuthorizationSupport` 对 `RepoAssetQueryPort` 的注入加 `@Lazy`，打破 `RepoAssetQueryAdapter → AlertNotificationService → GovernanceAuthorizationSupport` 的构造器循环依赖。

若你从较早提交回退，可能会遇到上述启动报错，请重新合入这些修复。
---

## 九、制作发布安装包（make-release）

提供两种发布包：无 Docker（系统 Nginx + 外部 MySQL）与 Docker（compose 一键）。

```bash
npm run make-release                          # 默认 both：构建前后端并生成两种包
npm run make-release -- --mode standalone     # 仅生成无 Docker 包
npm run make-release -- --mode docker         # 仅生成 Docker 包
npm run make-release -- --skip-build          # 复用已有 dist/ 与后端 jar，快速重打包
npm run make-release -- --version 1.2.0       # 指定版本号（默认取 package.json version）
```

产物输出到 `release/`（含 `.tar.gz` 与 `.sha256` 校验文件）：

| 包 | 依赖 | 包内内容 |
| :--- | :--- | :--- |
| `zhuquescanops-<ver>-standalone.tar.gz` | 系统已装 **Nginx + MySQL 8.0+ + JRE 21** | 前端 `dist`、后端 `jar`、`nginx` 配置模板、`start.sh/stop.sh`、`config/env.example` |
| `zhuquescanops-<ver>-docker.tar.gz` | 已装 **Docker + compose** | `docker-compose.yml`、前后端 `Dockerfile`、前端 `dist`、后端 `jar`、`nginx.conf`、`start.sh/stop.sh`、`.env.example` |

两个包分别含 `start.sh / stop.sh` 与 `README.md`，解压后按各自 README 配置环境变量再启动。打包模板位于 `deploy/standalone/` 与 `deploy/docker/`，可按需定制。