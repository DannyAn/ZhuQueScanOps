# 朱雀 ScanOps（ZhuQueScanOps）

> 面向 **朱雀灵码 · secguard-clang** AI Coding Agent 的企业级 C/C++ 代码安全扫描与治理平台前端。

朱雀 ScanOps 是一套覆盖「仓库接入 → 版本矩阵 → 扫描调度 → 缺陷研判 → 缺陷闭环 → Rules 演进」的代码安全治理控制台，为 `secguard-clang`（`sgre` Tree-Sitter-C 前置事实引擎 + 29 个 AI Agent 漏洞研判 Skills）提供可视化治理入口。本仓库主体为 **React 单页应用（SPA）源码**，并同时内置了一套用于本地联调的 Node/Express 原型后端，以及一套可独立部署的 Java DDD 管控面（`backend-java/`）。

---

## 目录

- [核心能力](#核心能力)
- [技术栈](#技术栈)
- [仓库结构](#仓库结构)
- [快速开始](#快速开始)
- [环境变量](#环境变量)
- [架构说明](#架构说明)
- [相关文档](#相关文档)

---

## 核心能力

前端界面按六大治理域划分导航，覆盖静态安全治理全生命周期：

| 治理域 | 功能模块 | 说明 |
| :--- | :--- | :--- |
| **总览** | 治理总览 | 跨版本扫描收敛态势、待研判风险与近期调度活动汇总 |
| **资产管理** | 仓库资产 / 继承版本 / 仓库接入 | 维护仓库分支台账与责任人；基于已有版本批量继承配置；通过 YAML / CSV 模板批量导入仓库 |
| **扫描治理** | 版本治理 / 扫描任务 / 扫描计划 / 扫描结果 / SARIF 接入与预检 | 版本基线矩阵、手工/批量/定时扫描队列、定期计划与防重排队、SARIF 2.1.0 上传与 Git 变更预检 |
| **缺陷管理** | 问题研判 / DTS 问题单 / 缺陷闭环 | 结合源码上下文与 Agent 推理轨迹研判真实漏洞或误报，跟踪 DTS 提单与修复收敛 |
| **Skills 治理** | Skill 目录与策略 / 误报归因与记忆 / 插件配置 (TOML) | 管理 29 个 `SKILL.md` 契约、FP 指纹记忆台账、用户级与仓库级 `secguard.toml` 配置 |
| **系统设置** | 凭证管理 / 算力资源池 / DTS 集成配置 / 授权管理 / 操作日志 | Token 加密存储与脱敏、AI Agent 算力账号池与三级兜底调度、RBAC 授权与只读审计流水 |

核心特性：

- **版本基线矩阵**：按发布版本对比各仓库分支的检出、未确认、误报继承与 DTS 提单情况。
- **语义指纹误报继承**：人工研判的误报以指纹形式跨版本继承，反哺 `sgre` 过滤剪枝与 Skill 负样本。
- **AI Agent 扫描调度**：算力感知的公平出队、SSH 容器主动派发与 Pull Worker 双模执行、超长扫描的增量日志追踪。
- **缺陷闭环联动**：SARIF 入库自动建单、DTS 缺陷系统对接、修复收敛验证。

---

## 技术栈

**前端（本仓库主体）**

- React 19 + TypeScript
- Vite 8（开发服务器与生产构建）
- Tailwind CSS 4
- lucide-react（图标）、motion（动效）
- `@google/genai`（Gemini API 能力预留）

**内置原型后端（`server/`，用于本地一体化联调）**

- Node.js + Express 4 + `tsx`
- 文件级 JSON 持久化（`data/secguard-db.json`）
- `ssh2`（SSH 容器扫描编排）、`multer`（SARIF 上传）、`js-yaml`（TOML/YAML 配置）

**配套 Java 管控面（`backend-java/`）**

- Java 21 + Spring Boot 3.3 + Spring Data JPA / Hibernate
- MySQL 8.0+（生产） / H2 内存库（本地 `local` Profile）
- Flyway 版本化迁移、ShedLock 分布式调度、jsch（SSH）

---

## 仓库结构

```text
ZhuQueScanOps/
├── src/                          # 前端源码（React SPA）
│   ├── components/               # 业务视图与公共组件（扫描任务、缺陷研判、算力池等）
│   ├── config/                   # 平台元信息（About 弹窗配置）
│   ├── lib/                      # API 客户端、鉴权、导航路由、表单校验
│   ├── shared/                   # 前后端共享领域类型与 secguard.toml 支持
│   ├── App.tsx                   # 应用主框架与路由分发
│   ├── main.tsx                  # 前端入口
│   └── index.css                 # Tailwind 样式入口
├── server/                       # 内置 Node/Express 原型后端
│   ├── routes.ts                 # REST API 路由汇总
│   ├── db.ts                     # 数据存储与调度（data/secguard-db.json）
│   ├── auth.ts / crypto.ts       # 鉴权与 AES-256-GCM 加密
│   ├── sshRunner.ts / sshOrchestrator.ts   # SSH 容器扫描编排
│   ├── sarif.ts                  # SARIF 2.1.0 解析
│   ├── cron.ts / skillCatalog.ts
│   └── ...
├── server.ts                     # 原型全栈入口（Express + Vite 中间件）
├── backend-java/                 # 配套 Java DDD 管控面（可独立部署）
│   ├── secguard-shared-kernel/          # 共享内核、Port、加密、SSO 端口
│   ├── secguard-asset-context/          # 仓库资产、凭证、版本继承
│   ├── secguard-orchestration-context/  # 扫描任务状态机、定时计划、调度
│   ├── secguard-governance-context/     # SARIF 入库、误报账本、DTS 闭环
│   └── secguard-bootstrap/              # Spring Boot 入口、Flyway、安全 Filter
├── public/                       # 静态资源（favicon 等）
├── index.html                    # HTML 模板
├── vite.config.ts                # Vite 配置（含 /api 代理开关）
├── tsconfig.json
├── package.json
├── .env.example                  # 环境变量样例
├── 前后段调度AI Agent扫描流程设计.md
└── 项目仓库管理和构建部署指导.md
```

> `backend-java/` 的 DDD 分层细节、SSO 接入与 Worker 协议，详见 [`backend-java/README.md`](backend-java/README.md)。

---

## 快速开始

### 前置要求

- Node.js 18+（本仓库实测环境为 Node 26 / npm 12）
- 可选：JDK 21 + Maven 3.8+（运行 `backend-java/` 时）
- 可选：MySQL 8.0+（`backend-java/` 生产/准生产运行；本地可用内置 H2 免安装）

### 方式一：一体化原型服务（推荐用于快速体验）

内置 Express 原型后端与前端共用同一进程，数据以 JSON 文件持久化，无需数据库即可完整体验所有界面与接口。

```bash
npm install
npm run dev          # 启动 Express + Vite 中间件，默认 http://localhost:3000
```

- 数据默认落盘至 `data/secguard-db.json`（已被 `.gitignore` 忽略，重启保留，删除即重置）。
- 健康检查：`GET http://localhost:3000/api/health`。

### 方式二：前端直连 Java 管控面（前后端分离联调）

前端仅作为纯 Vite 开发服务器运行，通过 `VITE_API_PROXY_TARGET` 将 `/api/*` 代理到本地 Java 后端。

```bash
# 终端 1：启动 Java 控制面（H2 内存库，免装 MySQL，内置免登管理员与示例数据）
cd backend-java
mvn -pl secguard-bootstrap spring-boot:run -Dspring-boot.run.profiles=local

# 终端 2：在仓库根目录启动前端并代理 /api 到 :8080
npm install
VITE_API_PROXY_TARGET=http://localhost:8080 npx vite --port 3000
```

浏览器访问 `http://localhost:3000` 即可联调整套界面与 Java 接口契约。Java 端健康检查：`curl http://localhost:8080/api/health`。H2 控制台：`http://localhost:8080/h2-console`（JDBC `jdbc:h2:mem:secguard_local`，用户 `sa`，密码留空）。

### 生产构建

```bash
npm run build        # vite build，产物输出到 dist/
npm run lint         # tsc --noEmit 类型检查
```

构建产物为纯静态资源，生产环境建议交由 Nginx / CDN 托管（SPA History 回退 + `/api` 反向代理），而非由 Node 进程承载。若沿用内置服务托管，可用：

```bash
NODE_ENV=production npm run start   # 读取 dist/ 并以静态方式提供前端
```

### 常用脚本

| 脚本 | 命令 | 用途 |
| :--- | :--- | :--- |
| `npm run dev` | `tsx server.ts` | 启动原型全栈服务（Express + Vite 中间件） |
| `npm run start` | `node server.ts` | 以 Node 直接运行内置服务（生产模式下托管 `dist/`） |
| `npm run build` | `vite build` | 生产构建前端静态资源 |
| `npm run preview` | `vite preview` | 预览构建产物 |
| `npm run lint` | `tsc --noEmit` | TypeScript 类型检查 |
| `npm run clean` | `rm -rf dist server.js` | 清理构建产物 |

---

## 环境变量

复制 `.env.example` 为 `.env` 后按需填写。常用变量：

| 变量 | 作用域 | 说明 |
| :--- | :--- | :--- |
| `GEMINI_API_KEY` | 原型后端 | Gemini AI API 调用密钥 |
| `SECGUARD_TOKEN_ENCRYPTION_KEY` | 原型后端 | 加密存储 Git/DTS Token 的 32 字节 hex 或口令 |
| `DTS_API_BASE_URL` / `DTS_API_TOKEN` | 原型后端 | 外部 DTS 缺陷系统接口地址与访问令牌 |
| `SECGUARD_SSO_ENABLED` / `SECGUARD_SSO_PROVIDER` | 原型后端 | 企业 SSO 开关与认证模式（`TRUSTED_HEADER` / `OIDC` 等） |
| `SECGUARD_ADMIN_USERS` | 原型后端 | 引导管理员用户名/邮箱（逗号分隔） |
| `SECGUARD_SESSION_SECRET` / `SECGUARD_WORKER_TOKEN` | 原型后端 | SSO 会话签名密钥 / Worker 共享鉴权令牌 |
| `VITE_API_PROXY_TARGET` | 前端 | 将 `/api` 代理到指定 Java 后端地址（如 `http://localhost:8080`） |
| `VITE_APP_VERSION` / `VITE_GIT_SHA` / `VITE_BUILD_TIME` | 前端构建 | 注入 About 弹窗显示的版本信息 |
| `VITE_SUPPORT_OWNER` / `VITE_SUPPORT_EMAIL` / `VITE_SUPPORT_CHANNEL` | 前端 | About 弹窗维护人联系方式 |

> `backend-java/` 的核心配置（`DB_URL`、`DB_USERNAME`、`DB_PASSWORD`、`SECGUARD_MASTER_KEY`、`SECGUARD_MAX_GLOBAL_CONCURRENCY` 等）见 [`backend-java/README.md`](backend-java/README.md) 与 [`项目仓库管理和构建部署指导.md`](项目仓库管理和构建部署指导.md)。所有密钥严禁提交至 Git，请通过环境变量 / Secret 注入。

---

## 架构说明

平台由「展示层 — 管控面 — 执行面」三层构成：

```text
[ 企业用户浏览器 ]
        │ HTTPS
        ▼
[ 前端 SPA（本仓库 src/） ]  ── /api/**（snake_case JSON 契约）──▶  [ 控制面 ]
                                                                     ├─ 内置 Express 原型后端（server/，JSON 持久化，开发联调）
                                                                     └─ Java DDD 管控面（backend-java/，MySQL + Flyway，生产）
                                                                              ▲
                                                                              │ POST /claim · /heartbeat · /complete（X-Worker-Token）
                                                                     [ secguard-clang Go Workers（无状态扫描执行面） ]
```

- **展示层（`src/`）**：React SPA，统一通过 `src/lib/api.ts` 访问后端，`src/shared/types.ts` 以 `snake_case` 对齐后端契约，杜绝字段漂移。
- **原型后端（`server/`）**：与前端同源的单进程 Express 服务，内置全部 REST 路由、JSON 文件存储、SSH 扫描编排与 SARIF 解析，便于无依赖本地体验。
- **Java 管控面（`backend-java/`）**：Spring Boot DDD 多模块，生产级持久化（MySQL + Flyway + ShedLock），对外暴露与原型后端 100% 协议兼容的 API，并为 Go 执行面提供标准 Worker 协议。
- **执行面**：既有 `secguard-clang`（约 20 万行 Go）经 `sgre` 语法树事实抽取 + AI Agent 研判产出 SARIF 2.1.0，回传控制面完成误报继承与 DTS 建单。

调度与执行细节（SSH 脱离终端拉起、SFTP 增量日志、算力三级兜底等）见下方设计文档。

---

## 相关文档

| 文档 | 内容 |
| :--- | :--- |
| [`前后段调度AI Agent扫描流程设计.md`](前后段调度AI%20Agent扫描流程设计.md) | 双阶段调度架构、算力资源池、公平出队算法、超长扫描实时日志方案、Jenkins 对接清单 |
| [`项目仓库管理和构建部署指导.md`](项目仓库管理和构建部署指导.md) | 单仓库组织、macOS 本机前后端联调、生产拓扑、CI/CD 与发布核对清单 |
| [`DEVELOPER.md`](DEVELOPER.md) | 本地开发与调试指南：`scripts/` 本地脚本、三种联调模式、调试技巧与常见问题 |
| [`backend-java/README.md`](backend-java/README.md) | Java DDD 后端分层、快速启动、SSO 接入、Worker 协议、告警与审计 |
