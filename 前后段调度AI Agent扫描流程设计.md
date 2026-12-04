# 前后端调度 AI Agent 扫描流程设计

**系统名称**：朱雀 ScanOps（`secguard-clang` 治理解析与调度控制台）  
**核心执行链**：`codeagent` / `opencode` / `claude` CLI + `/secguard-clang/secguard`（`sgre` Tree-Sitter-C 前置事实引擎 + 29 个 AI Agent 漏洞研判 Skills）

---

## 一、整体双阶段演进架构

结合当前「无独立 Jenkins 服务器、需通过固定 Docker 容器快速联调 `codeagent` + `secguard-clang`」与「未来对接公司既有 Jenkins CodeCheck 流水线」的双阶段诉求，调度体系采用**控制面与执行面解耦**的双阶段统一队列模型：

| 阶段 | 执行载体 | 任务驱动方式 | 算力/模型来源 | 过程日志获取方式 | 适用场景 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **第一阶段（当前已落地）** | 算力账号直连「扫描执行机 (SSH 固定容器)」 | 后端调度器主动 SSH + `setsid` 脱离终端拉起 | 算力资源池账号自带模型配置（`DeepSeek-Flash` / `DeepSeek-V4-1017` / `GLM-5.3` / `GLM-5.3-Auto`）与独立容器地址 | **SFTP 按字节偏移量 (`log_offset`) 增量拉取 + 本地持久化日志流** | 开发联调、单仓「立即扫描」闭环验证、小规模固定容器集群托管 |
| **第二阶段（企业集成规划）** | 公司既有 Jenkins CodeCheck 流水线集群 | 调度出队时调用 Jenkins Build-with-Parameters / 或外部 Runner Pull (`POST /api/scan-tasks/claim`) | 算力资源池动态签发短期模型租约 + Jenkins 节点凭证 | Jenkins Progressive Console API 增量拉取 + 标准 SARIF 2.1.0 回调上报 | 大规模全版本夜间批量巡检、CI/PR 门禁流水线融合 |

---

## 二、算力资源池与「扫描执行机」融合设计

在 AI 模型并发受限且早期仅配置 1–2 个开发者调试账号（后期扩展到 50 个员工独立账号 / 团队共享池）的场景下，**「算力账号」不仅承载模型与配额，还直接承载第一阶段的“扫描执行机 (SSH 固定容器)”配置**：

1. **三层动态算力解析优先级（无队头阻塞）**
   - `REPO_BOUND`：仓库显式绑定的指定/独立算力账号（员工独立账号，适合一仓一账号高并发隔离）。
   - `TEAM_POOL`：仓库未直绑或直绑账号停用/配额耗尽时，按仓库所属子系统自动匹配对应的团队共享算力池。
   - `GLOBAL_DEFAULT`：系统初始化或新仓库联调期未匹配团队池时，自动回退至全局默认研发调试账号（例如 `DeepSeek-Flash`）。

2. **算力账号结构扩展（第一阶段执行机字段）**
   - **扫描执行机（置于表单“高级配置”之前，便于开发阶段直接配置验证）**：
     - `ssh_host`：SSH 服务器 IP 或容器宿主机域名（如 `10.20.30.40`）。
     - `ssh_port`：SSH 端口（默认 `22`，支持容器映射端口如 `2222`）。
     - `ssh_username`：SSH 登录用户名（如 `secguard` / `root`）。
     - `ssh_password`：SSH 登录密码（服务端 **AES-256-GCM** 加密存储，列表与详情接口仅返回脱敏掩码 `masked_ssh_password`，绝不明文回传）。
     - `agent_cli`：容器预置 Agent CLI，默认 **`codeagent`**（对开源版 Claude Code 的封装命令行），同时兼容 `opencode` 与 `claude`。
     - `secguard_bin`：Agent CLI 内置触发的 **Slash 扫描指令**，默认 **`/secguard-clang/secguard`**（日常交互是在 Agent TUI 输入框中输入并回车执行；自动化调度时由控制面拼装进 `codeagent -p` / `claude -p` / `opencode run` 非交互命令行参数中触发）。
     - `ssh_work_dir`：容器内隔离工作目录，默认 **`/tmp/secguard-runs`**。
   - **高级配置（默认折叠）**：`api_base_url`、`raw_api_key`（AES-256-GCM 加密）、`max_concurrency`（单算力账号最大并发槽位）。

3. **前置连通性与能力探测（`POST /api/compute-accounts/:id/probe-ssh`）**
   - 支持管理员或仓库责任人点击「测试 SSH」，在 8 秒内完成真实 SSH 建连与容器环境自检：
     - `uname -srm`（系统架构）
     - `command -v git`（源码拉取能力）
     - `command -v codeagent / opencode / claude`（AI Agent CLI 可用性）
     - `secguard-clang` 插件/命令目录探测（`$HOME/.codeagent` / `$HOME/.claude` / `$HOME/.config/opencode`，仅在 `secguard-only` 模式检查宿主机二进制可执行权限）
     - `mkdir -p <ssh_work_dir> && df -Pk <ssh_work_dir>`（工作目录写权限与剩余磁盘空间）

---

## 三、「立即扫描」核心调度算法（Compute-Aware Fair Dispatch）

### 3.1 提交前准入与防重（Precheck & Snapshot）
1. **权限校验（RBAC）**：校验当前登录员工是否为 `ADMIN`、`SECURITY_ENGINEER`，或该仓库资产登记的 `dev_owner` / `security_owner`；无权人员（`AUDITOR`/`VIEWER`）直接返回 `403` 并记录 `DENIED` 审计日志。
2. **防重并发锁**：同一 `repo_branch_id` 同一时刻只允许存在 **1 个** 活动扫描任务（`PENDING` / `QUEUED` / `RUNNING`），禁止同一分支重复消耗 Agent 算力。
3. **目标不可变快照（`TargetSnapshot`）**：创建任务瞬间固化 `git_url`、`branch`、`version_code` 与创建时记录的 `commit_sha_at_creation`，避免扫描途中修改资产信息导致目标漂移。

### 3.2 算力感知公平出队调度算法（无队头阻塞）
后端调度循环周期性扫描 `QUEUED` 叶子任务，按以下约束与评分规则挑选下一批可执行任务：

1. **硬性约束过滤（Eligibility Filter）**
   - 全局并发上限：`active_running_slots < MAX_CONCURRENT_AGENT_TASKS`（默认 3，可按服务器与模型配额配置）。
   - 批次内部并发限流：同 `parent_task_id` 下正在运行子任务数 `< batch.concurrency_limit`。
   - 单仓互斥：目标 `repo_branch_id` 当前无其他 `RUNNING` 任务。
   - **算力账号槽位隔离**：解析该任务所属算力账号 `acc`，若 `activeOnAccount(acc) >= acc.max_concurrency` 或当日配额 `used_today >= daily_quota_limit` 且无可用降级账号，则**跳过该任务（不阻塞队列尾部其他算力账号的任务）**。

2. **多维公平优先级评分模型**
   $$\text{Score} = \text{ModeBoost} + \text{AgingBonus} - \text{AccountLoadPenalty} - \text{RetryPenalty}$$
   - `ModeBoost`：`MANUAL`（手工立即扫描）`= +40`、`BATCH`（手工批量）`= +20`、`SCHEDULED`（夜间计划）`= +10`，确保研发点击「立即扫描」可插队优先响应。
   - `AgingBonus`：`min(120, waitMinutes × 2)`，防止低优先级定时任务长期饥饿（等待 60 分钟后可获得最高 `+120` 补偿权重）。
   - `AccountLoadPenalty`：`activeOnAccount × 15`，优先把并发名额让给当前空闲的算力账号/容器，避免单个容器过载。
   - `RetryPenalty`：`retry_count × 5`，优先保障首次执行的任务。

3. **第一阶段主动派发 vs Pull Worker 双模协同**
   - 若解析出的可用算力账号配置了 `ssh_host`：控制面自动占用槽位（置任务为 `RUNNING`、`execution_backend = 'SSH_CONTAINER'`）并通过 SSH 异步启动容器扫描。
   - 若该账号尚未配置 `ssh_host`：任务保持 `QUEUED`，等待独立容器 Agent 或未来 Jenkins Runner 通过 `POST /api/scan-tasks/claim` 拉取执行。

---

## 四、30–60 分钟超长扫描执行与实时过程日志方案（核心难点）

由于 `sgre` 语法树事实抽取 + `codeagent` 跨文件深度研判通常耗时 **30 分钟至 1 小时**，**严禁**后端持有一个 SSH 长连接等待脚本执行结束——任何网络抖动、防火墙空闲断连（TCP Idle Timeout）、或平台服务热重启都会导致 `SIGHUP` 杀死容器内正在扫描的进程并丢失全部日志。

### 4.1 正确工程方案：SSH 脱离终端拉起 + SFTP 增量游标追踪

```
[朱雀控制面]                                        [固定 Docker 容器 (SSH Host)]
     │                                                        │
     ├── 1. SFTP 上传隔离执行包 <ssh_work_dir>/<task_id>/     │
     │      ├── git-askpass.sh (chmod 700, 克隆后立即自删)     │
     │      ├── secguard-policy.json (Skills + sgre 宏豁免策略)│
     │      └── run.sh (模型环境变量切换 + codeagent + secguard)│
     │                                                        │
     ├── 2. SSH 短连接执行 (1~2秒即断开):                       │
     │      setsid nohup bash run.sh > scan.log 2>&1 & echo $!├──> 启动独立进程组 PGID (PID 写入 run.pid)
     │                                                        │
     ├── 3. 周期轮询 / 前端实时查看日志 (每 6~10 秒):            │
     │      ├── SFTP stat(scan.log) 检查文件新字节长度          │
     │      ├── SFTP createReadStream({ start: log_offset })  ├──> 仅增量拉取新增日志片段（非全量重传）
     │      ├── 后端日志脱敏后追加至 data/task-logs/<id>.log     │
     │      └── 检查 exit.code 或 ps -p <pid>                  │
     │                                                        │
     ├── 4. 扫描完成:                                          │
     │      ├── SFTP 读取 out/commit.sha 与 out/result.sarif   │
     │      ├── 解析 SARIF 2.1.0 -> 误报继承入库 -> 自动建 DTS │
     │      └── 清理容器工作目录 rm -rf <ssh_work_dir>/<id>    │
     │                                                        │
     └── 5. 异常取消 (用户点击取消 / 超时回收):                  │
            └── SSH 执行 kill -TERM -<PGID> && rm -rf <id>    └──> 彻底终止 codeagent/secguard 进程树
```

### 4.2 容器内 `run.sh` 标准执行流水线与模型切换机制
控制面为每次任务创建独立的临时环境变量沙盒 `HOME="<workDir>/home"`，并将原宿主机容器用户 `$ORIG_HOME` 下的 `.codeagent` / `.claude` / `.config/opencode` 中的 `commands`、`plugins`、`skills` 软链映射进来（仅隔离 `config.json` / `settings.json`），从而**既保留容器内预装的 `/secguard-clang/secguard` 插件能力，又避免同一容器内并发任务相互覆盖模型配置**：

1. **阶段一 · `=== [PHASE:GIT_CLONE] ===`**
   - 若非强制全量重扫，先执行 `git ls-remote` 检查远端目标分支最新 Commit SHA 是否与 `last_commit_sha` 一致，一致则秒级返回 `SKIPPED_UNCHANGED` 节省算力。
   - 需要执行扫描时，通过临时 `GIT_ASKPASS="$WORKDIR/git-askpass.sh"` 注入 Git 只读访问令牌并执行 `git clone --depth=1 --branch "<branch>"`，克隆完成**立即 `rm -f git-askpass.sh`** 并记录 `git rev-parse HEAD > out/commit.sha`。
2. **阶段二 · `=== [PHASE:AGENT_MODEL_SWITCH] ===`**
   - 按算力账号配置，在隔离 `$HOME` 下自动写入对应配置文件并导出环境变量，确保 `codeagent`（默认）、`opencode` 或 `claude` 自动切换至指定算力模型：
     - 环境变量：`ANTHROPIC_BASE_URL` / `ANTHROPIC_API_KEY` / `ANTHROPIC_MODEL`、`OPENAI_BASE_URL` / `OPENAI_API_KEY` / `OPENAI_MODEL`、`CODEAGENT_PROVIDER` / `CODEAGENT_MODEL`、`SECGUARD_MODEL` / `SECGUARD_BASE_URL` / `SECGUARD_API_KEY`
     - 配置文件：`~/.codeagent/config.json`、`~/.claude/settings.json`、`~/.config/opencode/config.json`
3. **阶段三 · `=== [PHASE:SECGUARD_SCAN] ===`**
   - `/secguard-clang/secguard` 是在 AI Agent CLI 内部调用的 Slash 扫描指令（非独立 Linux 二进制）。控制面在 `cd "$REPO_DIR"` 下按非交互模式拼装命令行启动 Agent CLI（自动探测 `--help` 支持的标志位）：
     - `codeagent` / `claude`：`codeagent -p --model "$SECGUARD_MODEL" [--dangerously-skip-permissions] "/secguard-clang/secguard\n..."`
     - `opencode`：`opencode run [--model "$SECGUARD_MODEL"] "/secguard-clang/secguard\n..."`
   - Prompt 中同时透传仓库路径、策略快照 `secguard-policy.json` 与期望 SARIF 输出位置 `out/result.sarif`（同时兼容检索 `.codeagent/secguard-clang/scans/latest/result.sarif` 等默认输出目录）。
   - 实时标准输出与错误输出直接重定向至 `scan.log`，由控制面增量拉取呈现给前端实时终端面板。
4. **阶段四 · `=== [PHASE:SARIF_COLLECT] ===`**
   - 校验 SARIF 产物生成状态并将进程退出码写入 `out/exit.code`。若非零退出，控制面自动捕获末尾报错摘要进入自动重试或告警通知。

### 4.3 日志安全与防泄漏保障
- **绝不明文落盘密钥**：`git-askpass.sh` 克隆完即销毁；算力账号 `api_key` 与 `ssh_password` 仅在控制面内存解密并在隔离 `HOME` 中使用，任务结束后连同 `<workDir>` 一并 `rm -rf` 删除。
- **日志脱敏流水线**：每段增量拉取的 `scan.log` 均经过正则脱敏（抹除 `https://user:pass@`、`Bearer ***`、`sk-***`、`ghp_***` 与本次任务的真实密码/Token 字符串），再追加保存至本地文件 `data/task-logs/<task_id>.log`。
- **防命令注入校验**：所有拼接至远程 Shell 的路径、分支名、任务 ID 均经过正则白名单校验与 POSIX 单引号安全转义（`shQuote`）。

---

## 五、第二阶段：对接公司既有 Jenkins CodeCheck 流水线架构与调研清单

当企业研发团队正式接入公司统一定制 Jenkins CodeCheck 流水线时，控制面保留完全相同的队列、算力池、误报继承与 DTS 建单闭环，仅将「执行适配器」从 SSH 固定容器切换为 Jenkins 触发器：

### 5.1 对接模式
1. **触发阶段**：调度器选定任务后，调用 Jenkins Job API（携带 `TASK_ID`、`GIT_URL`、`BRANCH`、`SECGUARD_CALLBACK_URL`、`SECGUARD_POLICY_JSON` 与本次租约的模型参数，不阻塞等待构建结束）。
2. **流水线内执行**：公司 Jenkins Slave 节点按公司既有 `code check` 标准流程拉取代码，调用 `codeagent` + `/secguard-clang/secguard` 完成扫描。
3. **结果回传**：流水线末尾调用 `POST /api/scan-tasks/{taskId}/complete`（携带 `X-Worker-Token` 认证头、`commit_sha` 与 `sarif_payload`），朱雀控制面完成误报继承与告警派发。

### 5.2 去公司调研 Jenkins 对接时的核对清单（8 项必问）
1. **触发入口与鉴权方式**：Jenkins 是否提供标准 `buildWithParameters` API Token，是否允许通过参数动态传入 `GIT_URL`、`BRANCH` 与自定义模型环境变量？
2. **流水线并发队列上限**：公司共享 CodeCheck Jenkins 资源池最多同时支持多少个 C/C++ 编译/扫描任务？单个任务超时硬限制是否为 60 分钟以上？
3. **固定镜像环境确认**：Jenkins Agent 容器镜像是否已预装 `/secguard-clang/secguard` 与 `codeagent`（或支持挂载共享目录）？
4. **外网/内网大模型连通性**：Jenkins 构建节点所在网络区域（黄区/绿区/生产网）是否能直接访问算力账号配置的 `api_base_url`？
5. **过程日志接口**：公司 Jenkins 是否开放 `/job/<name>/<id>/logText/progressiveText?start=<offset>` 接口用于控制面同步增量构建日志？
6. **回调网络可达性**：Jenkins Slave 执行完能否直接 HTTP POST 访问朱雀平台 `/api/scan-tasks/{id}/complete`？若跨网段隔离，是否需改由朱雀轮询 Jenkins Artifact 归档中的 `result.sarif`？
7. **Git 凭证托管**：Jenkins 是否统一使用自身内置的 Git Credentials，无需控制面再下发 `token`？
8. **异常终止接口**：在朱雀界面点击「取消任务」时，Jenkins 是否允许控制面调用 `/job/<name>/<id>/stop` 中止构建？
