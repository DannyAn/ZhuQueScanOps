import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type {
  AgentCliType,
  AgentSkillConfig,
  AlertNotification,
  AlertNotificationCategory,
  AlertNotificationSeverity,
  AuditLogEntry,
  AuditModule,
  AuditResult,
  AuthSource,
  ComputeAccount,
  ComputeAccountRecord,
  ComputeAccountStatus,
  ComputeAccountTier,
  ComputeResolveMode,
  ContainerWorker,
  ContainerWorkerCapabilities,
  ContainerWorkerDispatchMode,
  DtsSettings,
  DtsTicket,
  DtsTicketStatus,
  Finding,
  FindingStatus,
  FpLedgerEntry,
  FpReasonCategory,
  GitTokenPublic,
  GitTokenRecord,
  InheritPrecheckItem,
  InheritPrecheckResult,
  OverlapPolicy,
  OvernightBatchItem,
  OvernightScanDigest,
  PlatformMember,
  PlatformRole,
  RepoBranch,
  RepoMatrixRow,
  RuleAnalyticsRow,
  ScanExecutionMode,
  ScanExecutionPhase,
  ScanRun,
  ScanSchedule,
  ScanTargetSnapshot,
  ScanTask,
  ScanTaskLogsResponse,
  ScanTaskPrecheckItem,
  ScanTaskPrecheckResult,
  ScanTaskStatus,
  ScanTriggerMode,
  ScheduleFrequency,
  SchedulerStatusInfo,
  SecguardRepoOverrideMode,
  SecguardRepoTomlBundle,
  SecguardRepoTomlOverviewRow,
  SecguardTomlRecord,
  SecguardTomlStructured,
  SecguardUserTomlBundle,
  Severity,
  SkillExecutionMode,
  VersionInheritanceRecord,
  VersionInheritanceResultItem,
  VersionSummary,
} from '../src/shared/types';
import {
  computeEffectiveRepoPreview,
  countSecguardContracts,
  createDefaultRepoTomlStructured,
  createDefaultUserTomlStructured,
  normalizeStructuredConfig,
  parseSecguardToml,
  SECGUARD_REPO_TOML_PATH,
  SECGUARD_USER_TOML_PATH,
  serializeSecguardToml,
} from '../src/shared/secguardToml';
import { extractIdentityTokens, matchesOwnerIdentity } from './auth';
import {
  buildCronForSchedule,
  computeNextRunAtZoned,
  getZonedDateParts,
  isValidTimeZone,
  matchesZonedParts,
  normalizeTimeZone,
  parseCronExpression,
} from './cron';
import {
  decryptSecret,
  encryptSecret,
  maskSecret,
  validateExternalWebhookUrl,
  validateSafeRepoUrl,
} from './crypto';
import { computeSemanticFingerprint, type ParsedSarifIssue } from './sarif';
import {
  SECGUARD_SKILL_CATALOG,
  createDefaultSkillConfigs,
  getSkillSpec,
  mapRuleIdToSkillId,
} from './skillCatalog';
import {
  type ComputeSshConfig,
  sanitizeLogText,
  validatePosixPath,
  validateSecguardCommand,
  validateSshHost,
  validateSshPort,
  validateSshUsername,
} from './sshRunner';

export const MAX_CONCURRENT_AGENT_TASKS = 3;

export interface DatabaseState {
  version: number;
  git_tokens: GitTokenRecord[];
  compute_accounts: ComputeAccountRecord[];
  skill_configs: Record<string, AgentSkillConfig>;
  repo_branches: RepoBranch[];
  scan_runs: ScanRun[];
  findings: Finding[];
  fp_ledger: FpLedgerEntry[];
  dts_tickets: DtsTicket[];
  dts_settings: DtsSettings;
  dts_seq: number;
  inheritance_logs: VersionInheritanceRecord[];
  scan_tasks: ScanTask[];
  scan_schedules: ScanSchedule[];
  alert_notifications: AlertNotification[];
  audit_logs: AuditLogEntry[];
  platform_members: PlatformMember[];
  container_workers: ContainerWorker[];
  secguard_toml_configs: SecguardTomlRecord[];
}

const DATA_DIR = path.resolve(process.cwd(), 'data');
const DB_PATH = path.join(DATA_DIR, 'secguard-db.json');
const TASK_LOG_DIR = path.resolve(DATA_DIR, 'task-logs');
const SAFE_TASK_ID_RE = /^[a-zA-Z0-9_-]{3,64}$/;

function makePrng(seed: number) {
  let state = seed >>> 0;
  return () => {
    state = (1664525 * state + 1013904223) >>> 0;
    return state / 0x100000000;
  };
}

function sevRank(s: Severity): number {
  switch (s) {
    case 'CRITICAL':
      return 4;
    case 'HIGH':
      return 3;
    case 'MEDIUM':
      return 2;
    case 'LOW':
      return 1;
  }
}

function severityToPriority(s: Severity): 'P0' | 'P1' | 'P2' | 'P3' {
  switch (s) {
    case 'CRITICAL':
      return 'P0';
    case 'HIGH':
      return 'P1';
    case 'MEDIUM':
      return 'P2';
    case 'LOW':
      return 'P3';
  }
}

interface RuleTemplate {
  rule_id: string;
  severity: Severity;
  file_suffix: string;
  fn_prefix: string;
  message: string;
  snippet: string;
  reasoning: string;
  likely_fp_category: FpReasonCategory;
}

const RULE_TEMPLATES: RuleTemplate[] = [
  {
    rule_id: 'secguard.null-deref',
    severity: 'HIGH',
    file_suffix: 'core/pkt_dispatch.c',
    fn_prefix: 'dispatch_rx_frame',
    message: '潜在空指针解引用：指针 skb_hdr 在未经 NULL 判空路径下直接访问成员 len',
    snippet: `struct pkt_hdr *skb_hdr = lookup_frame_hdr(ctx, frame_id);\nSECGUARD_ASSERT(skb_hdr != NULL);\nuint32_t payload_len = skb_hdr->len; /* secguard.null-deref */`,
    reasoning:
      'secguard-clang Clang CFG 分析发现 lookup_frame_hdr() 存在返回 NULL 的分支；SECGUARD_ASSERT 宏在当前编译单元为自定义日志宏而非 abort 契约，因此静态路径认为 skb_hdr 可能为空。',
    likely_fp_category: 'macro_contract',
  },
  {
    rule_id: 'secguard.oob-write',
    severity: 'CRITICAL',
    file_suffix: 'net/tlv_parser.c',
    fn_prefix: 'decode_tlv_option',
    message: '栈缓冲区越界写：memcpy 拷贝长度 tlv_len 未受限于目标栈数组 opt_buf[64]',
    snippet: `uint8_t opt_buf[64];\nuint16_t tlv_len = ntohs(raw_hdr->length);\nmemcpy(opt_buf, raw_hdr->value, tlv_len); /* potential OOB write */`,
    reasoning:
      'secguard-clang 污点引擎追踪到网络报文 raw_hdr->length 未经过 <= sizeof(opt_buf) 上界约束直接传入 memcpy，高概率触发栈溢出写。',
    likely_fp_category: 'sanitized_upstream',
  },
  {
    rule_id: 'secguard.use-after-free',
    severity: 'CRITICAL',
    file_suffix: 'mem/slab_cache.c',
    fn_prefix: 'reclaim_session_node',
    message: '释放后使用 (UAF)：会话节点 node 在释放后仍于链表摘除阶段读取 next 指针',
    snippet: `slab_free_obj(pool, node);\nif (node->flags & SESSION_ACTIVE) {\n    unlink_active_list(node->next);\n}`,
    reasoning:
      'secguard-clang 检测到 slab_free_obj(pool, node) 之后在同一作用域内仍读取 node->flags 与 node->next；需核实是否为自定义 arena 延迟回收契约。',
    likely_fp_category: 'custom_allocator',
  },
  {
    rule_id: 'secguard.oob-read',
    severity: 'HIGH',
    file_suffix: 'crypto/asn1_der.c',
    fn_prefix: 'parse_der_oid',
    message: '缓冲区越界读：偏移游标 cursor + tag_len 可能超出输入切片 end_ptr',
    snippet: `while (cursor < end_ptr) {\n    uint8_t tag = *cursor++;\n    uint8_t len = *cursor++; /* unchecked cursor advance */\n}`,
    reasoning:
      '在解析变长 DER 字节流时，首次判断 cursor < end_ptr 后连续两次自增解引用，若输入仅剩 1 字节将造成 1 字节越界读。',
    likely_fp_category: 'caller_invariant',
  },
  {
    rule_id: 'secguard.integer-overflow',
    severity: 'HIGH',
    file_suffix: 'storage/blk_extent.c',
    fn_prefix: 'alloc_extent_table',
    message: '整数溢出导致堆分配过小：count * sizeof(struct blk_desc) 在 32 位算术下可能回绕',
    snippet: `uint32_t bytes = entry_count * sizeof(struct blk_desc);\nstruct blk_desc *tbl = (struct blk_desc *)kalloc(bytes);`,
    reasoning:
      '当 entry_count 来自外部 ioctl 参数且接近 0x10000000 时，乘法溢出导致 kalloc 分配字节远小于预期，后续索引写入将引发堆越界。',
    likely_fp_category: 'caller_invariant',
  },
  {
    rule_id: 'secguard.double-free',
    severity: 'CRITICAL',
    file_suffix: 'ipc/msg_queue.c',
    fn_prefix: 'cleanup_ipc_channel',
    message: '双重释放风险：错误回滚路径中 msg_buf 被 error_cleanup 与主退出路径重复 free',
    snippet: `if (send_err != 0) {\n    free(msg_buf);\n    goto out_err;\n}\nout_err:\nfree(msg_buf); /* double-free path */`,
    reasoning:
      '控制流图显示 send_err != 0 分支释放 msg_buf 后跳转至统一标签 out_err 再次执行 free(msg_buf)，且未置空指针。',
    likely_fp_category: 'unreachable_branch',
  },
  {
    rule_id: 'secguard.uninit-var',
    severity: 'MEDIUM',
    file_suffix: 'hal/uart_dma.c',
    fn_prefix: 'read_dma_status_reg',
    message: '未初始化栈变量使用：status_mask 在超时分支未赋值即参与位运算',
    snippet: `uint32_t status_mask;\nif (hw_ready) {\n    status_mask = MMIO_READ32(UART_BASE + 0x14);\n}\nreturn status_mask & DMA_ERR_BITS;`,
    reasoning:
      '当 hw_ready 为 false 时 status_mask 保持栈上未初始化随机值并返回给调用方。',
    likely_fp_category: 'hardware_mmio',
  },
  {
    rule_id: 'secguard.format-string',
    severity: 'HIGH',
    file_suffix: 'cli/diag_shell.c',
    fn_prefix: 'emit_audit_log',
    message: '格式化字符串漏洞：外部输入 cmd_arg 直接作为 snprintf 格式参数传递',
    snippet: `char log_line[256];\nsnprintf(log_line, sizeof(log_line), user_cmd_arg);`,
    reasoning:
      'user_cmd_arg 未经过硬编码 "%s" 格式占位符包裹，若包含 %n/%s 占位符可导致栈信息泄露或内存写。',
    likely_fp_category: 'sanitized_upstream',
  },
  {
    rule_id: 'secguard.lock-mismatch',
    severity: 'MEDIUM',
    file_suffix: 'sched/rt_mutex.c',
    fn_prefix: 'update_sched_prio',
    message: '自旋锁未配对释放：在 -EBUSY 早返回分支遗漏 spin_unlock(&rq_lock)',
    snippet: `spin_lock(&rq_lock);\nif (task->state == TASK_DEAD) {\n    return -EBUSY; /* missing spin_unlock */ \n}\nspin_unlock(&rq_lock);`,
    reasoning:
      '锁状态机追踪表明 task->state == TASK_DEAD 分支直接 return -EBUSY，将导致后续调度路径死锁。',
    likely_fp_category: 'macro_contract',
  },
  {
    rule_id: 'secguard.cmd-injection',
    severity: 'CRITICAL',
    file_suffix: 'sys/netcfg_helper.c',
    fn_prefix: 'apply_iface_mtu',
    message: '命令注入风险：未校验的接口名 ifname 拼接至 system() Shell 命令执行',
    snippet: `char cmd[128];\nsnprintf(cmd, sizeof(cmd), "ifconfig %s mtu %u", ifname, mtu);\nsystem(cmd);`,
    reasoning:
      'ifname 来自持久化配置读取接口，若包含元字符可注入任意系统命令，建议替换为 ioctl(SIOCSIFMTU) 系统调用。',
    likely_fp_category: 'sanitized_upstream',
  },
];

const REPO_CATALOG: Array<{ name: string; subsystem: string }> = [
  { name: 'rtos-kernel-core', subsystem: '内核调度' },
  { name: 'rtos-mm-slab', subsystem: '内存管理' },
  { name: 'rtos-ipc-broker', subsystem: '进程通信' },
  { name: 'netstack-tcpip', subsystem: '协议栈' },
  { name: 'netstack-tls-engine', subsystem: '加密传输' },
  { name: 'netstack-http3-quic', subsystem: '传输协议' },
  { name: 'netstack-dns-resolver', subsystem: '网络服务' },
  { name: 'netstack-bgp-routing', subsystem: '路由转发' },
  { name: 'netstack-ospf-daemon', subsystem: '路由转发' },
  { name: 'netstack-dhcpv6', subsystem: '网络接入' },
  { name: 'drv-pcie-nvme', subsystem: '存储驱动' },
  { name: 'drv-eth-100g-mac', subsystem: '网卡驱动' },
  { name: 'drv-uart-pl011', subsystem: '外设驱动' },
  { name: 'drv-spi-nor-flash', subsystem: '外设驱动' },
  { name: 'drv-i2c-pmic', subsystem: '电源管理' },
  { name: 'drv-usb3-xhci', subsystem: '总线驱动' },
  { name: 'drv-canfd-ctrl', subsystem: '车载总线' },
  { name: 'drv-gpu-drm-lite', subsystem: '图形驱动' },
  { name: 'crypto-sm2-sm4-hw', subsystem: '密码模块' },
  { name: 'crypto-mbed-adaptor', subsystem: '密码模块' },
  { name: 'crypto-x509-verifier', subsystem: '证书校验' },
  { name: 'crypto-keystore-tee', subsystem: '安全飞地' },
  { name: 'boot-uefi-shim', subsystem: '安全启动' },
  { name: 'boot-uboot-spl', subsystem: '安全启动' },
  { name: 'boot-ota-updater', subsystem: '固件升级' },
  { name: 'storage-ext4-journal', subsystem: '文件系统' },
  { name: 'storage-squashfs-ro', subsystem: '文件系统' },
  { name: 'storage-raid-engine', subsystem: '存储引擎' },
  { name: 'storage-iscsi-target', subsystem: '网络存储' },
  { name: 'sec-seccomp-filter', subsystem: '访问控制' },
  { name: 'sec-audit-collector', subsystem: '审计日志' },
  { name: 'sec-ids-dpi-parser', subsystem: '报文检测' },
  { name: 'sec-firewall-nft', subsystem: '包过滤' },
  { name: 'sec-vpn-ipsec-ikev2', subsystem: '隧道加密' },
  { name: 'telemetry-prometheus-c', subsystem: '可观测性' },
  { name: 'telemetry-ebpf-probe', subsystem: '内核探针' },
  { name: 'telemetry-coredump-agent', subsystem: '故障诊断' },
  { name: 'cli-vtysh-parser', subsystem: '命令行' },
  { name: 'cli-snmp-v3-agent', subsystem: '网管协议' },
  { name: 'cli-netconf-yang', subsystem: '配置管理' },
  { name: 'media-rtp-jitterbuf', subsystem: '流媒体' },
  { name: 'media-h265-demux', subsystem: '流媒体' },
  { name: 'media-opus-codec-c', subsystem: '音频编解码' },
  { name: 'virt-kvm-virtio-net', subsystem: '虚拟化' },
  { name: 'virt-vhost-blk', subsystem: '虚拟化' },
  { name: 'container-oci-crun', subsystem: '容器运行时' },
  { name: 'db-lsm-kvstore-c', subsystem: '嵌入式存储' },
  { name: 'db-sqlite-vfs-enc', subsystem: '嵌入式存储' },
  { name: 'ha-keepalived-vrrp', subsystem: '高可用' },
  { name: 'ha-raft-consensus-c', subsystem: '分布式一致性' },
  { name: 'hal-arm64-gicv3', subsystem: '芯片抽象层' },
  { name: 'hal-riscv-plic', subsystem: '芯片抽象层' },
  { name: 'hal-watchdog-timer', subsystem: '可靠性' },
  { name: 'sdk-libcommon-utils', subsystem: '基础库' },
];

const DEV_OWNERS = [
  '张伟 (zhangwei)',
  '李敏 (limin)',
  '王磊 (wanglei)',
  '陈浩 (chenhao)',
  '刘洋 (liuyang)',
  '赵雪 (zhaoxue)',
  '孙宇 (sunyu)',
  '周杰 (zhoujie)',
  '吴桐 (wutong)',
  '郑凯 (zhengkai)',
];

const SEC_OWNERS = ['安俊 (sec-anjun)', '林溪 (sec-linxi)', '韩宇 (sec-hanyu)'];

const VERSIONS: Array<{ version_code: string; branch: string; daysAgoBase: number }> = [
  { version_code: 'V3.2.0-LTS', branch: 'release/v3.2-lts', daysAgoBase: 1 },
  { version_code: 'V4.0.0-RC2', branch: 'release/v4.0-rc2', daysAgoBase: 0 },
  { version_code: 'V4.1.0-DEV', branch: 'main', daysAgoBase: 0 },
];

function createSeedDatabase(): DatabaseState {
  const rand = makePrng(20261126);
  const now = new Date('2026-11-26T01:45:00Z').getTime();

  const git_tokens: GitTokenRecord[] = [
    {
      id: 'tok-codehub-yellow',
      name: 'CodeHub 黄区研发仓库令牌 (RO)',
      provider: 'CODEHUB_YELLOW',
      host_domain: 'codehub-y.test.com',
      username: 'secguard-yellow-bot',
      masked_token: maskSecret('ch-y-secguard-92d4a1b8'),
      encrypted_secret: encryptSecret('ch-y-secguard-92d4a1b8'),
      scope: 'read_repository, read_api',
      created_at: new Date(now - 50 * 86400_000).toISOString(),
      last_used_at: new Date(now - 1200_000).toISOString(),
    },
    {
      id: 'tok-codehub-green',
      name: 'CodeHub 绿区核心受控令牌 (RO)',
      provider: 'CODEHUB_GREEN',
      host_domain: 'codehub-g.test.com',
      username: 'secguard-green-bot',
      masked_token: maskSecret('ch-g-secguard-63f7c0e4'),
      encrypted_secret: encryptSecret('ch-g-secguard-63f7c0e4'),
      scope: 'read_repository',
      created_at: new Date(now - 48 * 86400_000).toISOString(),
      last_used_at: new Date(now - 2400_000).toISOString(),
    },
    {
      id: 'tok-open-zone',
      name: 'Open 开放区代码仓访问令牌 (RO)',
      provider: 'OPEN_ZONE',
      host_domain: 'open.test.com',
      username: 'secguard-open-bot',
      masked_token: maskSecret('open-secguard-55a8e3d1'),
      encrypted_secret: encryptSecret('open-secguard-55a8e3d1'),
      scope: 'read_repository, read_api',
      created_at: new Date(now - 46 * 86400_000).toISOString(),
      last_used_at: new Date(now - 3000_000).toISOString(),
    },
    {
      id: 'tok-gitlab-prod',
      name: 'GitLab 内网研发平台主令牌 (RO)',
      provider: 'GITLAB',
      host_domain: 'gitlab.internal.corp',
      username: 'secguard-bot',
      masked_token: maskSecret('glpat-secguard-prod-98a4f2c1'),
      encrypted_secret: encryptSecret('glpat-secguard-prod-98a4f2c1'),
      scope: 'read_repository, read_api',
      created_at: new Date(now - 45 * 86400_000).toISOString(),
      last_used_at: new Date(now - 3600_000).toISOString(),
    },
    {
      id: 'tok-github-oss',
      name: 'GitHub 企业组织只读 PAT',
      provider: 'GITHUB',
      host_domain: 'github.com',
      username: 'secguard-ci',
      masked_token: maskSecret('ghp_secguard_oss_77b3e1d9'),
      encrypted_secret: encryptSecret('ghp_secguard_oss_77b3e1d9'),
      scope: 'repo (read)',
      created_at: new Date(now - 30 * 86400_000).toISOString(),
      last_used_at: new Date(now - 7200_000).toISOString(),
    },
    {
      id: 'tok-ci-webhook',
      name: 'Jenkins / GitLab CI SARIF 推送凭证',
      provider: 'SELF_HOSTED',
      host_domain: 'ci.internal.corp',
      username: 'ci-sarif-uploader',
      masked_token: maskSecret('sgci-upload-44f9a82b'),
      encrypted_secret: encryptSecret('sgci-upload-44f9a82b'),
      scope: 'sarif:upload',
      created_at: new Date(now - 14 * 86400_000).toISOString(),
      last_used_at: new Date(now - 1800_000).toISOString(),
    },
  ];

  const repo_branches: RepoBranch[] = [];
  const scan_runs: ScanRun[] = [];
  const findings: Finding[] = [];
  const fp_ledger: FpLedgerEntry[] = [];
  const dts_tickets: DtsTicket[] = [];
  let dtsSeq = 100;

  const shaHex = () => {
    let out = '';
    for (let i = 0; i < 40; i++) {
      out += Math.floor(rand() * 16).toString(16);
    }
    return out;
  };

  // Seed all 54 repositories across V4.0.0-RC2 (all 54), plus 32 in V3.2.0-LTS and 24 in V4.1.0-DEV = 110 repo-branch targets!
  REPO_CATALOG.forEach((repo, repoIdx) => {
    const devOwner = DEV_OWNERS[repoIdx % DEV_OWNERS.length];
    const secOwner = SEC_OWNERS[repoIdx % SEC_OWNERS.length];
    const dtsProj = repo.subsystem.includes('驱动') || repo.subsystem.includes('芯片')
      ? 'DTS-BSP-DRV'
      : repo.subsystem.includes('协议') || repo.subsystem.includes('网络')
        ? 'DTS-NET-STACK'
        : repo.subsystem.includes('密码') || repo.subsystem.includes('安全')
          ? 'DTS-SEC-CORE'
          : 'DTS-PLAT-OS';

    const versionsForRepo = VERSIONS.filter((_, vIdx) => {
      if (vIdx === 1) return true; // V4.0.0-RC2 has all 54 repos
      if (vIdx === 0) return repoIdx < 32; // V3.2.0-LTS has 32 repos
      return repoIdx % 2 === 0; // V4.1.0-DEV has 27 repos
    });

    versionsForRepo.forEach((ver, verPos) => {
      const rbId = `rb-${repo.name}-${ver.version_code.toLowerCase().replace(/[^a-z0-9]/g, '')}`;
      const commitSha = shaHex();
      const prevSha = shaHex();
      const scanId = `scan-${rbId}-02`;
      const prevScanId = `scan-${rbId}-01`;
      const hoursAgo = Math.floor(rand() * 18) + ver.daysAgoBase * 24;
      const scanTime = new Date(now - hoursAgo * 3600_000).toISOString();

      const isSkippedRun = rand() < 0.35;
      const triggerMode: ScanTriggerMode = isSkippedRun
        ? 'PRECHECK_SKIP'
        : rand() < 0.42
          ? 'CI_PUSH'
          : 'SCHEDULED_WORKER';

      repo_branches.push({
        id: rbId,
        repo_name: repo.name,
        subsystem: repo.subsystem,
        git_url: `https://gitlab.internal.corp/embedded-c/${repo.name}.git`,
        branch: ver.branch,
        version_code: ver.version_code,
        dev_owner: devOwner,
        security_owner: secOwner,
        dts_project_key: dtsProj,
        dts_default_assignee: devOwner,
        token_id: repoIdx % 7 === 0 ? 'tok-github-oss' : 'tok-gitlab-prod',
        auto_dts_enabled: repoIdx % 4 === 0,
        auto_dts_min_severity: 'CRITICAL',
        scan_cron: '0 2 * * *',
        last_commit_sha: commitSha,
        last_scan_id: scanId,
        last_scan_at: scanTime,
        last_scan_status: isSkippedRun ? 'SKIPPED_UNCHANGED' : 'COMPLETED',
        ci_push_enabled: repoIdx % 3 !== 0,
        created_at: new Date(now - (60 - verPos * 10) * 86400_000).toISOString(),
      });

      // Populate findings for this repo-branch (3 to 7 findings per repo-branch on V4.0, fewer on LTS)
      const count = ver.version_code === 'V3.2.0-LTS' ? 2 + (repoIdx % 3) : 3 + (repoIdx % 5);
      let openCount = 0;
      let inheritedFpCount = 0;
      let fixedCount = 0;
      let autoDtsCount = 0;

      for (let fIdx = 0; fIdx < count; fIdx++) {
        const tmpl = RULE_TEMPLATES[(repoIdx * 3 + fIdx * 5 + verPos) % RULE_TEMPLATES.length];
        const line = 42 + ((repoIdx * 17 + fIdx * 31) % 340);
        const filePath = `src/${repo.name.split('-')[0]}/${tmpl.file_suffix}`;
        const fnName = `${tmpl.fn_prefix}_${repo.name.replace(/-/g, '_').slice(0, 10)}`;
        const fingerprint = computeSemanticFingerprint({
          rule_id: tmpl.rule_id,
          file_path: filePath,
          function_name: fnName,
          code_snippet: tmpl.snippet,
        });

        // Deterministic triage distribution so version matrix & analytics are rich & realistic
        const roll = rand();
        let status: FindingStatus = 'OPEN';
        let fpCat: FpReasonCategory | null = null;
        let triageNote = '';
        let triagedBy: string | null = null;
        let triagedAt: string | null = null;
        let inheritedFrom: string | null = null;
        let dtsTicketId: string | null = null;

        if (ver.version_code === 'V3.2.0-LTS') {
          if (roll < 0.22) status = 'OPEN';
          else if (roll < 0.45) status = 'CONFIRMED_TP';
          else if (roll < 0.65) status = 'CONFIRMED_FP';
          else if (roll < 0.85) status = 'INHERITED_FP';
          else status = 'FIXED';
        } else {
          if (roll < 0.34) status = 'OPEN';
          else if (roll < 0.56) status = 'CONFIRMED_TP';
          else if (roll < 0.72) status = 'CONFIRMED_FP';
          else if (roll < 0.90) status = 'INHERITED_FP';
          else status = 'FIXED';
        }

        if (status === 'OPEN') openCount++;
        if (status === 'FIXED') fixedCount++;

        if (status === 'CONFIRMED_FP' || status === 'INHERITED_FP') {
          // Make null-deref heavily skewed toward macro_contract to demonstrate feedback analytics!
          if (tmpl.rule_id === 'secguard.null-deref' && rand() < 0.78) {
            fpCat = 'macro_contract';
          } else {
            fpCat = tmpl.likely_fp_category;
          }
          triageNote =
            fpCat === 'macro_contract'
              ? 'SECGUARD_ASSERT / BUG_ON 宏已在前置断言阻断空指针路径，下轮扫描自动继承豁免。'
              : fpCat === 'custom_allocator'
                ? '使用内部 slab arena 内存池生命周期托管，指针延迟归还安全。'
                : '经研发走查上游调用链与硬件约束，确认属于静态路径误报。';
          triagedBy = devOwner;
          triagedAt = new Date(now - (hoursAgo + 36) * 3600_000).toISOString();

          if (status === 'INHERITED_FP') {
            inheritedFrom = prevScanId;
            inheritedFpCount++;
          }

          fp_ledger.push({
            id: `fp-${rbId}-${fIdx}`,
            repo_name: repo.name,
            branch: ver.branch,
            fingerprint,
            rule_id: tmpl.rule_id,
            file_path: filePath,
            function_name: fnName,
            fp_reason_category: fpCat,
            triage_note: triageNote,
            triaged_by: devOwner,
            source_scan_id: status === 'INHERITED_FP' ? prevScanId : scanId,
            hit_count: status === 'INHERITED_FP' ? 2 + Math.floor(rand() * 4) : 1,
            created_at: triagedAt,
            last_inherited_at: status === 'INHERITED_FP' ? scanTime : null,
          });
        }

        if (status === 'CONFIRMED_TP') {
          triagedBy = devOwner;
          triagedAt = new Date(now - (hoursAgo + 6) * 3600_000).toISOString();
          triageNote = '研发确认存在真实边界/生命周期缺陷，需合入补丁修复。';

          // ~75% of confirmed TPs have DTS tickets created
          if (rand() < 0.78) {
            dtsSeq++;
            const ticketId = `dts-${dtsSeq}`;
            const ticketKey = `DTS20261126${String(dtsSeq).padStart(4, '0')}`;
            const dtsStatusRoll = rand();
            const dtsStatus: DtsTicketStatus =
              dtsStatusRoll < 0.45
                ? 'OPEN'
                : dtsStatusRoll < 0.75
                  ? 'IN_PROGRESS'
                  : dtsStatusRoll < 0.9
                    ? 'RESOLVED'
                    : 'CLOSED';

            dtsTicketId = ticketId;
            if (repoIdx % 4 === 0 && tmpl.severity === 'CRITICAL') autoDtsCount++;

            dts_tickets.push({
              id: ticketId,
              ticket_key: ticketKey,
              finding_id: `find-${rbId}-${fIdx}`,
              repo_branch_id: rbId,
              repo_name: repo.name,
              branch: ver.branch,
              version_code: ver.version_code,
              project_key: dtsProj,
              assignee: devOwner,
              reporter: secOwner,
              priority: severityToPriority(tmpl.severity),
              status: dtsStatus,
              title: `[secguard-clang][${ver.version_code}] ${repo.name}: ${tmpl.rule_id} in ${fnName}()`,
              description: `${tmpl.message}\n\n文件位置: ${filePath}:${line}\nFingerprint: ${fingerprint}\nAI Agent 分析: ${tmpl.reasoning}`,
              rule_id: tmpl.rule_id,
              file_path: filePath,
              start_line: line,
              created_at: triagedAt,
              updated_at: scanTime,
            });
          }
        }

        findings.push({
          id: `find-${rbId}-${fIdx}`,
          repo_branch_id: rbId,
          repo_name: repo.name,
          branch: ver.branch,
          version_code: ver.version_code,
          fingerprint,
          rule_id: tmpl.rule_id,
          severity: tmpl.severity,
          file_path: filePath,
          start_line: line,
          end_line: line + 4,
          function_name: fnName,
          message: tmpl.message,
          code_snippet: tmpl.snippet,
          agent_reasoning: tmpl.reasoning,
          status,
          fp_reason_category: fpCat,
          triage_note: triageNote,
          triaged_by: triagedBy,
          triaged_at: triagedAt,
          inherited_from_scan_id: inheritedFrom,
          first_seen_scan_id: prevScanId,
          last_seen_scan_id: scanId,
          dts_ticket_id: dtsTicketId,
          created_at: new Date(now - (hoursAgo + 48) * 3600_000).toISOString(),
          updated_at: scanTime,
        });
      }

      scan_runs.push({
        id: scanId,
        repo_branch_id: rbId,
        repo_name: repo.name,
        branch: ver.branch,
        version_code: ver.version_code,
        commit_sha: commitSha,
        previous_commit_sha: isSkippedRun ? commitSha : prevSha,
        trigger_mode: triggerMode,
        status: isSkippedRun ? 'SKIPPED_UNCHANGED' : 'COMPLETED',
        total_reported: isSkippedRun ? 0 : count - fixedCount,
        new_open_count: isSkippedRun ? 0 : openCount,
        inherited_fp_count: isSkippedRun ? 0 : inheritedFpCount,
        fixed_count: isSkippedRun ? 0 : fixedCount,
        auto_dts_count: isSkippedRun ? 0 : autoDtsCount,
        duration_ms: isSkippedRun ? 145 : 18400 + Math.floor(rand() * 24000),
        summary_note: isSkippedRun
          ? `git ls-remote HEAD (${commitSha.slice(0, 8)}) 未发生变更，跳过 secguard-clang 扫描以节省 AI Token`
          : `完成 SARIF 入库，继承 ${inheritedFpCount} 条历史误报，自动关闭 ${fixedCount} 条已修复问题`,
        created_at: scanTime,
      });
    });
  });

  // Sort scan_runs newest first
  scan_runs.sort((a, b) => b.created_at.localeCompare(a.created_at));

  const compute_accounts = createSeedComputeAccounts(now);
  assignInitialRepoComputeAccounts(repo_branches, compute_accounts);

  const seedArtifacts = createSeedTasksAndSchedules(repo_branches, git_tokens, scan_runs, now);

  return {
    version: 1,
    git_tokens,
    compute_accounts,
    skill_configs: createDefaultSkillConfigs(new Date(now).toISOString()),
    repo_branches,
    scan_runs,
    findings,
    fp_ledger,
    dts_tickets,
    dts_settings: {
      api_base_url: process.env.DTS_API_BASE_URL || 'https://dts.internal.corp/api/v2/defects',
      default_project_key: 'DTS-PLAT-OS',
      masked_api_token: process.env.DTS_API_TOKEN
        ? maskSecret(process.env.DTS_API_TOKEN)
        : 'dts-tok-••••••••8e1c',
      encrypted_api_token: process.env.DTS_API_TOKEN ? encryptSecret(process.env.DTS_API_TOKEN) : '',
      auto_submit_enabled: true,
      webhook_mode: 'INTERNAL_LEDGER',
      updated_at: new Date(now).toISOString(),
    },
    dts_seq: dtsSeq,
    inheritance_logs: seedArtifacts.inheritance_logs,
    scan_tasks: seedArtifacts.scan_tasks,
    scan_schedules: seedArtifacts.scan_schedules,
    ...createSeedAlertsAndAuditLogs(repo_branches, findings, seedArtifacts.scan_tasks, now),
    platform_members: createSeedPlatformMembers(now),
    container_workers: createSeedContainerWorkers(now),
    secguard_toml_configs: createSeedSecguardTomlConfigs(repo_branches, now),
  };
}

function createSeedSecguardTomlConfigs(
  repoBranches: RepoBranch[],
  now: number,
): SecguardTomlRecord[] {
  const ts = new Date(now - 3 * 86400_000).toISOString();
  const userDefault = createDefaultUserTomlStructured();
  const records: SecguardTomlRecord[] = [
    {
      id: 'toml-user-default',
      scope_type: 'USER',
      scope_key: '__default__',
      override_mode: 'PLATFORM_OVERWRITE',
      inject_enabled: true,
      raw_toml: serializeSecguardToml(userDefault, {
        scopeType: 'USER',
        scopeLabel: '平台全局默认用户基线',
      }),
      structured: userDefault,
      updated_at: ts,
      updated_by: '安全治理管理员 (secguard-admin)',
    },
  ];

  const driverRepo = repoBranches.find((r) => r.repo_name === 'hal-pcie-switch-c');
  if (driverRepo) {
    const driverCfg = createDefaultRepoTomlStructured({
      repo_name: driverRepo.repo_name,
      subsystem: driverRepo.subsystem,
      userBaseline: userDefault,
    });
    records.push({
      id: `toml-repo-${driverRepo.id}`,
      scope_type: 'REPO',
      scope_key: driverRepo.id,
      override_mode: 'PLATFORM_OVERWRITE',
      inject_enabled: true,
      raw_toml: serializeSecguardToml(driverCfg, {
        scopeType: 'REPO',
        scopeLabel: `${driverRepo.repo_name} (${driverRepo.branch})`,
      }),
      structured: driverCfg,
      updated_at: ts,
      updated_by: driverRepo.security_owner || '安全治理管理员 (secguard-admin)',
    });
  }

  const netRepo = repoBranches.find((r) => r.repo_name === 'netstack-wireguard-c');
  if (netRepo) {
    const netCfg = createDefaultRepoTomlStructured({
      repo_name: netRepo.repo_name,
      subsystem: netRepo.subsystem,
      userBaseline: userDefault,
    });
    records.push({
      id: `toml-repo-${netRepo.id}`,
      scope_type: 'REPO',
      scope_key: netRepo.id,
      override_mode: 'PLATFORM_OVERWRITE',
      inject_enabled: true,
      raw_toml: serializeSecguardToml(netCfg, {
        scopeType: 'REPO',
        scopeLabel: `${netRepo.repo_name} (${netRepo.branch})`,
      }),
      structured: netCfg,
      updated_at: ts,
      updated_by: netRepo.dev_owner || '安全治理管理员 (secguard-admin)',
    });
  }

  return records;
}

function createSeedPlatformMembers(now: number): PlatformMember[] {
  const ts = new Date(now - 10 * 86400_000).toISOString();
  return [
    {
      id: 'mbr-admin',
      username: 'secguard-admin',
      display_name: '安全治理管理员',
      email: 'secguard-admin@corp.internal',
      department: '平台安全治理组',
      emp_no: 'E00001',
      role: 'ADMIN',
      auth_source: 'LOCAL_DEV',
      enabled: true,
      note: '网站平台全局管理员，拥有资产管理、扫描触发、算力配置、授权管理与日志审计全部权限',
      last_login_at: ts,
      created_at: ts,
      updated_at: ts,
    },
    {
      id: 'mbr-anjun',
      username: 'sec-anjun',
      display_name: '安俊',
      email: 'sec-anjun@corp.internal',
      department: '安全攻防实验室',
      emp_no: 'E10018',
      role: 'SECURITY_ENGINEER',
      auth_source: 'ENTERPRISE_SYNC',
      enabled: true,
      note: '安全研判工程师，具备全仓库扫描调度、问题研判与 Skills 策略调整权限',
      last_login_at: ts,
      created_at: ts,
      updated_at: ts,
    },
    {
      id: 'mbr-zhangwei',
      username: 'zhangwei',
      display_name: '张伟',
      email: 'zhangwei@corp.internal',
      department: 'OS 内核研发部',
      emp_no: 'E20104',
      role: 'VIEWER',
      auth_source: 'ENTERPRISE_SYNC',
      enabled: true,
      note: '普通员工角色 + 资产责任人自动授权：仅可触发及研判其作为研发/安全责任人的仓库',
      last_login_at: ts,
      created_at: ts,
      updated_at: ts,
    },
    {
      id: 'mbr-limin',
      username: 'limin',
      display_name: '李敏',
      email: 'limin@corp.internal',
      department: 'BSP 驱动研发部',
      emp_no: 'E20129',
      role: 'VIEWER',
      auth_source: 'ENTERPRISE_SYNC',
      enabled: true,
      note: '普通员工角色 + 资产责任人自动授权：仅可触发及研判其负责的驱动/协议仓库',
      last_login_at: ts,
      created_at: ts,
      updated_at: ts,
    },
    {
      id: 'mbr-auditor',
      username: 'audit-wang',
      display_name: '王审',
      email: 'audit-wang@corp.internal',
      department: '合规与内审部',
      emp_no: 'E30005',
      role: 'AUDITOR',
      auth_source: 'ENTERPRISE_SYNC',
      enabled: true,
      note: '日志审计员：全站只读查看 + 操作审计日志只读核查权限',
      last_login_at: ts,
      created_at: ts,
      updated_at: ts,
    },
    {
      id: 'mbr-viewer',
      username: 'lihua',
      display_name: '李华',
      email: 'lihua@corp.internal',
      department: '业务应用研发部',
      emp_no: 'E20888',
      role: 'VIEWER',
      auth_source: 'ENTERPRISE_SYNC',
      enabled: true,
      note: '无名下仓库的普通企业员工（只读访客）：可浏览总览与问题台账，无法触发扫描或修改配置',
      last_login_at: ts,
      created_at: ts,
      updated_at: ts,
    },
  ];
}

function createSeedContainerWorkers(now: number): ContainerWorker[] {
  const ts = new Date(now - 2 * 86400_000).toISOString();
  return [
    {
      id: 'cw-box-01',
      name: '固定扫描容器 #01 (OpenCode)',
      container_name: 'secguard-agent-box-01',
      host_label: 'docker-node-01',
      dispatch_mode: 'PULL_WORKER',
      agent_cli: 'opencode',
      secguard_bin: '/secguard-clang/secguard',
      workspace_root: '/tmp/secguard-work',
      max_concurrency: 2,
      active_task_count: 0,
      current_task_ids: [],
      status: 'OFFLINE',
      enabled: true,
      labels: ['c-cpp', 'opencode', 'sgre'],
      capabilities: {},
      last_heartbeat_at: null,
      last_probe_at: null,
      last_error: null,
      created_at: ts,
      updated_at: ts,
    },
    {
      id: 'cw-box-02',
      name: '固定扫描容器 #02 (Claude Code)',
      container_name: 'secguard-agent-box-02',
      host_label: 'docker-node-01',
      dispatch_mode: 'PULL_WORKER',
      agent_cli: 'claude',
      secguard_bin: '/secguard-clang/secguard',
      workspace_root: '/tmp/secguard-work',
      max_concurrency: 1,
      active_task_count: 0,
      current_task_ids: [],
      status: 'OFFLINE',
      enabled: true,
      labels: ['c-cpp', 'claude', 'sgre'],
      capabilities: {},
      last_heartbeat_at: null,
      last_probe_at: null,
      last_error: null,
      created_at: ts,
      updated_at: ts,
    },
  ];
}

function createSeedComputeAccounts(now: number): ComputeAccountRecord[] {
  const accounts: ComputeAccountRecord[] = [];
  const makeKey = (prefix: string, idx: number) =>
    `sk-${prefix}-${String(idx).padStart(2, '0')}a9c4e7b2${String((idx * 37) % 97).padStart(2, '0')}`;

  // 1) 2 Global Default / Developer Debug Accounts (is_default = true on #1)
  const dev1Key = makeKey('devdef', 1);
  accounts.push({
    id: 'cmp-dev-default-1',
    name: '全局默认调试账号 #1 (开发者主用)',
    account_tier: 'DEV_DEFAULT',
    provider: 'DeepSeek',
    model_name: 'DeepSeek-Flash',
    api_base_url: 'https://llm-gateway.internal.corp/v1',
    owner_name: '平台研发调试 (dev-admin)',
    team_name: '全局研发调试兜底',
    masked_api_key: maskSecret(dev1Key),
    encrypted_secret: encryptSecret(dev1Key),
    max_concurrency: 5,
    daily_quota_limit: 500,
    used_today: 42,
    status: 'ACTIVE',
    is_default: true,
    note: '新接入仓库及流水线未打通阶段默认兜底算力账号，默认采用高速 DeepSeek-Flash 扫描',
    ssh_host: '',
    ssh_port: 22,
    ssh_username: 'secguard',
    masked_ssh_password: '',
    encrypted_ssh_password: '',
    agent_cli: 'codeagent',
    secguard_bin: '/secguard-clang/secguard',
    ssh_work_dir: '/tmp/secguard-runs',
    ssh_verified_at: null,
    ssh_probe_summary: null,
    last_used_at: new Date(now - 25 * 60_000).toISOString(),
    created_at: new Date(now - 30 * 86400_000).toISOString(),
  });

  const dev2Key = makeKey('devdef', 2);
  accounts.push({
    id: 'cmp-dev-default-2',
    name: '全局默认调试账号 #2 (备用测试)',
    account_tier: 'DEV_DEFAULT',
    provider: 'DeepSeek',
    model_name: 'DeepSeek-V4-1017',
    api_base_url: 'https://llm-gateway.internal.corp/v1',
    owner_name: '安全平台测试 (dev-qa)',
    team_name: '全局研发调试备用',
    masked_api_key: maskSecret(dev2Key),
    encrypted_secret: encryptSecret(dev2Key),
    max_concurrency: 3,
    daily_quota_limit: 300,
    used_today: 18,
    status: 'ACTIVE',
    is_default: false,
    note: '调试与压测备用账号，主默认账号维护或限流时可一键切换为全局默认',
    ssh_host: '',
    ssh_port: 22,
    ssh_username: 'secguard',
    masked_ssh_password: '',
    encrypted_ssh_password: '',
    agent_cli: 'codeagent',
    secguard_bin: '/secguard-clang/secguard',
    ssh_work_dir: '/tmp/secguard-runs',
    ssh_verified_at: null,
    ssh_probe_summary: null,
    last_used_at: new Date(now - 110 * 60_000).toISOString(),
    created_at: new Date(now - 28 * 86400_000).toISOString(),
  });

  // 2) 6 Team Shared Pool Accounts (matched against repo.subsystem)
  const teamSeeds: Array<{
    id: string;
    name: string;
    owner_name: string;
    team_name: string;
    provider: string;
    model_name: string;
    used_today: number;
  }> = [
    {
      id: 'cmp-team-kernel',
      name: '内核与内存安全团队共享池',
      owner_name: '张伟 (内核组TL)',
      team_name: '内核调度,内存管理,进程通信,访问控制,审计日志,内核探针,高可用,分布式一致性,基础库',
      provider: 'DeepSeek',
      model_name: 'DeepSeek-Flash',
      used_today: 118,
    },
    {
      id: 'cmp-team-network',
      name: '网络协议栈团队共享池',
      owner_name: '李敏 (网络组TL)',
      team_name: '协议栈,加密传输,传输协议,网络服务,路由转发,网络接入,报文检测,包过滤,隧道加密',
      provider: 'DeepSeek',
      model_name: 'DeepSeek-V4-1017',
      used_today: 94,
    },
    {
      id: 'cmp-team-driver',
      name: '驱动与芯片BSP团队共享池',
      owner_name: '王磊 (驱动组TL)',
      team_name: '存储驱动,网卡驱动,外设驱动,电源管理,总线驱动,车载总线,图形驱动,芯片抽象层,可靠性',
      provider: '智谱 AI',
      model_name: 'GLM-5.3',
      used_today: 105,
    },
    {
      id: 'cmp-team-security',
      name: '密码与安全启动团队共享池',
      owner_name: '陈浩 (安全底座TL)',
      team_name: '密码模块,证书校验,安全飞地,安全启动,固件升级',
      provider: '智谱 AI',
      model_name: 'GLM-5.3-Auto',
      used_today: 67,
    },
    {
      id: 'cmp-team-storage',
      name: '存储与虚拟化团队共享池',
      owner_name: '刘洋 (存储虚拟化TL)',
      team_name: '文件系统,存储引擎,网络存储,虚拟化,容器运行时,嵌入式存储',
      provider: 'DeepSeek',
      model_name: 'DeepSeek-Flash',
      used_today: 82,
    },
    {
      id: 'cmp-team-observability',
      name: '可观测与流媒体治理共享池',
      owner_name: '赵雪 (运维媒体TL)',
      team_name: '可观测性,故障诊断,命令行,网管协议,配置管理,流媒体,音频编解码',
      provider: '智谱 AI',
      model_name: 'GLM-5.3',
      used_today: 51,
    },
  ];

  teamSeeds.forEach((ts, idx) => {
    const rawKey = makeKey('team', idx + 1);
    accounts.push({
      id: ts.id,
      name: ts.name,
      account_tier: 'TEAM_SHARED',
      provider: ts.provider,
      model_name: ts.model_name,
      api_base_url: 'https://llm-gateway.internal.corp/v1',
      owner_name: ts.owner_name,
      team_name: ts.team_name,
      masked_api_key: maskSecret(rawKey),
      encrypted_secret: encryptSecret(rawKey),
      max_concurrency: 4,
      daily_quota_limit: 400,
      used_today: ts.used_today,
      status: 'ACTIVE',
      is_default: false,
      note: '团队共享算力池：未显式绑定独立账号的同子系统仓库自动按子系统匹配该池',
      ssh_host: '',
      ssh_port: 22,
      ssh_username: 'secguard',
      masked_ssh_password: '',
      encrypted_ssh_password: '',
      agent_cli: 'codeagent',
      secguard_bin: '/secguard-clang/secguard',
      ssh_work_dir: '/tmp/secguard-runs',
      ssh_verified_at: null,
      ssh_probe_summary: null,
      last_used_at: new Date(now - (idx + 1) * 35 * 60_000).toISOString(),
      created_at: new Date(now - 24 * 86400_000).toISOString(),
    });
  });

  // 3) 42 Employee / Repo Independent Accounts (2 + 6 + 42 = 50 total initial accounts)
  for (let i = 0; i < 42; i++) {
    const repoMeta = REPO_CATALOG[i % REPO_CATALOG.length];
    const owner = DEV_OWNERS[i % DEV_OWNERS.length];
    const ownerShort = owner.split(' ')[0];
    const rawKey = makeKey('emp', i + 1);
    const quota = 120;
    const isExhausted = i === 39;
    const isDisabled = i === 41;
    const usedToday = isExhausted ? quota : (i * 17 + 9) % 88;
    const mod = i % 4;
    const provider = mod < 2 ? 'DeepSeek' : '智谱 AI';
    const modelName =
      mod === 0
        ? 'DeepSeek-Flash'
        : mod === 1
          ? 'DeepSeek-V4-1017'
          : mod === 2
            ? 'GLM-5.3'
            : 'GLM-5.3-Auto';
    accounts.push({
      id: `cmp-emp-${String(i + 1).padStart(2, '0')}`,
      name: `员工算力-${String(i + 1).padStart(2, '0')} (${ownerShort} · ${repoMeta.name})`,
      account_tier: 'DEDICATED',
      provider,
      model_name: modelName,
      api_base_url: 'https://llm-gateway.internal.corp/v1',
      owner_name: owner,
      team_name: repoMeta.subsystem,
      masked_api_key: maskSecret(rawKey),
      encrypted_secret: encryptSecret(rawKey),
      max_concurrency: 2,
      daily_quota_limit: quota,
      used_today: usedToday,
      status: isDisabled ? 'DISABLED' : isExhausted ? 'QUOTA_EXHAUSTED' : 'ACTIVE',
      is_default: false,
      note: `员工 ${owner} 为 ${repoMeta.name} 申请的独立 Agent 算力额度`,
      ssh_host: '',
      ssh_port: 22,
      ssh_username: 'secguard',
      masked_ssh_password: '',
      encrypted_ssh_password: '',
      agent_cli: 'codeagent',
      secguard_bin: '/secguard-clang/secguard',
      ssh_work_dir: '/tmp/secguard-runs',
      ssh_verified_at: null,
      ssh_probe_summary: null,
      last_used_at: new Date(now - ((i % 12) + 1) * 40 * 60_000).toISOString(),
      created_at: new Date(now - (20 - (i % 15)) * 86400_000).toISOString(),
    });
  }

  return accounts;
}

function assignInitialRepoComputeAccounts(
  repoBranches: RepoBranch[],
  computeAccounts: ComputeAccountRecord[],
): void {
  const dedicatedActive = computeAccounts.filter(
    (a) => a.account_tier === 'DEDICATED' && a.status === 'ACTIVE',
  );
  const catalogIndex = new Map(REPO_CATALOG.map((c, idx) => [c.name, idx]));

  for (const rb of repoBranches) {
    if (rb.compute_account_id !== undefined) continue;
    const idx = catalogIndex.get(rb.repo_name);
    // ~60% of repos bind a dedicated employee account (first 34 catalog repos); ~40% stay null to demonstrate TEAM_POOL / GLOBAL_DEFAULT fallback
    if (idx !== undefined && idx < 34 && dedicatedActive.length > 0) {
      rb.compute_account_id = dedicatedActive[idx % dedicatedActive.length].id;
    } else {
      rb.compute_account_id = null;
    }
  }
}

function createSeedTasksAndSchedules(
  repo_branches: RepoBranch[],
  git_tokens: GitTokenRecord[],
  scan_runs: ScanRun[],
  now: number,
): {
  inheritance_logs: VersionInheritanceRecord[];
  scan_tasks: ScanTask[];
  scan_schedules: ScanSchedule[];
} {
  const tokenMap = new Map(git_tokens.map((t) => [t.id, t.name]));
  const v4Repos = repo_branches.filter((r) => r.version_code === 'V4.0.0-RC2');
  const scanByRb = new Map<string, ScanRun>();
  for (const sr of scan_runs) {
    if (!scanByRb.has(sr.repo_branch_id)) scanByRb.set(sr.repo_branch_id, sr);
  }

  const scan_schedules: ScanSchedule[] = [];
  if (v4Repos[0]) {
    const r0 = v4Repos[0];
    scan_schedules.push(
      {
        id: 'sched-v4-nightly',
        name: 'V4.0.0-RC2 全版本凌晨 01:00 自动扫描计划',
        scope_type: 'VERSION_ALL',
        version_code: 'V4.0.0-RC2',
        repo_branch_id: null,
        repo_name: null,
        target_branch: null,
        frequency: 'DAILY',
        cron_expression: '0 1 * * *',
        run_time: '01:00',
        day_of_week: 1,
        timezone: 'Asia/Shanghai',
        enabled: true,
        concurrency_limit: 3,
        timeout_minutes: 30,
        stagger_seconds: 0,
        overlap_policy: 'SKIP_IF_RUNNING',
        max_retries: 2,
        last_run_at: new Date(now - 6 * 3600_000).toISOString(),
        next_run_at: computeNextRunAtZoned({
          frequency: 'DAILY',
          runTime: '01:00',
          timeZone: 'Asia/Shanghai',
          fromDate: new Date(now),
        }),
        last_task_id: 'task-seed-batch-sched',
        last_triggered_slot: null,
        created_by: '安全治理管理员',
        created_at: new Date(now - 14 * 24 * 3600_000).toISOString(),
        updated_at: new Date(now - 6 * 3600_000).toISOString(),
      },
      {
        id: 'sched-core-weekly',
        name: `${r0.repo_name} 周度深度 Agent 分析`,
        scope_type: 'SINGLE_REPO',
        version_code: r0.version_code,
        repo_branch_id: r0.id,
        repo_name: r0.repo_name,
        target_branch: r0.branch,
        frequency: 'WEEKLY',
        cron_expression: '30 3 * * 1',
        run_time: '03:30',
        day_of_week: 1,
        timezone: 'Asia/Shanghai',
        enabled: true,
        concurrency_limit: 1,
        timeout_minutes: 45,
        stagger_seconds: 15,
        overlap_policy: 'QUEUE_AFTER_CURRENT',
        max_retries: 1,
        last_run_at: new Date(now - 6 * 24 * 3600_000).toISOString(),
        next_run_at: computeNextRunAtZoned({
          frequency: 'WEEKLY',
          runTime: '03:30',
          dayOfWeek: 1,
          timeZone: 'Asia/Shanghai',
          fromDate: new Date(now),
        }),
        last_task_id: null,
        last_triggered_slot: null,
        created_by: r0.security_owner,
        created_at: new Date(now - 10 * 24 * 3600_000).toISOString(),
        updated_at: new Date(now - 6 * 24 * 3600_000).toISOString(),
      },
    );
  }

  const scan_tasks: ScanTask[] = [];
  const sampleBatchRepos = v4Repos.slice(0, 6);
  if (sampleBatchRepos.length >= 4) {
    const prevParentId = 'task-seed-batch-sched-prev';
    const prevCreatedAt = new Date(now - 30 * 3600_000).toISOString();
    const prevCompletedAt = new Date(now - 29 * 3600_000 - 40 * 60_000).toISOString();

    const parentId = 'task-seed-batch-sched';
    const createdAt = new Date(now - 6 * 3600_000).toISOString();
    const completedAt = new Date(now - 5 * 3600_000 - 42 * 60_000).toISOString();

    const succeededRepos = sampleBatchRepos.slice(0, sampleBatchRepos.length - 1);
    const failedRepo = sampleBatchRepos[sampleBatchRepos.length - 1];

    let totalReported = 0;
    let totalNewOpen = 0;
    let totalInheritedFp = 0;
    let totalFixed = 0;

    // Previous overnight batch (baseline for day-over-day comparison)
    const prevReportedBaseline = Math.max(
      1,
      succeededRepos.reduce((sum, rb) => {
        const sr = scanByRb.get(rb.id);
        return sum + (sr ? Math.max(0, sr.total_reported - sr.new_open_count) : 0);
      }, 0),
    );
    scan_tasks.push({
      id: prevParentId,
      task_name: '计划触发 · V4.0.0-RC2 全版本凌晨 01:00 自动扫描计划 (前一日基线)',
      is_batch_parent: true,
      parent_task_id: null,
      schedule_id: 'sched-v4-nightly',
      execution_mode: 'SCHEDULED',
      status: 'SUCCEEDED',
      version_code: 'V4.0.0-RC2',
      repo_branch_id: null,
      repo_name: `V4.0.0-RC2 (${sampleBatchRepos.length} 个仓库)`,
      git_url: '-',
      target_branch: '各资产绑定分支',
      token_id: null,
      token_name: null,
      scan_run_id: null,
      findings_total_reported: prevReportedBaseline,
      findings_new_open: 1,
      findings_inherited_fp: 4,
      findings_fixed: 1,
      total_subtasks: sampleBatchRepos.length,
      completed_subtasks: sampleBatchRepos.length,
      failed_subtasks: 0,
      cancelled_subtasks: 0,
      retry_count: 0,
      max_retries: 2,
      concurrency_limit: 3,
      timeout_minutes: 30,
      duration_ms: 980_000,
      execution_backend: 'SARIF_CALLBACK',
      status_message: `前一日基线批次完成：全部 ${sampleBatchRepos.length} 个仓库扫描成功`,
      error_message: null,
      created_by: '后端持久定时调度器',
      created_at: prevCreatedAt,
      started_at: prevCreatedAt,
      completed_at: prevCompletedAt,
    });

    // Latest overnight batch subtasks
    const latestSubtasks: ScanTask[] = [];
    succeededRepos.forEach((rb, idx) => {
      const sr = scanByRb.get(rb.id);
      const rep = sr?.total_reported ?? 0;
      const newOpen = sr?.new_open_count ?? 0;
      const inhFp = sr?.inherited_fp_count ?? 0;
      const fixed = sr?.fixed_count ?? 0;
      totalReported += rep;
      totalNewOpen += newOpen;
      totalInheritedFp += inhFp;
      totalFixed += fixed;

      latestSubtasks.push({
        id: `task-seed-sub-${idx + 1}`,
        task_name: `定期扫描 · ${rb.repo_name}`,
        is_batch_parent: false,
        parent_task_id: parentId,
        schedule_id: 'sched-v4-nightly',
        execution_mode: 'SCHEDULED',
        status: 'SUCCEEDED',
        version_code: rb.version_code,
        repo_branch_id: rb.id,
        repo_name: rb.repo_name,
        git_url: rb.git_url,
        target_branch: rb.branch,
        target_snapshot: {
          git_url: rb.git_url,
          branch: rb.branch,
          version_code: rb.version_code,
          commit_sha_at_creation: rb.last_commit_sha,
          captured_at: createdAt,
        },
        token_id: rb.token_id,
        token_name: rb.token_id ? tokenMap.get(rb.token_id) || null : null,
        scan_run_id: sr?.id || null,
        previous_scan_run_id: null,
        findings_total_reported: rep,
        findings_new_open: newOpen,
        findings_inherited_fp: inhFp,
        findings_fixed: fixed,
        total_subtasks: 0,
        completed_subtasks: 0,
        failed_subtasks: 0,
        cancelled_subtasks: 0,
        retry_count: 0,
        max_retries: 2,
        concurrency_limit: 3,
        timeout_minutes: 30,
        timeout_at: null,
        duration_ms: sr?.duration_ms ?? 14200 + idx * 1800,
        execution_backend: 'SARIF_CALLBACK',
        status_message: sr ? sr.summary_note : '已完成 SARIF 结果入库',
        error_message: null,
        created_by: '后端持久定时调度器',
        created_at: createdAt,
        started_at: createdAt,
        completed_at: completedAt,
      });
    });

    latestSubtasks.push({
      id: `task-seed-sub-${sampleBatchRepos.length}`,
      task_name: `定期扫描 · ${failedRepo.repo_name}`,
      is_batch_parent: false,
      parent_task_id: parentId,
      schedule_id: 'sched-v4-nightly',
      execution_mode: 'SCHEDULED',
      status: 'FAILED',
      version_code: failedRepo.version_code,
      repo_branch_id: failedRepo.id,
      repo_name: failedRepo.repo_name,
      git_url: failedRepo.git_url,
      target_branch: failedRepo.branch,
      target_snapshot: {
        git_url: failedRepo.git_url,
        branch: failedRepo.branch,
        version_code: failedRepo.version_code,
        commit_sha_at_creation: failedRepo.last_commit_sha,
        captured_at: createdAt,
      },
      token_id: failedRepo.token_id,
      token_name: failedRepo.token_id ? tokenMap.get(failedRepo.token_id) || null : null,
      scan_run_id: null,
      previous_scan_run_id: null,
      findings_total_reported: 0,
      findings_new_open: 0,
      findings_inherited_fp: 0,
      findings_fixed: 0,
      total_subtasks: 0,
      completed_subtasks: 0,
      failed_subtasks: 0,
      cancelled_subtasks: 0,
      retry_count: 1,
      max_retries: 2,
      concurrency_limit: 3,
      timeout_minutes: 30,
      timeout_at: null,
      duration_ms: 1_800_000,
      execution_backend: 'QUEUE_ADAPTER',
      status_message: '任务执行超过 30 分钟超时阈值并自动重试 1 次后仍失败',
      error_message: 'compile_commands.json 生成超时（超过 30 分钟扫描超时阈值，exit code 124）',
      created_by: '后端持久定时调度器',
      created_at: createdAt,
      started_at: createdAt,
      completed_at: completedAt,
    });

    // Insert parent first (newest batch at top)
    scan_tasks.unshift(
      {
        id: parentId,
        task_name: '计划触发 · V4.0.0-RC2 全版本凌晨 01:00 自动扫描计划',
        is_batch_parent: true,
        parent_task_id: null,
        schedule_id: 'sched-v4-nightly',
        execution_mode: 'SCHEDULED',
        status: 'PARTIAL_FAILED',
        version_code: 'V4.0.0-RC2',
        repo_branch_id: null,
        repo_name: `V4.0.0-RC2 (${sampleBatchRepos.length} 个仓库)`,
        git_url: '-',
        target_branch: '各资产绑定分支',
        token_id: null,
        token_name: null,
        scan_run_id: null,
        findings_total_reported: totalReported,
        findings_new_open: totalNewOpen,
        findings_inherited_fp: totalInheritedFp,
        findings_fixed: totalFixed,
        total_subtasks: sampleBatchRepos.length,
        completed_subtasks: succeededRepos.length,
        failed_subtasks: 1,
        cancelled_subtasks: 0,
        retry_count: 0,
        max_retries: 2,
        concurrency_limit: 3,
        timeout_minutes: 30,
        duration_ms: 1_080_000,
        execution_backend: 'SARIF_CALLBACK',
        status_message: `批次部分失败：${succeededRepos.length} 个成功 · 1 个超时失败（已汇总可追溯结果）`,
        error_message: `${failedRepo.repo_name} 扫描失败`,
        created_by: '后端持久定时调度器',
        created_at: createdAt,
        started_at: createdAt,
        completed_at: completedAt,
      },
      ...latestSubtasks,
    );
  }

  if (v4Repos[6]) {
    const r6 = v4Repos[6];
    const failTs = new Date(now - 5 * 3600_000).toISOString();
    scan_tasks.push({
      id: 'task-seed-failed-1',
      task_name: `手工扫描 · ${r6.repo_name}`,
      is_batch_parent: false,
      parent_task_id: null,
      schedule_id: null,
      execution_mode: 'MANUAL',
      status: 'FAILED',
      version_code: r6.version_code,
      repo_branch_id: r6.id,
      repo_name: r6.repo_name,
      git_url: r6.git_url,
      target_branch: r6.branch,
      target_snapshot: {
        git_url: r6.git_url,
        branch: r6.branch,
        version_code: r6.version_code,
        commit_sha_at_creation: r6.last_commit_sha,
        captured_at: failTs,
      },
      token_id: r6.token_id,
      token_name: r6.token_id ? tokenMap.get(r6.token_id) || null : null,
      scan_run_id: null,
      total_subtasks: 0,
      completed_subtasks: 0,
      failed_subtasks: 0,
      cancelled_subtasks: 0,
      retry_count: 1,
      max_retries: 3,
      timeout_minutes: 30,
      duration_ms: 87000,
      execution_backend: 'QUEUE_ADAPTER',
      status_message: '外部 Agent Worker 返回执行异常，支持在上限内重试',
      error_message: 'CMake 预编译头依赖缺失（exit code 2），请核对构建镜像后重试',
      created_by: r6.dev_owner,
      created_at: failTs,
      started_at: new Date(now - 5 * 3600_000 + 8000).toISOString(),
      completed_at: new Date(now - 5 * 3600_000 + 95000).toISOString(),
    });
  }

  return {
    inheritance_logs: [],
    scan_tasks,
    scan_schedules,
  };
}

function createSeedAlertsAndAuditLogs(
  repo_branches: RepoBranch[],
  findings: Finding[],
  scan_tasks: ScanTask[],
  now: number,
): {
  alert_notifications: AlertNotification[];
  audit_logs: AuditLogEntry[];
} {
  const alert_notifications: AlertNotification[] = [];

  const failedTasks = scan_tasks.filter((t) => !t.is_batch_parent && t.status === 'FAILED').slice(0, 2);
  for (const ft of failedTasks) {
    alert_notifications.push({
      id: `alt-seed-${ft.id.slice(0, 12)}`,
      category: 'SCAN_FAILED',
      severity: 'HIGH',
      title: `定时扫描失败：${ft.repo_name} (${ft.target_branch})`,
      message: ft.error_message || ft.status_message || '外部 Agent Worker 执行异常',
      source_type: 'SCAN_TASK',
      source_id: ft.id,
      version_code: ft.version_code,
      repo_branch_id: ft.repo_branch_id,
      target_route: 'scan-tasks',
      dedup_key: `task-failed:${ft.id}`,
      status: 'UNREAD',
      acknowledged_by: null,
      acknowledged_at: null,
      created_at: ft.completed_at || ft.created_at,
    });
  }

  const critByRepo = new Map<string, { repo: RepoBranch; count: number; latestAt: string }>();
  for (const f of findings) {
    if (f.status === 'OPEN' && f.severity === 'CRITICAL') {
      const rb = repo_branches.find((r) => r.id === f.repo_branch_id);
      if (!rb) continue;
      const prev = critByRepo.get(rb.id);
      if (!prev) {
        critByRepo.set(rb.id, { repo: rb, count: 1, latestAt: f.updated_at });
      } else {
        prev.count += 1;
        if (f.updated_at > prev.latestAt) prev.latestAt = f.updated_at;
      }
    }
  }

  Array.from(critByRepo.values())
    .slice(0, 3)
    .forEach((item, idx) => {
      alert_notifications.push({
        id: `alt-crit-${item.repo.id}`,
        category: 'CRITICAL_FINDING',
        severity: 'CRITICAL',
        title: `${item.repo.repo_name} 存在 ${item.count} 个严重 (CRITICAL) 待研判漏洞`,
        message: `版本 ${item.repo.version_code} · 分支 ${item.repo.branch} · 研发责任人 ${item.repo.dev_owner}`,
        source_type: 'FINDING',
        source_id: item.repo.id,
        version_code: item.repo.version_code,
        repo_branch_id: item.repo.id,
        target_route: 'triage',
        dedup_key: `crit-open:${item.repo.id}`,
        status: idx === 0 ? 'UNREAD' : 'READ',
        acknowledged_by: null,
        acknowledged_at: null,
        created_at: item.latestAt,
      });
    });

  alert_notifications.sort((a, b) => b.created_at.localeCompare(a.created_at));

  const r0 = repo_branches[0];
  const audit_logs: AuditLogEntry[] = [
    {
      id: 'aud-seed-001',
      actor: '安全治理管理员 (secguard-admin)',
      actor_role: 'ADMIN',
      action: 'CREDENTIAL_CREATE',
      action_label: '新增访问凭证',
      module: 'CREDENTIAL',
      target_type: 'GIT_TOKEN',
      target_id: 'tok-codehub-green',
      target_name: 'CodeHub 绿区核心受控令牌 (RO)',
      result: 'SUCCESS',
      client_ip: '10.24.18.12',
      request_path: 'POST /api/tokens',
      summary: '录入 CODEHUB_GREEN 只读代码访问凭证（secret 已脱敏加密存储）',
      before_state: null,
      after_state: { provider: 'CODEHUB_GREEN', host_domain: 'codehub-g.test.com', scope: 'read_repository' },
      created_at: new Date(now - 7 * 3600_000).toISOString(),
    },
    {
      id: 'aud-seed-002',
      actor: '调度引擎 (ShedLock)',
      actor_role: 'SYSTEM_SCHEDULER',
      action: 'SCAN_SCHEDULE_TRIGGER',
      action_label: '定时扫描计划自动触发',
      module: 'SCANNING',
      target_type: 'SCAN_SCHEDULE',
      target_id: 'sched-v4-nightly',
      target_name: 'V4.0.0-RC2 全版本凌晨 01:00 自动扫描计划',
      result: 'SUCCESS',
      client_ip: '127.0.0.1',
      request_path: 'SCHEDULER /tick',
      summary: '按计划创建夜间批量扫描批次 task-seed-batch-sched（覆盖 6 个仓库分支）',
      before_state: null,
      after_state: { version_code: 'V4.0.0-RC2', total_subtasks: 6, concurrency_limit: 3 },
      created_at: new Date(now - 6 * 3600_000).toISOString(),
    },
    {
      id: 'aud-seed-003',
      actor: r0 ? `${r0.security_owner}` : '安全研判工程师',
      actor_role: 'SECURITY_ENGINEER',
      action: 'FINDING_TRIAGE',
      action_label: '标记误报并写入继承账本',
      module: 'DEFECT',
      target_type: 'FINDING',
      target_id: r0 ? `find-${r0.id}-1` : 'find-seed-1',
      target_name: r0 ? `${r0.repo_name} (${r0.branch})` : 'kerberos-core',
      result: 'SUCCESS',
      client_ip: '10.24.31.45',
      request_path: 'POST /api/findings/triage',
      summary: '将宏展开契约场景确认归类为误报 (macro_contract)，后续跨版本/跨提交将自动继承屏蔽',
      before_state: { status: 'OPEN' },
      after_state: { status: 'CONFIRMED_FP', fp_reason_category: 'macro_contract' },
      created_at: new Date(now - 3 * 3600_000).toISOString(),
    },
    {
      id: 'aud-seed-004',
      actor: '安全治理管理员 (secguard-admin)',
      actor_role: 'ADMIN',
      action: 'DTS_SETTINGS_UPDATE',
      action_label: '更新 DTS 集成策略',
      module: 'SYSTEM',
      target_type: 'DTS_SETTINGS',
      target_id: '1',
      target_name: 'DTS-PLAT-OS',
      result: 'SUCCESS',
      client_ip: '10.24.18.12',
      request_path: 'PUT /api/settings/dts',
      summary: '开启高危漏洞自动提单联动（模式：INTERNAL_LEDGER，默认项目：DTS-PLAT-OS）',
      before_state: { auto_submit_enabled: false },
      after_state: { auto_submit_enabled: true, webhook_mode: 'INTERNAL_LEDGER' },
      created_at: new Date(now - 90 * 60_000).toISOString(),
    },
  ];

  return { alert_notifications, audit_logs };
}

class SecGuardStore {
  private state: DatabaseState;
  private lastTickAt: string | null = null;
  private recoveredOnBootAt: string | null = null;
  private recoveredRunningTasks = 0;
  private timedOutTasksMarked = 0;
  private schedulerInterval: ReturnType<typeof setInterval> | null = null;

  constructor() {
    this.state = this.loadOrInit();
  }

  private loadOrInit(): DatabaseState {
    if (!fs.existsSync(DATA_DIR)) {
      fs.mkdirSync(DATA_DIR, { recursive: true });
    }
    if (fs.existsSync(DB_PATH)) {
      try {
        const raw = fs.readFileSync(DB_PATH, 'utf8');
        const parsed = JSON.parse(raw) as DatabaseState;
        if (parsed && Array.isArray(parsed.repo_branches) && Array.isArray(parsed.findings)) {
          const existingIds = new Set(parsed.git_tokens.map((t) => t.id));
          const zoneDefaults: GitTokenRecord[] = [
            {
              id: 'tok-codehub-yellow',
              name: 'CodeHub 黄区研发仓库令牌 (RO)',
              provider: 'CODEHUB_YELLOW',
              host_domain: 'codehub-y.test.com',
              username: 'secguard-yellow-bot',
              masked_token: maskSecret('ch-y-secguard-92d4a1b8'),
              encrypted_secret: encryptSecret('ch-y-secguard-92d4a1b8'),
              scope: 'read_repository, read_api',
              created_at: new Date().toISOString(),
              last_used_at: null,
            },
            {
              id: 'tok-codehub-green',
              name: 'CodeHub 绿区核心受控令牌 (RO)',
              provider: 'CODEHUB_GREEN',
              host_domain: 'codehub-g.test.com',
              username: 'secguard-green-bot',
              masked_token: maskSecret('ch-g-secguard-63f7c0e4'),
              encrypted_secret: encryptSecret('ch-g-secguard-63f7c0e4'),
              scope: 'read_repository',
              created_at: new Date().toISOString(),
              last_used_at: null,
            },
            {
              id: 'tok-open-zone',
              name: 'Open 开放区代码仓访问令牌 (RO)',
              provider: 'OPEN_ZONE',
              host_domain: 'open.test.com',
              username: 'secguard-open-bot',
              masked_token: maskSecret('open-secguard-55a8e3d1'),
              encrypted_secret: encryptSecret('open-secguard-55a8e3d1'),
              scope: 'read_repository, read_api',
              created_at: new Date().toISOString(),
              last_used_at: null,
            },
          ];
          let changed = false;
          for (const zt of zoneDefaults.reverse()) {
            if (!existingIds.has(zt.id)) {
              parsed.git_tokens.unshift(zt);
              changed = true;
            }
          }
          if (!Array.isArray(parsed.inheritance_logs)) {
            parsed.inheritance_logs = [];
            changed = true;
          }
          if (!Array.isArray(parsed.scan_tasks) || !Array.isArray(parsed.scan_schedules)) {
            const seedArtifacts = createSeedTasksAndSchedules(
              parsed.repo_branches,
              parsed.git_tokens,
              parsed.scan_runs || [],
              Date.now(),
            );
            if (!Array.isArray(parsed.scan_tasks)) {
              parsed.scan_tasks = seedArtifacts.scan_tasks;
            }
            if (!Array.isArray(parsed.scan_schedules)) {
              parsed.scan_schedules = seedArtifacts.scan_schedules;
            }
            changed = true;
          } else {
            // Backfill enhanced scheduling & observability fields on existing DB records
            for (const sched of parsed.scan_schedules) {
              if (typeof sched.concurrency_limit !== 'number') {
                sched.concurrency_limit = 3;
                changed = true;
              }
              if (typeof sched.timeout_minutes !== 'number') {
                sched.timeout_minutes = 30;
                changed = true;
              }
              if (typeof sched.stagger_seconds !== 'number') {
                sched.stagger_seconds = 0;
                changed = true;
              }
              if (sched.last_triggered_slot === undefined) {
                sched.last_triggered_slot = null;
                changed = true;
              }
            }
            const scanRunMap = new Map((parsed.scan_runs || []).map((sr) => [sr.id, sr]));
            for (const task of parsed.scan_tasks) {
              if (typeof task.timeout_minutes !== 'number') {
                task.timeout_minutes = 30;
                changed = true;
              }
              if (!task.target_snapshot && !task.is_batch_parent && task.repo_branch_id) {
                task.target_snapshot = {
                  git_url: task.git_url,
                  branch: task.target_branch,
                  version_code: task.version_code,
                  commit_sha_at_creation: 'snapshot-backfilled',
                  captured_at: task.created_at,
                };
                changed = true;
              }
              if (task.scan_run_id && task.findings_total_reported === undefined) {
                const sr = scanRunMap.get(task.scan_run_id);
                if (sr) {
                  task.findings_total_reported = sr.total_reported;
                  task.findings_new_open = sr.new_open_count;
                  task.findings_inherited_fp = sr.inherited_fp_count;
                  task.findings_fixed = sr.fixed_count;
                  task.duration_ms = task.duration_ms ?? sr.duration_ms;
                  changed = true;
                }
              }
            }
            // Upgrade old 3-subtask untouched seed overnight batch into 6-subtask partial-failure digest seed
            const oldSeedParent = parsed.scan_tasks.find((t) => t.id === 'task-seed-batch-sched');
            const hasNewSeedSub = parsed.scan_tasks.some((t) => t.id === 'task-seed-sub-6');
            if (oldSeedParent && oldSeedParent.total_subtasks === 3 && !hasNewSeedSub) {
              const upgraded = createSeedTasksAndSchedules(
                parsed.repo_branches,
                parsed.git_tokens,
                parsed.scan_runs || [],
                Date.now(),
              );
              const keepUserTasks = parsed.scan_tasks.filter(
                (t) =>
                  !t.id.startsWith('task-seed-') &&
                  t.parent_task_id !== 'task-seed-batch-sched',
              );
              parsed.scan_tasks = [...upgraded.scan_tasks, ...keepUserTasks];
              const seedSched = parsed.scan_schedules.find((s) => s.id === 'sched-v4-nightly');
              if (seedSched && seedSched.run_time === '02:00') {
                seedSched.run_time = '01:00';
                seedSched.cron_expression = '0 1 * * *';
                seedSched.name = 'V4.0.0-RC2 全版本凌晨 01:00 自动扫描计划';
              }
              changed = true;
            }
          }
          if (!Array.isArray(parsed.compute_accounts) || parsed.compute_accounts.length === 0) {
            parsed.compute_accounts = createSeedComputeAccounts(Date.now());
            assignInitialRepoComputeAccounts(parsed.repo_branches, parsed.compute_accounts);
            changed = true;
          } else {
            for (const acc of parsed.compute_accounts) {
              if (acc.id === 'cmp-dev-default-1' && acc.provider === 'DeepSeek-V3.2') {
                acc.provider = 'DeepSeek';
                acc.model_name = 'DeepSeek-Flash';
                changed = true;
              } else if (acc.id === 'cmp-dev-default-2' && acc.provider === 'Qwen3-Coder-Plus') {
                acc.provider = 'DeepSeek';
                acc.model_name = 'DeepSeek-V4-1017';
                changed = true;
              } else if (
                acc.provider === 'DeepSeek-V3.2' ||
                acc.provider === 'Qwen3-Coder-Plus' ||
                acc.provider === 'GLM-4.5-Code' ||
                acc.provider === 'Claude-Sonnet-4'
              ) {
                if (acc.provider === 'DeepSeek-V3.2') {
                  acc.provider = 'DeepSeek';
                  acc.model_name =
                    acc.model_name === 'deepseek-chat' ? 'DeepSeek-V4-1017' : 'DeepSeek-Flash';
                } else if (acc.provider === 'Qwen3-Coder-Plus') {
                  acc.provider = 'DeepSeek';
                  acc.model_name = 'DeepSeek-V4-1017';
                } else if (acc.provider === 'GLM-4.5-Code') {
                  acc.provider = '智谱 AI';
                  acc.model_name = 'GLM-5.3';
                } else {
                  acc.provider = '智谱 AI';
                  acc.model_name = 'GLM-5.3-Auto';
                }
                changed = true;
              }
              if (acc.ssh_host === undefined) {
                acc.ssh_host = '';
                changed = true;
              }
              if (acc.ssh_port === undefined) {
                acc.ssh_port = 22;
                changed = true;
              }
              if (acc.ssh_username === undefined) {
                acc.ssh_username = 'secguard';
                changed = true;
              }
              if (acc.masked_ssh_password === undefined) {
                acc.masked_ssh_password = '';
                changed = true;
              }
              if (acc.encrypted_ssh_password === undefined) {
                acc.encrypted_ssh_password = '';
                changed = true;
              }
              if (acc.agent_cli === undefined) {
                acc.agent_cli = 'codeagent';
                changed = true;
              }
              if (acc.secguard_bin === undefined) {
                acc.secguard_bin = '/secguard-clang/secguard';
                changed = true;
              }
              if (acc.ssh_work_dir === undefined) {
                acc.ssh_work_dir = '/tmp/secguard-runs';
                changed = true;
              }
              if (acc.ssh_verified_at === undefined) {
                acc.ssh_verified_at = null;
                changed = true;
              }
              if (acc.ssh_probe_summary === undefined) {
                acc.ssh_probe_summary = null;
                changed = true;
              }
            }
            for (const rb of parsed.repo_branches) {
              if (rb.compute_account_id === undefined) {
                rb.compute_account_id = null;
                changed = true;
              }
            }
          }
          if (!Array.isArray(parsed.alert_notifications) || !Array.isArray(parsed.audit_logs)) {
            const seededAlertsAndLogs = createSeedAlertsAndAuditLogs(
              parsed.repo_branches,
              parsed.findings || [],
              parsed.scan_tasks || [],
              Date.now(),
            );
            if (!Array.isArray(parsed.alert_notifications)) {
              parsed.alert_notifications = seededAlertsAndLogs.alert_notifications;
            }
            if (!Array.isArray(parsed.audit_logs)) {
              parsed.audit_logs = seededAlertsAndLogs.audit_logs;
            }
            changed = true;
          }
          if (!parsed.skill_configs || typeof parsed.skill_configs !== 'object') {
            parsed.skill_configs = createDefaultSkillConfigs();
            changed = true;
          } else {
            const defaults = createDefaultSkillConfigs();
            for (const [skillId, defCfg] of Object.entries(defaults)) {
              if (!parsed.skill_configs[skillId]) {
                parsed.skill_configs[skillId] = defCfg;
                changed = true;
              }
            }
          }
          if (!Array.isArray(parsed.platform_members) || parsed.platform_members.length === 0) {
            parsed.platform_members = createSeedPlatformMembers(Date.now());
            changed = true;
          }
          if (!Array.isArray(parsed.container_workers)) {
            parsed.container_workers = createSeedContainerWorkers(Date.now());
            changed = true;
          }
          if (!Array.isArray(parsed.secguard_toml_configs) || parsed.secguard_toml_configs.length === 0) {
            parsed.secguard_toml_configs = createSeedSecguardTomlConfigs(
              parsed.repo_branches || [],
              Date.now(),
            );
            changed = true;
          } else {
            parsed.secguard_toml_configs = parsed.secguard_toml_configs.map((cfg) => {
              const rawObj = cfg.structured as unknown as Record<string, unknown>;
              if (!rawObj || !('trusted_macros' in rawObj) || !('disabled_types' in rawObj)) {
                changed = true;
                const norm = normalizeStructuredConfig(rawObj);
                return {
                  ...cfg,
                  structured: norm,
                  raw_toml: serializeSecguardToml(norm, {
                    scopeType: cfg.scope_type,
                    scopeLabel: cfg.scope_key === '__default__' ? '平台全局默认用户基线' : cfg.scope_key,
                  }),
                };
              }
              return cfg;
            });
          }
          if (changed) this.persistState(parsed);
          return parsed;
        }
      } catch {
        // Re-seed if corrupted
      }
    }
    const seeded = createSeedDatabase();
    this.persistState(seeded);
    return seeded;
  }

  private persistState(nextState: DatabaseState) {
    if (!fs.existsSync(DATA_DIR)) {
      fs.mkdirSync(DATA_DIR, { recursive: true });
    }
    const tmpPath = `${DB_PATH}.tmp`;
    fs.writeFileSync(tmpPath, JSON.stringify(nextState, null, 2), 'utf8');
    fs.renameSync(tmpPath, DB_PATH);
  }

  save() {
    this.persistState(this.state);
  }

  get raw(): DatabaseState {
    return this.state;
  }

  getPublicTokens(): GitTokenPublic[] {
    return this.state.git_tokens.map((t) => ({
      id: t.id,
      name: t.name,
      provider: t.provider,
      host_domain: t.host_domain,
      username: t.username,
      masked_token: t.masked_token,
      scope: t.scope,
      created_at: t.created_at,
      last_used_at: t.last_used_at,
    }));
  }

  getVersionSummaries(): VersionSummary[] {
    const versions = Array.from(new Set(this.state.repo_branches.map((r) => r.version_code))).sort();
    return versions.map((version_code) => {
      const repos = this.state.repo_branches.filter((r) => r.version_code === version_code);
      const findings = this.state.findings.filter((f) => f.version_code === version_code);
      const tickets = this.state.dts_tickets.filter((d) => d.version_code === version_code);
      const skipped = this.state.scan_runs.filter(
        (s) => s.version_code === version_code && s.status === 'SKIPPED_UNCHANGED',
      ).length;

      const open_count = findings.filter((f) => f.status === 'OPEN').length;
      const confirmed_tp_count = findings.filter((f) => f.status === 'CONFIRMED_TP').length;
      const confirmed_fp_count = findings.filter((f) => f.status === 'CONFIRMED_FP').length;
      const inherited_fp_count = findings.filter((f) => f.status === 'INHERITED_FP').length;
      const fixed_count = findings.filter((f) => f.status === 'FIXED').length;
      const activeTotal = findings.length;
      const triagedTotal = activeTotal - open_count;

      return {
        version_code,
        repo_count: repos.length,
        total_findings: activeTotal,
        open_count,
        confirmed_tp_count,
        confirmed_fp_count,
        inherited_fp_count,
        fixed_count,
        dts_ticket_count: tickets.length,
        dts_open_count: tickets.filter((d) => d.status === 'OPEN' || d.status === 'IN_PROGRESS').length,
        skipped_unchanged_runs: skipped,
        triage_completion_rate: activeTotal > 0 ? Math.round((triagedTotal / activeTotal) * 100) : 100,
      };
    });
  }

  private matchesTeamSubsystem(teamName: string, subsystem: string): boolean {
    const sub = subsystem.trim().toLowerCase();
    if (!sub || !teamName.trim()) return false;
    const tokens = teamName
      .split(/[,，/、|]+/)
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean);
    return tokens.some((tok) => tok === sub || sub.includes(tok) || tok.includes(sub));
  }

  resolveComputeAccountForRepo(
    rb: RepoBranch,
    emitAlertOnFallback = false,
  ): { account: ComputeAccountRecord | null; resolve_mode: ComputeResolveMode } {
    const accounts = this.state.compute_accounts || [];
    const byId = new Map(accounts.map((a) => [a.id, a]));

    // 1. Explicit repository binding
    if (rb.compute_account_id) {
      const bound = byId.get(rb.compute_account_id);
      if (bound && bound.status === 'ACTIVE') {
        return { account: bound, resolve_mode: 'REPO_BOUND' };
      }
      if (bound && emitAlertOnFallback) {
        this.emitAlertNotification({
          category: 'CREDENTIAL_ALERT',
          severity: 'MEDIUM',
          title: `仓库 ${rb.repo_name} 绑定的算力账号不可用 (${bound.status})，已自动降级`,
          message: `原绑定账号「${bound.name}」处于 ${bound.status} 状态，系统已按团队共享池/全局默认账号策略降级调度`,
          source_type: 'COMPUTE_ACCOUNT',
          source_id: bound.id,
          version_code: rb.version_code,
          repo_branch_id: rb.id,
          target_route: 'compute-pool',
          dedup_key: `compute-fallback:${rb.id}:${bound.id}`,
        });
      }
    }

    // 2. Active TEAM_SHARED matching subsystem
    const teamMatch = accounts.find(
      (a) =>
        a.account_tier === 'TEAM_SHARED' &&
        a.status === 'ACTIVE' &&
        this.matchesTeamSubsystem(a.team_name, rb.subsystem),
    );
    if (teamMatch) {
      return { account: teamMatch, resolve_mode: 'TEAM_POOL' };
    }

    // 3. Active is_default=true account, then any active DEV_DEFAULT account
    const defaultAcc =
      accounts.find((a) => a.is_default && a.status === 'ACTIVE') ||
      accounts.find((a) => a.account_tier === 'DEV_DEFAULT' && a.status === 'ACTIVE');
    if (defaultAcc) {
      return { account: defaultAcc, resolve_mode: 'GLOBAL_DEFAULT' };
    }

    return { account: null, resolve_mode: 'UNCONFIGURED' };
  }

  private toPublicComputeAccount(
    acc: ComputeAccountRecord,
    activeSlotMap: Map<string, number>,
    boundRepoMap: Map<string, number>,
  ): ComputeAccount {
    return {
      id: acc.id,
      name: acc.name,
      account_tier: acc.account_tier,
      provider: acc.provider,
      model_name: acc.model_name,
      api_base_url: acc.api_base_url,
      owner_name: acc.owner_name,
      team_name: acc.team_name,
      masked_api_key: acc.masked_api_key,
      max_concurrency: acc.max_concurrency,
      active_slots: activeSlotMap.get(acc.id) || 0,
      daily_quota_limit: acc.daily_quota_limit,
      used_today: acc.used_today,
      status: acc.status,
      is_default: acc.is_default,
      bound_repo_count: boundRepoMap.get(acc.id) || 0,
      note: acc.note,
      ssh_host: acc.ssh_host || '',
      ssh_port: acc.ssh_port || 22,
      ssh_username: acc.ssh_username || 'secguard',
      masked_ssh_password: acc.masked_ssh_password || '',
      agent_cli: acc.agent_cli || 'codeagent',
      secguard_bin: acc.secguard_bin || '/secguard-clang/secguard',
      ssh_work_dir: acc.ssh_work_dir || '/tmp/secguard-runs',
      ssh_verified_at: acc.ssh_verified_at ?? null,
      ssh_probe_summary: acc.ssh_probe_summary ?? null,
      last_used_at: acc.last_used_at,
      created_at: acc.created_at,
    };
  }

  getRepoMatrix(versionCode?: string): RepoMatrixRow[] {
    const tokenMap = new Map(this.state.git_tokens.map((t) => [t.id, t.name]));
    const computeMap = new Map(this.state.compute_accounts.map((a) => [a.id, a]));
    const activeTaskMap = new Map<string, ScanTask>();
    for (const task of this.state.scan_tasks) {
      if (
        !task.is_batch_parent &&
        task.repo_branch_id &&
        (task.status === 'PENDING' || task.status === 'QUEUED' || task.status === 'RUNNING') &&
        !activeTaskMap.has(task.repo_branch_id)
      ) {
        activeTaskMap.set(task.repo_branch_id, task);
      }
    }
    const repos = versionCode
      ? this.state.repo_branches.filter((r) => r.version_code === versionCode)
      : this.state.repo_branches;

    return repos.map((rb) => {
      const rbFindings = this.state.findings.filter((f) => f.repo_branch_id === rb.id);
      const rbTickets = this.state.dts_tickets.filter((d) => d.repo_branch_id === rb.id);
      const activeTask = activeTaskMap.get(rb.id);
      const resolved = this.resolveComputeAccountForRepo(rb);
      const boundAcc = rb.compute_account_id ? computeMap.get(rb.compute_account_id) : undefined;
      return {
        ...rb,
        compute_account_id: rb.compute_account_id ?? null,
        compute_account_name: boundAcc?.name || null,
        effective_compute_account_id: resolved.account?.id || null,
        effective_compute_account_name: resolved.account?.name || null,
        effective_compute_owner: resolved.account?.owner_name || null,
        compute_resolve_mode: resolved.resolve_mode,
        token_name: rb.token_id ? tokenMap.get(rb.token_id) || null : null,
        total_findings: rbFindings.length,
        open_count: rbFindings.filter((f) => f.status === 'OPEN').length,
        confirmed_tp_count: rbFindings.filter((f) => f.status === 'CONFIRMED_TP').length,
        confirmed_fp_count: rbFindings.filter((f) => f.status === 'CONFIRMED_FP').length,
        inherited_fp_count: rbFindings.filter((f) => f.status === 'INHERITED_FP').length,
        fixed_count: rbFindings.filter((f) => f.status === 'FIXED').length,
        dts_ticket_count: rbTickets.length,
        critical_open_count: rbFindings.filter(
          (f) => f.status === 'OPEN' && (f.severity === 'CRITICAL' || f.severity === 'HIGH'),
        ).length,
        active_task_id: activeTask?.id || null,
        active_task_status: activeTask?.status || null,
      };
    });
  }

  getRuleAnalytics(versionCode?: string): RuleAnalyticsRow[] {
    const scopedFindings = versionCode
      ? this.state.findings.filter((f) => f.version_code === versionCode)
      : this.state.findings;

    const groupedBySkill = new Map<string, Finding[]>();
    for (const f of scopedFindings) {
      const skillId = mapRuleIdToSkillId(f.rule_id);
      const list = groupedBySkill.get(skillId);
      if (list) list.push(f);
      else groupedBySkill.set(skillId, [f]);
    }

    const defaults = createDefaultSkillConfigs();
    const skillConfigs = this.state.skill_configs || defaults;

    const buildRowForSkill = (skillId: string): RuleAnalyticsRow => {
      const spec = getSkillSpec(skillId);
      const cfg = skillConfigs[skillId] || defaults[skillId] || {
        skill_id: skillId,
        mode: 'ENFORCED' as SkillExecutionMode,
        confidence_threshold: 0.78,
        custom_prompt_hint: '',
        treesitter_exempt_macros: [],
        updated_at: new Date().toISOString(),
        updated_by: '系统默认基线',
      };

      const rf = groupedBySkill.get(skillId) || [];
      const open_count = rf.filter((f) => f.status === 'OPEN').length;
      const confirmed_tp_count = rf.filter((f) => f.status === 'CONFIRMED_TP').length;
      const confirmed_fp_count = rf.filter((f) => f.status === 'CONFIRMED_FP').length;
      const inherited_fp_count = rf.filter((f) => f.status === 'INHERITED_FP').length;
      const fpTotal = confirmed_fp_count + inherited_fp_count;
      const triagedTotal = confirmed_tp_count + fpTotal;
      const fp_rate = triagedTotal > 0 ? Math.round((fpTotal / triagedTotal) * 100) : 0;

      const catCounts = new Map<FpReasonCategory, number>();
      for (const f of rf) {
        if ((f.status === 'CONFIRMED_FP' || f.status === 'INHERITED_FP') && f.fp_reason_category) {
          catCounts.set(f.fp_reason_category, (catCounts.get(f.fp_reason_category) || 0) + 1);
        }
      }

      const category_breakdown = Array.from(catCounts.entries())
        .map(([category, count]) => ({
          category,
          count,
          percentage: fpTotal > 0 ? Math.round((count / fpTotal) * 100) : 0,
        }))
        .sort((a, b) => b.count - a.count);

      const top_fp_category = category_breakdown[0]?.category || null;

      let tuning_recommendation =
        rf.length === 0
          ? '该 Skill 已就绪并参与双层调度，当前版本暂无新增检出告警。'
          : '双层研判误报率处于健康区间，保持当前 sgre 前置过滤与 Agent 置信度阈值。';
      if (top_fp_category === 'macro_contract' && fp_rate >= 35) {
        tuning_recommendation =
          '建议在 sgre 前置过滤中将 SECGUARD_ASSERT / BUG_ON 纳入 noreturn 断言假设，同步写入 SKILL.md 契约以剪枝误报。';
      } else if (top_fp_category === 'custom_allocator') {
        tuning_recommendation =
          '建议在 sgre 前置过滤与 SKILL.md 契约中注册自定义内存池 alloc/free 符号白名单，避免对象延迟回收误判。';
      } else if (top_fp_category === 'caller_invariant') {
        tuning_recommendation =
          '建议开启跨翻译单元 (CTU) 调用栈摘要或提升该 Skill Agent 上下文窗口，以验证上层边界不变量。';
      } else if (top_fp_category === 'hardware_mmio') {
        tuning_recommendation =
          '建议在 sgre 前置过滤阶段对 hal/ 与 drv/ 路径下的 MMIO 基址宏配置物理地址空间豁免。';
      } else if (top_fp_category === 'sanitized_upstream') {
        tuning_recommendation =
          '建议将上游清洗函数 (validate_*, safe_strlcpy) 添加至 sgre 污点净化器及 Skill Sanitizer 词典，降低无效研判消耗。';
      }

      return {
        skill_id: skillId,
        skill_name: spec?.skill_name || skillId,
        rule_id: spec?.rule_id || `secguard.${skillId}`,
        domain: spec?.domain || 'CONTRACT_RESOURCE',
        cwe_ids: spec?.cwe_ids || [],
        default_severity: spec?.default_severity || 'MEDIUM',
        summary: spec?.summary || `secguard-clang ${skillId} Agent Skill`,
        treesitter_stage:
          spec?.treesitter_stage || 'sgre 仓库事实提取与候选切片前置过滤。',
        agent_skill_stage:
          spec?.agent_skill_stage || 'AI Coding Agent 基于 SKILL.md 语义契约兜底研判。',
        mode: cfg.mode,
        confidence_threshold: cfg.confidence_threshold,
        custom_prompt_hint: cfg.custom_prompt_hint,
        treesitter_exempt_macros: cfg.treesitter_exempt_macros,
        updated_at: cfg.updated_at,
        updated_by: cfg.updated_by,
        total_findings: rf.length,
        open_count,
        confirmed_tp_count,
        confirmed_fp_count,
        inherited_fp_count,
        fp_rate,
        top_fp_category,
        category_breakdown,
        tuning_recommendation,
      };
    };

    const catalogIds = new Set(SECGUARD_SKILL_CATALOG.map((s) => s.skill_id));
    const rows: RuleAnalyticsRow[] = SECGUARD_SKILL_CATALOG.map((s) => buildRowForSkill(s.skill_id));
    for (const extraSkillId of groupedBySkill.keys()) {
      if (!catalogIds.has(extraSkillId)) {
        rows.push(buildRowForSkill(extraSkillId));
      }
    }

    return rows.sort((a, b) => {
      if (a.total_findings > 0 !== b.total_findings > 0) {
        return a.total_findings > 0 ? -1 : 1;
      }
      if (b.fp_rate !== a.fp_rate) return b.fp_rate - a.fp_rate;
      return b.total_findings - a.total_findings;
    });
  }

  updateSkillPolicy(
    skillId: string,
    payload: {
      mode?: SkillExecutionMode;
      confidence_threshold?: number;
      custom_prompt_hint?: string;
      treesitter_exempt_macros?: string[];
    },
    actor = '安全治理管理员 (secguard-admin)',
    clientIp = '127.0.0.1',
  ): RuleAnalyticsRow {
    const spec = getSkillSpec(skillId);
    if (!spec) {
      throw new Error(`未找到 Skill：${skillId}`);
    }
    if (!this.state.skill_configs) {
      this.state.skill_configs = createDefaultSkillConfigs();
    }
    const existing = this.state.skill_configs[skillId] || createDefaultSkillConfigs()[skillId];
    const beforeState = {
      mode: existing.mode,
      confidence_threshold: existing.confidence_threshold,
      treesitter_exempt_macros: existing.treesitter_exempt_macros,
      custom_prompt_hint: existing.custom_prompt_hint,
    };

    const nextMode = payload.mode ?? existing.mode;
    const nextThreshold =
      typeof payload.confidence_threshold === 'number' && !Number.isNaN(payload.confidence_threshold)
        ? Math.min(0.99, Math.max(0.5, Math.round(payload.confidence_threshold * 100) / 100))
        : existing.confidence_threshold;
    const nextPrompt =
      payload.custom_prompt_hint !== undefined
        ? payload.custom_prompt_hint.trim()
        : existing.custom_prompt_hint;
    const nextMacros = Array.isArray(payload.treesitter_exempt_macros)
      ? Array.from(
          new Set(payload.treesitter_exempt_macros.map((m) => m.trim()).filter(Boolean)),
        ).slice(0, 20)
      : existing.treesitter_exempt_macros;

    const nowIso = new Date().toISOString();
    this.state.skill_configs[skillId] = {
      skill_id: skillId,
      mode: nextMode,
      confidence_threshold: nextThreshold,
      custom_prompt_hint: nextPrompt,
      treesitter_exempt_macros: nextMacros,
      updated_at: nowIso,
      updated_by: actor,
    };

    this.persistState(this.state);
    this.appendAuditLog({
      actor,
      actor_role: 'ADMIN',
      action: 'UPDATE_SKILL_POLICY',
      action_label: '更新 Agent Skill 治理策略',
      module: 'RULE',
      target_type: 'AGENT_SKILL',
      target_id: skillId,
      target_name: `${skillId} (${spec.skill_name})`,
      result: 'SUCCESS',
      client_ip: clientIp,
      request_path: `PATCH /api/skills/${skillId}`,
      summary: `调整 Skill「${skillId}」双层检测策略：模式 ${nextMode}，AI 置信度阈值 ${nextThreshold.toFixed(2)}，sgre 豁免宏 ${nextMacros.length} 项`,
      before_state: beforeState,
      after_state: {
        mode: nextMode,
        confidence_threshold: nextThreshold,
        treesitter_exempt_macros: nextMacros,
        custom_prompt_hint: nextPrompt,
      },
    });
    const row = this.getRuleAnalytics().find((r) => r.skill_id === skillId);
    if (!row) {
      throw new Error(`加载 Skill ${skillId} 失败`);
    }
    return row;
  }

  triageFinding(params: {
    findingId: string;
    action: 'CONFIRM_TP' | 'MARK_FP' | 'REOPEN';
    fp_reason_category?: FpReasonCategory;
    triage_note?: string;
    triaged_by?: string;
  }): Finding {
    const finding = this.state.findings.find((f) => f.id === params.findingId);
    if (!finding) {
      throw new Error('Finding not found.');
    }

    const nowIso = new Date().toISOString();
    const actor = params.triaged_by?.trim() || '研发工程师';

    if (params.action === 'CONFIRM_TP') {
      finding.status = 'CONFIRMED_TP';
      finding.fp_reason_category = null;
      finding.triage_note = params.triage_note?.trim() || '确认真实漏洞，待提交/修复 DTS 问题单';
      finding.triaged_by = actor;
      finding.triaged_at = nowIso;
      finding.updated_at = nowIso;
    } else if (params.action === 'MARK_FP') {
      if (!params.fp_reason_category) {
        throw new Error('标记误报时必须选择误报归因分类 (fp_reason_category)');
      }
      finding.status = 'CONFIRMED_FP';
      finding.fp_reason_category = params.fp_reason_category;
      finding.triage_note = params.triage_note?.trim() || '研发确认误报，已录入指纹台账供后续扫描继承';
      finding.triaged_by = actor;
      finding.triaged_at = nowIso;
      finding.updated_at = nowIso;

      const existingLedger = this.state.fp_ledger.find(
        (e) => e.repo_name === finding.repo_name && e.fingerprint === finding.fingerprint,
      );
      if (existingLedger) {
        existingLedger.fp_reason_category = params.fp_reason_category;
        existingLedger.triage_note = finding.triage_note;
        existingLedger.triaged_by = actor;
        existingLedger.source_scan_id = finding.last_seen_scan_id;
      } else {
        this.state.fp_ledger.push({
          id: `fp-${crypto.randomUUID().slice(0, 8)}`,
          repo_name: finding.repo_name,
          branch: finding.branch,
          fingerprint: finding.fingerprint,
          rule_id: finding.rule_id,
          file_path: finding.file_path,
          function_name: finding.function_name,
          fp_reason_category: params.fp_reason_category,
          triage_note: finding.triage_note,
          triaged_by: actor,
          source_scan_id: finding.last_seen_scan_id,
          hit_count: 1,
          created_at: nowIso,
          last_inherited_at: null,
        });
      }
    } else {
      finding.status = 'OPEN';
      finding.fp_reason_category = null;
      finding.triage_note = params.triage_note?.trim() || '';
      finding.triaged_by = actor;
      finding.triaged_at = nowIso;
      finding.updated_at = nowIso;
    }

    this.save();
    return finding;
  }

  createDtsTicket(params: {
    findingId: string;
    assignee?: string;
    project_key?: string;
    priority?: 'P0' | 'P1' | 'P2' | 'P3';
    title?: string;
    description?: string;
    reporter?: string;
  }): DtsTicket {
    const finding = this.state.findings.find((f) => f.id === params.findingId);
    if (!finding) throw new Error('Finding not found.');

    if (finding.dts_ticket_id) {
      const existing = this.state.dts_tickets.find((t) => t.id === finding.dts_ticket_id);
      if (existing) return existing;
    }

    const rb = this.state.repo_branches.find((r) => r.id === finding.repo_branch_id);
    const nowIso = new Date().toISOString();
    this.state.dts_seq += 1;
    const datePart = nowIso.slice(0, 10).replace(/-/g, '');
    const ticketKey = `DTS${datePart}${String(this.state.dts_seq).padStart(4, '0')}`;
    const ticketId = `dts-${this.state.dts_seq}`;

    const ticket: DtsTicket = {
      id: ticketId,
      ticket_key: ticketKey,
      finding_id: finding.id,
      repo_branch_id: finding.repo_branch_id,
      repo_name: finding.repo_name,
      branch: finding.branch,
      version_code: finding.version_code,
      project_key: params.project_key?.trim() || rb?.dts_project_key || this.state.dts_settings.default_project_key,
      assignee: params.assignee?.trim() || rb?.dts_default_assignee || rb?.dev_owner || '未指派',
      reporter: params.reporter?.trim() || rb?.security_owner || '安全治理平台',
      priority: params.priority || severityToPriority(finding.severity),
      status: 'OPEN',
      title:
        params.title?.trim() ||
        `[secguard-clang][${finding.version_code}] ${finding.repo_name}: ${finding.rule_id} in ${finding.function_name}()`,
      description:
        params.description?.trim() ||
        `${finding.message}\n\n位置: ${finding.file_path}:${finding.start_line}\nFingerprint: ${finding.fingerprint}\n\nAI Agent 分析:\n${finding.agent_reasoning}\n\n代码片段:\n${finding.code_snippet}`,
      rule_id: finding.rule_id,
      file_path: finding.file_path,
      start_line: finding.start_line,
      created_at: nowIso,
      updated_at: nowIso,
    };

    if (finding.status === 'OPEN') {
      finding.status = 'CONFIRMED_TP';
      finding.triaged_by = ticket.reporter;
      finding.triaged_at = nowIso;
    }
    finding.dts_ticket_id = ticket.id;
    finding.updated_at = nowIso;

    this.state.dts_tickets.unshift(ticket);
    this.save();
    return ticket;
  }

  ingestSarifScan(params: {
    repoBranchId: string;
    commitSha: string;
    triggerMode: ScanTriggerMode;
    issues: ParsedSarifIssue[];
    durationMs?: number;
  }): {
    scan_run: ScanRun;
    new_open_count: number;
    inherited_fp_count: number;
    fixed_count: number;
    auto_dts_count: number;
  } {
    const rb = this.state.repo_branches.find((r) => r.id === params.repoBranchId);
    if (!rb) throw new Error('Target repository branch not found.');

    const nowIso = new Date().toISOString();
    const scanId = `scan-${crypto.randomUUID().slice(0, 10)}`;
    const prevCommit = rb.last_commit_sha;

    const incomingFingerprints = new Set(params.issues.map((i) => i.fingerprint));
    let newOpen = 0;
    let inheritedFp = 0;
    let fixedCount = 0;
    let autoDtsCount = 0;

    // 1. Mark active findings missing from this scan as FIXED
    for (const f of this.state.findings) {
      if (
        f.repo_branch_id === rb.id &&
        f.status !== 'FIXED' &&
        !incomingFingerprints.has(f.fingerprint)
      ) {
        f.status = 'FIXED';
        f.updated_at = nowIso;
        fixedCount++;
      }
    }

    // 2. Process incoming SARIF issues with FP Inheritance
    for (const issue of params.issues) {
      const ledgerMatch = this.state.fp_ledger.find(
        (e) => e.repo_name === rb.repo_name && e.fingerprint === issue.fingerprint,
      );
      const existingFinding = this.state.findings.find(
        (f) => f.repo_branch_id === rb.id && f.fingerprint === issue.fingerprint,
      );

      if (ledgerMatch) {
        inheritedFp++;
        ledgerMatch.hit_count += 1;
        ledgerMatch.last_inherited_at = nowIso;

        if (existingFinding) {
          existingFinding.status = 'INHERITED_FP';
          existingFinding.fp_reason_category = ledgerMatch.fp_reason_category;
          existingFinding.triage_note = ledgerMatch.triage_note;
          existingFinding.inherited_from_scan_id = ledgerMatch.source_scan_id;
          existingFinding.last_seen_scan_id = scanId;
          existingFinding.start_line = issue.start_line;
          existingFinding.end_line = issue.end_line;
          existingFinding.updated_at = nowIso;
        } else {
          this.state.findings.unshift({
            id: `find-${crypto.randomUUID().slice(0, 10)}`,
            repo_branch_id: rb.id,
            repo_name: rb.repo_name,
            branch: rb.branch,
            version_code: rb.version_code,
            fingerprint: issue.fingerprint,
            rule_id: issue.rule_id,
            severity: issue.severity,
            file_path: issue.file_path,
            start_line: issue.start_line,
            end_line: issue.end_line,
            function_name: issue.function_name,
            message: issue.message,
            code_snippet: issue.code_snippet,
            agent_reasoning: issue.agent_reasoning,
            status: 'INHERITED_FP',
            fp_reason_category: ledgerMatch.fp_reason_category,
            triage_note: ledgerMatch.triage_note,
            triaged_by: ledgerMatch.triaged_by,
            triaged_at: ledgerMatch.created_at,
            inherited_from_scan_id: ledgerMatch.source_scan_id,
            first_seen_scan_id: scanId,
            last_seen_scan_id: scanId,
            dts_ticket_id: null,
            created_at: nowIso,
            updated_at: nowIso,
          });
        }
      } else if (existingFinding) {
        if (existingFinding.status === 'FIXED') {
          existingFinding.status = 'OPEN';
          newOpen++;
        } else if (existingFinding.status === 'OPEN') {
          newOpen++;
        }
        existingFinding.start_line = issue.start_line;
        existingFinding.end_line = issue.end_line;
        existingFinding.last_seen_scan_id = scanId;
        existingFinding.updated_at = nowIso;
      } else {
        newOpen++;
        const newFinding: Finding = {
          id: `find-${crypto.randomUUID().slice(0, 10)}`,
          repo_branch_id: rb.id,
          repo_name: rb.repo_name,
          branch: rb.branch,
          version_code: rb.version_code,
          fingerprint: issue.fingerprint,
          rule_id: issue.rule_id,
          severity: issue.severity,
          file_path: issue.file_path,
          start_line: issue.start_line,
          end_line: issue.end_line,
          function_name: issue.function_name,
          message: issue.message,
          code_snippet: issue.code_snippet,
          agent_reasoning: issue.agent_reasoning,
          status: 'OPEN',
          fp_reason_category: null,
          triage_note: '',
          triaged_by: null,
          triaged_at: null,
          inherited_from_scan_id: null,
          first_seen_scan_id: scanId,
          last_seen_scan_id: scanId,
          dts_ticket_id: null,
          created_at: nowIso,
          updated_at: nowIso,
        };
        this.state.findings.unshift(newFinding);

        if (
          rb.auto_dts_enabled &&
          sevRank(issue.severity) >= sevRank(rb.auto_dts_min_severity)
        ) {
          this.createDtsTicket({
            findingId: newFinding.id,
            assignee: rb.dts_default_assignee || rb.dev_owner,
            project_key: rb.dts_project_key,
            reporter: 'secguard-auto-dts',
          });
          autoDtsCount++;
        }
      }
    }

    rb.last_commit_sha = params.commitSha;
    rb.last_scan_id = scanId;
    rb.last_scan_at = nowIso;
    rb.last_scan_status = 'COMPLETED';

    const scanRun: ScanRun = {
      id: scanId,
      repo_branch_id: rb.id,
      repo_name: rb.repo_name,
      branch: rb.branch,
      version_code: rb.version_code,
      commit_sha: params.commitSha,
      previous_commit_sha: prevCommit,
      trigger_mode: params.triggerMode,
      status: 'COMPLETED',
      total_reported: params.issues.length,
      new_open_count: newOpen,
      inherited_fp_count: inheritedFp,
      fixed_count: fixedCount,
      auto_dts_count: autoDtsCount,
      duration_ms: params.durationMs ?? 16400,
      summary_note: `SARIF 入库完成：上报 ${params.issues.length} 条，继承误报 ${inheritedFp} 条，新增待确认 ${newOpen} 条，自动关闭 ${fixedCount} 条`,
      created_at: nowIso,
    };

    this.state.scan_runs.unshift(scanRun);

    const criticalOpenNow = this.state.findings.filter(
      (f) => f.repo_branch_id === rb.id && f.status === 'OPEN' && f.severity === 'CRITICAL',
    ).length;
    if (newOpen > 0 && criticalOpenNow > 0) {
      this.emitAlertNotification({
        category: 'CRITICAL_FINDING',
        severity: 'CRITICAL',
        title: `${rb.repo_name} 新检出待确认严重 (CRITICAL) 漏洞`,
        message: `版本 ${rb.version_code} · 分支 ${rb.branch} 当前共 ${criticalOpenNow} 个严重漏洞待研判（本次新增 ${newOpen} 条）`,
        source_type: 'SCAN_RUN',
        source_id: scanRun.id,
        version_code: rb.version_code,
        repo_branch_id: rb.id,
        target_route: 'triage',
        dedup_key: `crit-open:${rb.id}`,
      });
    }

    this.save();

    return {
      scan_run: scanRun,
      new_open_count: newOpen,
      inherited_fp_count: inheritedFp,
      fixed_count: fixedCount,
      auto_dts_count: autoDtsCount,
    };
  }

  // --- Version Asset Inheritance ---

  precheckVersionInheritance(params: {
    source_version: string;
    target_version: string;
    items: Array<{
      source_repo_branch_id: string;
      target_branch: string;
      dev_owner?: string;
      dts_project_key?: string;
    }>;
  }): InheritPrecheckResult {
    const sourceVersion = params.source_version.trim();
    const targetVersion = params.target_version.trim();
    const globalErrors: string[] = [];

    if (!sourceVersion) globalErrors.push('请选择来源版本。');
    if (!targetVersion) globalErrors.push('请输入目标版本名称。');
    if (sourceVersion && targetVersion && sourceVersion === targetVersion) {
      globalErrors.push('目标版本名称不能与来源版本相同，必须为独立新版本。');
    }

    const targetVersionExists = targetVersion
      ? this.state.repo_branches.some((r) => r.version_code === targetVersion)
      : false;
    if (targetVersionExists) {
      globalErrors.push(`目标版本 ${targetVersion} 已存在资产记录，请更换新版本名称或防止重复资产写入。`);
    }

    if (!Array.isArray(params.items) || params.items.length === 0) {
      globalErrors.push('继承清单不能为空。');
    }

    const sourceMap = new Map(this.state.repo_branches.map((r) => [r.id, r]));
    const existingTargetKeys = new Set(
      this.state.repo_branches
        .filter((r) => r.version_code === targetVersion)
        .map((r) => `${r.repo_name}::${r.branch}`),
    );
    const seenInDraft = new Set<string>();

    const itemResults: InheritPrecheckItem[] = (params.items || []).map((draft) => {
      const src = sourceMap.get(draft.source_repo_branch_id);
      const targetBranch = String(draft.target_branch || '').trim();
      const issues: string[] = [];

      if (!src) {
        issues.push('来源仓库资产不存在');
        return {
          source_repo_branch_id: draft.source_repo_branch_id,
          repo_name: '未知仓库',
          git_url: '',
          source_branch: '',
          target_branch: targetBranch,
          valid: false,
          issues,
        };
      }

      if (!src.repo_name.trim()) issues.push('仓库名称为空');
      const urlCheck = validateSafeRepoUrl(src.git_url);
      if (!urlCheck.valid) issues.push(`仓库地址无效: ${urlCheck.reason || '格式错误'}`);
      if (!targetBranch) issues.push('目标分支不能为空');

      const devOwner = (draft.dev_owner ?? src.dev_owner).trim();
      const dtsKey = (draft.dts_project_key ?? src.dts_project_key).trim();
      if (!devOwner) issues.push('缺少研发责任人配置');
      if (!dtsKey) issues.push('缺少 DTS 项目 Key');

      const key = `${src.repo_name}::${targetBranch}`;
      if (targetBranch && seenInDraft.has(key)) {
        issues.push(`继承清单中存在重复的仓库分支 (${src.repo_name} @ ${targetBranch})`);
      }
      if (targetBranch && existingTargetKeys.has(key)) {
        issues.push(`目标版本 ${targetVersion} 中已存在 ${src.repo_name} (${targetBranch})`);
      }
      if (targetBranch) seenInDraft.add(key);

      return {
        source_repo_branch_id: src.id,
        repo_name: src.repo_name,
        git_url: src.git_url,
        source_branch: src.branch,
        target_branch: targetBranch,
        valid: issues.length === 0,
        issues,
      };
    });

    const validCount = itemResults.filter((i) => i.valid).length;
    const errorCount = itemResults.length - validCount;

    return {
      ready: globalErrors.length === 0 && errorCount === 0 && validCount > 0,
      source_version: sourceVersion,
      target_version: targetVersion,
      target_version_exists: targetVersionExists,
      total_count: itemResults.length,
      valid_count: validCount,
      error_count: errorCount,
      global_errors: globalErrors,
      items: itemResults,
    };
  }

  executeVersionInheritance(params: {
    source_version: string;
    target_version: string;
    created_by?: string;
    items: Array<{
      source_repo_branch_id: string;
      target_branch: string;
      subsystem?: string;
      dev_owner?: string;
      security_owner?: string;
      dts_project_key?: string;
      dts_default_assignee?: string;
      scan_cron?: string;
    }>;
  }): VersionInheritanceRecord {
    const precheck = this.precheckVersionInheritance({
      source_version: params.source_version,
      target_version: params.target_version,
      items: params.items,
    });

    if (precheck.global_errors.length > 0 && precheck.valid_count === 0) {
      throw new Error(precheck.global_errors.join('；'));
    }

    const nowIso = new Date().toISOString();
    const sourceMap = new Map(this.state.repo_branches.map((r) => [r.id, r]));
    const precheckMap = new Map(precheck.items.map((p) => [p.source_repo_branch_id, p]));
    const newBranches: RepoBranch[] = [];
    const results: VersionInheritanceResultItem[] = [];

    // Check transactional safety: reject duplicate or global target_version conflict explicitly
    if (precheck.target_version_exists) {
      throw new Error(`目标版本 ${precheck.target_version} 已存在，已阻止重复继承。`);
    }

    for (const draft of params.items) {
      const src = sourceMap.get(draft.source_repo_branch_id);
      const checkItem = precheckMap.get(draft.source_repo_branch_id);
      const targetBranch = String(draft.target_branch || '').trim();

      if (!src || !checkItem || !checkItem.valid) {
        results.push({
          repo_name: src?.repo_name || '未知仓库',
          git_url: src?.git_url || '',
          source_branch: src?.branch || '',
          target_branch: targetBranch,
          source_repo_branch_id: draft.source_repo_branch_id,
          new_repo_branch_id: null,
          status: 'FAILED',
          reason: checkItem?.issues.join('；') || '校验未通过',
        });
        continue;
      }

      // Only copy configuration references (token_id reused, never copy plaintext secret or scan history)
      const newId = `rb-${crypto.randomUUID().slice(0, 8)}`;
      const cloned: RepoBranch = {
        id: newId,
        repo_name: src.repo_name,
        subsystem: (draft.subsystem ?? src.subsystem).trim() || src.subsystem,
        git_url: src.git_url,
        branch: targetBranch,
        version_code: precheck.target_version,
        dev_owner: (draft.dev_owner ?? src.dev_owner).trim() || src.dev_owner,
        security_owner: (draft.security_owner ?? src.security_owner).trim() || src.security_owner,
        dts_project_key:
          (draft.dts_project_key ?? src.dts_project_key).trim() || src.dts_project_key,
        dts_default_assignee:
          (draft.dts_default_assignee ?? src.dts_default_assignee).trim() ||
          src.dts_default_assignee,
        token_id: src.token_id,
        compute_account_id: src.compute_account_id ?? null,
        auto_dts_enabled: src.auto_dts_enabled,
        auto_dts_min_severity: src.auto_dts_min_severity,
        scan_cron: (draft.scan_cron ?? src.scan_cron).trim() || src.scan_cron,
        last_commit_sha: '0000000000000000000000000000000000000000',
        last_scan_id: null,
        last_scan_at: null,
        last_scan_status: null,
        ci_push_enabled: src.ci_push_enabled,
        inherited_from_version: precheck.source_version,
        inherited_from_repo_branch_id: src.id,
        inherited_at: nowIso,
        created_at: nowIso,
      };
      newBranches.push(cloned);
      results.push({
        repo_name: cloned.repo_name,
        git_url: cloned.git_url,
        source_branch: src.branch,
        target_branch: cloned.branch,
        source_repo_branch_id: src.id,
        new_repo_branch_id: newId,
        status: 'CREATED',
      });
    }

    if (newBranches.length > 0) {
      this.state.repo_branches = [...newBranches, ...this.state.repo_branches];
    }

    const createdCount = results.filter((r) => r.status === 'CREATED').length;
    const failedCount = results.length - createdCount;
    const record: VersionInheritanceRecord = {
      id: `inh-${crypto.randomUUID().slice(0, 8)}`,
      source_version: precheck.source_version,
      target_version: precheck.target_version,
      total_requested: results.length,
      created_count: createdCount,
      failed_count: failedCount,
      status:
        failedCount === 0 ? 'COMPLETED' : createdCount > 0 ? 'PARTIAL_FAILED' : 'FAILED',
      created_by: params.created_by?.trim() || '安全治理管理员',
      created_at: nowIso,
      results,
    };

    this.state.inheritance_logs.unshift(record);
    this.save();
    return record;
  }

  // --- AI Agent Scan Task Queue & Concurrency Management ---

  private isTaskActive(status: ScanTaskStatus): boolean {
    return status === 'PENDING' || status === 'QUEUED' || status === 'RUNNING';
  }

  rebalanceTaskQueue(): void {
    const nowMs = Date.now();
    const nowIso = new Date(nowMs).toISOString();
    const leafTasks = this.state.scan_tasks.filter((t) => !t.is_batch_parent);
    const parentMap = new Map(
      this.state.scan_tasks.filter((t) => t.is_batch_parent).map((p) => [p.id, p]),
    );

    // Count currently running leaf tasks globally and per parent batch
    let runningCount = leafTasks.filter((t) => t.status === 'RUNNING').length;
    const runningByParent = new Map<string, number>();
    for (const t of leafTasks) {
      if (t.status === 'RUNNING' && t.parent_task_id) {
        runningByParent.set(t.parent_task_id, (runningByParent.get(t.parent_task_id) || 0) + 1);
      }
    }

    // Promote PENDING -> QUEUED first; tasks stay QUEUED until a Worker/Container claims them
    // via Compute-Aware Fair Dispatch (prevents compute-account head-of-line blocking).
    for (const task of leafTasks) {
      if (task.status === 'PENDING') {
        task.status = 'QUEUED';
        task.status_message = '任务已入队，等待固定容器 Worker 按算力公平策略拉取执行';
      }
    }

    // Sync batch parent aggregates
    const parents = this.state.scan_tasks.filter((t) => t.is_batch_parent);
    for (const parent of parents) {
      const children = leafTasks.filter((t) => t.parent_task_id === parent.id);
      if (children.length === 0) continue;

      const succeeded = children.filter((c) => c.status === 'SUCCEEDED').length;
      const failed = children.filter((c) => c.status === 'FAILED').length;
      const cancelled = children.filter((c) => c.status === 'CANCELLED').length;
      const running = children.filter((c) => c.status === 'RUNNING').length;
      const queued = children.filter((c) => c.status === 'QUEUED' || c.status === 'PENDING').length;

      parent.total_subtasks = children.length;
      parent.completed_subtasks = succeeded;
      parent.failed_subtasks = failed;
      parent.cancelled_subtasks = cancelled;

      parent.findings_total_reported = children.reduce(
        (sum, c) => sum + (c.findings_total_reported || 0),
        0,
      );
      parent.findings_new_open = children.reduce(
        (sum, c) => sum + (c.findings_new_open || 0),
        0,
      );
      parent.findings_inherited_fp = children.reduce(
        (sum, c) => sum + (c.findings_inherited_fp || 0),
        0,
      );
      parent.findings_fixed = children.reduce((sum, c) => sum + (c.findings_fixed || 0), 0);

      if (running > 0) {
        parent.status = 'RUNNING';
        parent.started_at = parent.started_at || nowIso;
        parent.completed_at = null;
        parent.status_message = `批次调度中：${running} 执行中 · ${queued} 排队中 · ${succeeded} 成功 · ${failed} 失败`;
      } else if (queued > 0) {
        parent.status = 'QUEUED';
        parent.completed_at = null;
        parent.status_message = `批次排队中：${queued} 个子任务等待并发槽位`;
      } else if (succeeded === children.length) {
        parent.status = 'SUCCEEDED';
        parent.completed_at = parent.completed_at || nowIso;
        parent.duration_ms =
          parent.duration_ms ??
          (parent.started_at
            ? Math.max(0, Date.parse(parent.completed_at) - Date.parse(parent.started_at))
            : null);
        parent.status_message = `全部 ${children.length} 个子任务执行成功`;
      } else if (cancelled === children.length) {
        parent.status = 'CANCELLED';
        parent.completed_at = parent.completed_at || nowIso;
        parent.duration_ms =
          parent.duration_ms ??
          (parent.started_at
            ? Math.max(0, Date.parse(parent.completed_at) - Date.parse(parent.started_at))
            : null);
        parent.status_message = `全部 ${children.length} 个子任务已取消`;
      } else if (failed > 0 && succeeded > 0) {
        parent.status = 'PARTIAL_FAILED';
        parent.completed_at = parent.completed_at || nowIso;
        parent.duration_ms =
          parent.duration_ms ??
          (parent.started_at
            ? Math.max(0, Date.parse(parent.completed_at) - Date.parse(parent.started_at))
            : null);
        parent.status_message = `批次部分失败：${succeeded} 成功 · ${failed} 失败 · ${cancelled} 取消`;
      } else if (failed > 0) {
        parent.status = 'FAILED';
        parent.completed_at = parent.completed_at || nowIso;
        parent.duration_ms =
          parent.duration_ms ??
          (parent.started_at
            ? Math.max(0, Date.parse(parent.completed_at) - Date.parse(parent.started_at))
            : null);
        parent.status_message = `批次执行失败：${failed} 失败 · ${cancelled} 取消`;
      } else {
        parent.status = 'CANCELLED';
        parent.completed_at = parent.completed_at || nowIso;
        parent.duration_ms =
          parent.duration_ms ??
          (parent.started_at
            ? Math.max(0, Date.parse(parent.completed_at) - Date.parse(parent.started_at))
            : null);
        parent.status_message = `批次结束：${succeeded} 成功 · ${cancelled} 取消`;
      }
    }
  }

  precheckScanTasks(repoBranchIds: string[]): ScanTaskPrecheckResult {
    const rbMap = new Map(this.state.repo_branches.map((r) => [r.id, r]));
    const activeByRb = new Map<string, ScanTask>();
    for (const task of this.state.scan_tasks) {
      if (
        !task.is_batch_parent &&
        task.repo_branch_id &&
        this.isTaskActive(task.status) &&
        !activeByRb.has(task.repo_branch_id)
      ) {
        activeByRb.set(task.repo_branch_id, task);
      }
    }

    const uniqueIds = Array.from(new Set(repoBranchIds));
    const items: ScanTaskPrecheckItem[] = uniqueIds.map((id) => {
      const rb = rbMap.get(id);
      if (!rb) {
        return {
          repo_branch_id: id,
          repo_name: '未知仓库',
          version_code: '-',
          branch: '-',
          git_url: '',
          eligible: false,
          status: 'INVALID',
          reason: '资产记录不存在或已被移除',
        };
      }

      const urlCheck = validateSafeRepoUrl(rb.git_url);
      if (!rb.branch.trim() || !urlCheck.valid) {
        return {
          repo_branch_id: rb.id,
          repo_name: rb.repo_name,
          version_code: rb.version_code,
          branch: rb.branch,
          git_url: rb.git_url,
          eligible: false,
          status: 'INVALID',
          reason: !rb.branch.trim() ? '资产未配置目标分支' : urlCheck.reason || 'Git 地址无效',
        };
      }

      const active = activeByRb.get(rb.id);
      if (active) {
        return {
          repo_branch_id: rb.id,
          repo_name: rb.repo_name,
          version_code: rb.version_code,
          branch: rb.branch,
          git_url: rb.git_url,
          eligible: false,
          status: 'RUNNING_CONFLICT',
          reason: `已有活动任务 (${active.id} · ${active.status})，触发防重保护`,
          active_task_id: active.id,
        };
      }

      return {
        repo_branch_id: rb.id,
        repo_name: rb.repo_name,
        version_code: rb.version_code,
        branch: rb.branch,
        git_url: rb.git_url,
        eligible: true,
        status: 'READY',
      };
    });

    return {
      total_selected: items.length,
      submittable_count: items.filter((i) => i.status === 'READY').length,
      running_conflict_count: items.filter((i) => i.status === 'RUNNING_CONFLICT').length,
      invalid_count: items.filter((i) => i.status === 'INVALID').length,
      items,
    };
  }

  createScanTasks(params: {
    mode: ScanExecutionMode;
    repo_branch_ids: string[];
    task_name?: string;
    schedule_id?: string | null;
    overlap_policy?: OverlapPolicy;
    max_retries?: number;
    concurrency_limit?: number;
    timeout_minutes?: number;
    force_full_scan?: boolean;
    created_by?: string;
  }): {
    parent_task: ScanTask | null;
    created_tasks: ScanTask[];
    skipped: Array<{ repo_branch_id: string; repo_name: string; branch: string; reason: string }>;
    failed: Array<{ repo_branch_id: string; repo_name: string; branch: string; reason: string }>;
  } {
    const uniqueIds = Array.from(new Set(params.repo_branch_ids));
    if (uniqueIds.length === 0) {
      throw new Error('请至少选择一个仓库分支资产。');
    }

    const precheck = this.precheckScanTasks(uniqueIds);
    const rbMap = new Map(this.state.repo_branches.map((r) => [r.id, r]));
    const tokenMap = new Map(this.state.git_tokens.map((t) => [t.id, t.name]));

    const skipped: Array<{ repo_branch_id: string; repo_name: string; branch: string; reason: string }> = [];
    const failed: Array<{ repo_branch_id: string; repo_name: string; branch: string; reason: string }> = [];
    const readyItems: RepoBranch[] = [];

    for (const item of precheck.items) {
      if (item.status === 'INVALID') {
        failed.push({
          repo_branch_id: item.repo_branch_id,
          repo_name: item.repo_name,
          branch: item.branch,
          reason: item.reason || '资产校验失败',
        });
      } else if (item.status === 'RUNNING_CONFLICT') {
        if (params.mode === 'SCHEDULED' && params.overlap_policy === 'QUEUE_AFTER_CURRENT') {
          const rb = rbMap.get(item.repo_branch_id);
          if (rb) readyItems.push(rb);
        } else {
          skipped.push({
            repo_branch_id: item.repo_branch_id,
            repo_name: item.repo_name,
            branch: item.branch,
            reason: item.reason || '已有活动扫描任务，跳过重复提交',
          });
        }
      } else {
        const rb = rbMap.get(item.repo_branch_id);
        if (rb) readyItems.push(rb);
      }
    }

    const nowIso = new Date().toISOString();
    const actor = params.created_by?.trim() || '安全治理管理员';
    const maxRetries = Math.min(Math.max(Number(params.max_retries ?? 2), 0), 3);
    const concurrencyLimit = Math.min(
      Math.max(Number(params.concurrency_limit ?? MAX_CONCURRENT_AGENT_TASKS), 1),
      MAX_CONCURRENT_AGENT_TASKS,
    );
    const timeoutMinutes = Math.min(Math.max(Number(params.timeout_minutes ?? 60), 1), 240);
    const forceFullScan = Boolean(params.force_full_scan);
    const createdTasks: ScanTask[] = [];
    let parentTask: ScanTask | null = null;

    if (readyItems.length > 0) {
      const shouldCreateParent =
        params.mode === 'BATCH' || (params.mode === 'SCHEDULED' && readyItems.length > 1) || readyItems.length > 1;
      const versionSet = Array.from(new Set(readyItems.map((r) => r.version_code)));
      const versionLabel = versionSet.length === 1 ? versionSet[0] : '多版本';

      if (shouldCreateParent) {
        const parentId = `batch-${crypto.randomUUID().slice(0, 8)}`;
        parentTask = {
          id: parentId,
          task_name:
            params.task_name?.trim() ||
            `${params.mode === 'SCHEDULED' ? '定期扫描批次' : '批量扫描批次'} · ${versionLabel} (${readyItems.length} 个仓库)`,
          is_batch_parent: true,
          parent_task_id: null,
          schedule_id: params.schedule_id || null,
          execution_mode: params.mode,
          status: 'QUEUED',
          version_code: versionLabel,
          repo_branch_id: null,
          repo_name: `${versionLabel} (${readyItems.length} 个仓库)`,
          git_url: '-',
          target_branch: '各资产快照分支',
          target_snapshot: null,
          token_id: null,
          token_name: null,
          scan_run_id: null,
          findings_total_reported: 0,
          findings_new_open: 0,
          findings_inherited_fp: 0,
          findings_fixed: 0,
          total_subtasks: readyItems.length,
          completed_subtasks: 0,
          failed_subtasks: 0,
          cancelled_subtasks: 0,
          retry_count: 0,
          max_retries: maxRetries,
          concurrency_limit: concurrencyLimit,
          timeout_minutes: timeoutMinutes,
          timeout_at: null,
          duration_ms: null,
          execution_backend: 'QUEUE_ADAPTER',
          execution_phase: 'QUEUED',
          force_full_scan: forceFullScan,
          status_message: `已创建扫描批次 (${readyItems.length} 个仓库子任务)，受并发上限 ${concurrencyLimit} 控制`,
          error_message: null,
          created_by: actor,
          created_at: nowIso,
          started_at: null,
          completed_at: null,
        };
      }

      for (const rb of readyItems) {
        // Record immutable target snapshot at creation time so asset edits mid-run cannot mutate scan target
        const snapshot: ScanTargetSnapshot = {
          git_url: rb.git_url,
          branch: rb.branch,
          version_code: rb.version_code,
          commit_sha_at_creation: rb.last_commit_sha,
          captured_at: nowIso,
        };
        const resolved = this.resolveComputeAccountForRepo(rb, true);
        const sshHost = resolved.account?.ssh_host?.trim() || '';
        const agentCli = resolved.account?.agent_cli || 'codeagent';
        const child: ScanTask = {
          id: `task-${crypto.randomUUID().slice(0, 8)}`,
          task_name:
            readyItems.length === 1 && params.task_name?.trim()
              ? params.task_name.trim()
              : `${params.mode === 'SCHEDULED' ? '定期扫描' : params.mode === 'BATCH' ? '批量子任务' : '手工扫描'} · ${rb.repo_name}`,
          is_batch_parent: false,
          parent_task_id: parentTask?.id || null,
          schedule_id: params.schedule_id || null,
          execution_mode: params.mode,
          status: 'PENDING',
          version_code: snapshot.version_code,
          repo_branch_id: rb.id,
          repo_name: rb.repo_name,
          git_url: snapshot.git_url,
          target_branch: snapshot.branch,
          target_snapshot: snapshot,
          token_id: rb.token_id,
          token_name: rb.token_id ? tokenMap.get(rb.token_id) || null : null,
          compute_account_id: resolved.account?.id || null,
          compute_account_name: resolved.account?.name || null,
          compute_resolve_mode: resolved.resolve_mode,
          scan_run_id: null,
          previous_scan_run_id: rb.last_scan_id,
          findings_total_reported: 0,
          findings_new_open: 0,
          findings_inherited_fp: 0,
          findings_fixed: 0,
          total_subtasks: 0,
          completed_subtasks: 0,
          failed_subtasks: 0,
          cancelled_subtasks: 0,
          retry_count: 0,
          max_retries: maxRetries,
          concurrency_limit: concurrencyLimit,
          timeout_minutes: timeoutMinutes,
          timeout_at: null,
          duration_ms: null,
          execution_backend: sshHost ? 'SSH_CONTAINER' : 'QUEUE_ADAPTER',
          execution_phase: 'QUEUED',
          ssh_host: sshHost || null,
          agent_cli: sshHost ? agentCli : null,
          remote_pid: null,
          remote_work_dir: null,
          log_offset: 0,
          force_full_scan: forceFullScan,
          status_message: sshHost
            ? `任务已入队，等待 SSH 执行机 ${sshHost} (${agentCli}) 公平调度`
            : '任务已创建并锁定目标快照，待队列分配执行槽位（或算力账号配置 SSH 执行机）',
          error_message: null,
          created_by: actor,
          created_at: nowIso,
          started_at: null,
          completed_at: null,
        };
        createdTasks.push(child);
      }

      // Insert children then parent at top (newest first)
      for (let i = createdTasks.length - 1; i >= 0; i--) {
        this.state.scan_tasks.unshift(createdTasks[i]);
      }
      if (parentTask) {
        this.state.scan_tasks.unshift(parentTask);
      }

      this.rebalanceTaskQueue();
      this.save();
    }

    return {
      parent_task: parentTask,
      created_tasks: createdTasks,
      skipped,
      failed,
    };
  }

  cancelScanTask(taskId: string): ScanTask {
    const task = this.state.scan_tasks.find((t) => t.id === taskId);
    if (!task) throw new Error('扫描任务不存在。');

    const nowIso = new Date().toISOString();
    if (task.is_batch_parent) {
      const children = this.state.scan_tasks.filter((t) => t.parent_task_id === task.id);
      let cancelledAny = false;
      for (const child of children) {
        if (this.isTaskActive(child.status)) {
          child.status = 'CANCELLED';
          child.completed_at = nowIso;
          child.status_message = '任务已由用户从批量父任务中取消';
          cancelledAny = true;
        }
      }
      if (!cancelledAny && !this.isTaskActive(task.status)) {
        throw new Error('该批量任务已结束，无法取消。');
      }
    } else {
      if (!this.isTaskActive(task.status)) {
        throw new Error(`当前状态 (${task.status}) 不可取消。`);
      }
      task.status = 'CANCELLED';
      task.completed_at = nowIso;
      task.status_message = '任务已由用户手动取消';
    }

    this.rebalanceTaskQueue();
    this.save();
    return task;
  }

  retryScanTask(taskId: string): ScanTask {
    const task = this.state.scan_tasks.find((t) => t.id === taskId);
    if (!task) throw new Error('扫描任务不存在。');

    const nowIso = new Date().toISOString();

    if (task.is_batch_parent) {
      const retryableChildren = this.state.scan_tasks.filter(
        (t) =>
          t.parent_task_id === task.id &&
          (t.status === 'FAILED' || t.status === 'CANCELLED') &&
          t.retry_count < t.max_retries,
      );
      if (retryableChildren.length === 0) {
        throw new Error('没有可重试的失败/已取消子任务（或已达最大重试次数上限）。');
      }
      for (const child of retryableChildren) {
        child.retry_count += 1;
        child.status = 'PENDING';
        child.error_message = null;
        child.completed_at = null;
        child.started_at = null;
        child.status_message = `第 ${child.retry_count}/${child.max_retries} 次重试已入队`;
      }
    } else {
      if (task.status !== 'FAILED' && task.status !== 'CANCELLED') {
        throw new Error('仅失败或已取消的任务允许重试。');
      }
      if (task.retry_count >= task.max_retries) {
        throw new Error(`已达到最大重试次数上限 (${task.max_retries} 次)，不允许无限重试。`);
      }
      if (task.repo_branch_id) {
        const conflict = this.state.scan_tasks.find(
          (t) =>
            t.id !== task.id &&
            !t.is_batch_parent &&
            t.repo_branch_id === task.repo_branch_id &&
            this.isTaskActive(t.status),
        );
        if (conflict) {
          throw new Error(`该仓库分支已有活动任务 (${conflict.id})，已触发防重保护。`);
        }
      }
      task.retry_count += 1;
      task.status = 'PENDING';
      task.error_message = null;
      task.completed_at = null;
      task.started_at = null;
      task.status_message = `第 ${task.retry_count}/${task.max_retries} 次重试已入队 (${nowIso.slice(11, 19)})`;
    }

    this.rebalanceTaskQueue();
    this.save();
    return task;
  }

  private sanitizeExecutionLogTail(raw?: string): string | null {
    if (!raw || !raw.trim()) return null;
    let sanitized = sanitizeLogText(raw.trim());
    if (sanitized.length > 4000) {
      sanitized = '...(日志已截断)...\n' + sanitized.slice(-3950);
    }
    return sanitized;
  }

  private releaseTaskFromWorkers(taskId: string): void {
    for (const w of this.state.container_workers || []) {
      if (w.current_task_ids.includes(taskId)) {
        w.current_task_ids = w.current_task_ids.filter((id) => id !== taskId);
        w.active_task_count = w.current_task_ids.length;
        if (w.enabled && w.status === 'BUSY' && w.active_task_count < w.max_concurrency) {
          w.status = 'ONLINE';
        }
      }
    }
  }

  heartbeatScanTask(
    taskId: string,
    workerId: string,
  ): { should_abort: boolean; status: ScanTaskStatus } {
    const task = this.state.scan_tasks.find((t) => t.id === taskId);
    if (!task) throw new Error('扫描任务不存在。');
    const nowMs = Date.now();
    const nowIso = new Date(nowMs).toISOString();
    task.last_heartbeat_at = nowIso;
    if (workerId && !task.assigned_worker_id) {
      task.assigned_worker_id = workerId;
    }
    if (task.status === 'RUNNING') {
      const timeoutMins = task.timeout_minutes ?? 30;
      task.timeout_at = new Date(nowMs + timeoutMins * 60_000).toISOString();
    }
    const worker = (this.state.container_workers || []).find((w) => w.id === workerId);
    if (worker) {
      worker.last_heartbeat_at = nowIso;
      if (worker.enabled && worker.status === 'OFFLINE') {
        worker.status = worker.active_task_count >= worker.max_concurrency ? 'BUSY' : 'ONLINE';
      }
      worker.updated_at = nowIso;
    }
    this.save();
    return {
      should_abort: task.status === 'CANCELLED' || task.status === 'FAILED',
      status: task.status,
    };
  }

  completeScanTaskFromCallback(params: {
    taskId: string;
    status: 'SUCCEEDED' | 'SKIPPED_UNCHANGED' | 'FAILED';
    commitSha?: string;
    issues?: ParsedSarifIssue[];
    errorMessage?: string;
    durationMs?: number;
    workerId?: string;
    executionLogTail?: string;
  }): ScanTask {
    const task = this.state.scan_tasks.find((t) => t.id === params.taskId);
    if (!task) throw new Error('扫描任务不存在。');
    if (task.is_batch_parent) {
      throw new Error('扫描批次状态由子任务聚合决定，请回调具体子任务 ID。');
    }

    const nowMs = Date.now();
    const nowIso = new Date(nowMs).toISOString();
    const computedDuration =
      params.durationMs ??
      (task.started_at ? Math.max(0, nowMs - Date.parse(task.started_at)) : null);

    task.timeout_at = null;
    task.duration_ms = computedDuration;
    task.last_heartbeat_at = nowIso;
    task.remote_pid = null;
    task.remote_work_dir = null;
    if (params.workerId) {
      task.assigned_worker_id = params.workerId;
    }
    const logTail = this.sanitizeExecutionLogTail(params.executionLogTail);
    if (logTail) {
      task.execution_log_tail = logTail;
    }

    this.releaseTaskFromWorkers(task.id);

    if (params.status === 'FAILED') {
      task.status = 'FAILED';
      task.execution_phase = 'FAILED';
      task.completed_at = nowIso;
      task.error_message = params.errorMessage?.trim() || '外部 Agent Worker 上报扫描失败';
      task.status_message = '固定容器 Agent 执行失败';
      this.emitAlertNotification({
        category: 'SCAN_FAILED',
        severity: 'HIGH',
        title: `扫描任务失败：${task.repo_name} (${task.target_branch})`,
        message: task.error_message,
        source_type: 'SCAN_TASK',
        source_id: task.id,
        version_code: task.version_code,
        repo_branch_id: task.repo_branch_id,
        target_route: 'scan-tasks',
        dedup_key: `task-failed:${task.id}`,
      });
    } else if (params.status === 'SKIPPED_UNCHANGED') {
      if (!task.repo_branch_id) throw new Error('任务未关联有效仓库分支资产。');
      const rb = this.state.repo_branches.find((r) => r.id === task.repo_branch_id);
      if (!rb) throw new Error('Target repository branch not found.');
      const sha = params.commitSha || rb.last_commit_sha;
      const runId = `scan-${crypto.randomUUID().slice(0, 10)}`;
      const skipRun: ScanRun = {
        id: runId,
        repo_branch_id: rb.id,
        repo_name: rb.repo_name,
        branch: rb.branch,
        version_code: rb.version_code,
        commit_sha: sha,
        previous_commit_sha: rb.last_commit_sha,
        trigger_mode: 'PRECHECK_SKIP',
        status: 'SKIPPED_UNCHANGED',
        total_reported: 0,
        new_open_count: 0,
        inherited_fp_count: 0,
        fixed_count: 0,
        auto_dts_count: 0,
        duration_ms: computedDuration ?? 250,
        summary_note: 'git ls-remote 检测到分支 Commit SHA 未变化，跳过容器内 AI Agent 扫描以节省算力',
        created_at: nowIso,
      };
      this.state.scan_runs.unshift(skipRun);
      rb.last_scan_id = runId;
      rb.last_scan_at = nowIso;
      rb.last_scan_status = 'SKIPPED_UNCHANGED';

      task.status = 'SUCCEEDED';
      task.execution_phase = 'COMPLETED';
      if (task.execution_backend !== 'SSH_CONTAINER') {
        task.execution_backend = 'SARIF_CALLBACK';
      }
      task.scan_run_id = runId;
      task.findings_total_reported = 0;
      task.findings_new_open = 0;
      task.findings_inherited_fp = 0;
      task.findings_fixed = 0;
      task.completed_at = nowIso;
      task.error_message = null;
      task.status_message = '远端 Commit SHA 未变更，已跳过 secguard-clang 扫描';
    } else {
      if (!task.repo_branch_id) throw new Error('任务未关联有效仓库分支资产。');
      if (!params.issues) {
        throw new Error('完成任务必须携带真实解析后的 SARIF 问题清单。');
      }
      const prevRun = this.state.scan_runs.find(
        (sr) => sr.repo_branch_id === task.repo_branch_id && sr.status === 'COMPLETED',
      );
      const outcome = this.ingestSarifScan({
        repoBranchId: task.repo_branch_id,
        commitSha: params.commitSha || 'worker-callback-head',
        triggerMode: task.execution_mode === 'SCHEDULED' ? 'SCHEDULED_WORKER' : 'CI_PUSH',
        issues: params.issues,
        durationMs: computedDuration ?? undefined,
      });
      task.status = 'SUCCEEDED';
      task.execution_phase = 'COMPLETED';
      if (task.execution_backend !== 'SSH_CONTAINER') {
        task.execution_backend = 'SARIF_CALLBACK';
      }
      task.previous_scan_run_id = prevRun?.id || task.previous_scan_run_id || null;
      task.scan_run_id = outcome.scan_run.id;
      task.findings_total_reported = outcome.scan_run.total_reported;
      task.findings_new_open = outcome.new_open_count;
      task.findings_inherited_fp = outcome.inherited_fp_count;
      task.findings_fixed = outcome.fixed_count;
      task.completed_at = nowIso;
      task.error_message = null;
      task.status_message = outcome.scan_run.summary_note;
    }

    this.rebalanceTaskQueue();
    this.save();
    return task;
  }

  // --- Scan Schedules & Backend Persistent Scheduler ---

  computeNextRunAt(
    frequency: ScheduleFrequency,
    runTime: string,
    dayOfWeek = 1,
    cronExpression?: string,
    timeZone = 'Asia/Shanghai',
  ): string {
    return computeNextRunAtZoned({
      frequency,
      runTime,
      dayOfWeek,
      cronExpression,
      timeZone,
    });
  }

  createScanSchedule(params: {
    name: string;
    scope_type: 'SINGLE_REPO' | 'VERSION_ALL';
    version_code: string;
    repo_branch_id?: string | null;
    frequency: ScheduleFrequency;
    cron_expression?: string;
    run_time?: string;
    day_of_week?: number;
    timezone?: string;
    concurrency_limit?: number;
    timeout_minutes?: number;
    stagger_seconds?: number;
    overlap_policy?: OverlapPolicy;
    max_retries?: number;
    enabled?: boolean;
    created_by?: string;
  }): ScanSchedule {
    const versionCode = params.version_code.trim();
    if (!versionCode) throw new Error('请选择目标版本。');

    const tz = (params.timezone || 'Asia/Shanghai').trim();
    if (!isValidTimeZone(tz)) {
      throw new Error(`无效的时区标识符: ${tz}`);
    }

    let repoName: string | null = null;
    let targetBranch: string | null = null;
    let repoBranchId: string | null = null;

    if (params.scope_type === 'SINGLE_REPO') {
      const rb = this.state.repo_branches.find((r) => r.id === params.repo_branch_id);
      if (!rb) throw new Error('未找到指定的仓库分支资产。');
      repoBranchId = rb.id;
      repoName = rb.repo_name;
      targetBranch = rb.branch;
    }

    const runTime = params.run_time || '01:00';
    const dayOfWeek = Math.min(Math.max(Number(params.day_of_week ?? 1), 0), 6);
    const cronExpr = buildCronForSchedule(
      params.frequency,
      runTime,
      dayOfWeek,
      params.cron_expression,
    );

    if (!parseCronExpression(cronExpr)) {
      throw new Error(`Cron 表达式格式无效（需要标准 5 段格式）: ${cronExpr}`);
    }

    const resolvedVersion = repoBranchId
      ? this.state.repo_branches.find((r) => r.id === repoBranchId)?.version_code || versionCode
      : versionCode;
    const nowIso = new Date().toISOString();
    const enabled = params.enabled !== false;

    const schedule: ScanSchedule = {
      id: `sched-${crypto.randomUUID().slice(0, 8)}`,
      name:
        params.name.trim() ||
        (params.scope_type === 'SINGLE_REPO'
          ? `${repoName} 定期扫描计划`
          : `${resolvedVersion} 全版本定期扫描计划`),
      scope_type: params.scope_type,
      version_code: resolvedVersion,
      repo_branch_id: repoBranchId,
      repo_name: repoName,
      target_branch: targetBranch,
      frequency: params.frequency,
      cron_expression: cronExpr,
      run_time: runTime,
      day_of_week: dayOfWeek,
      timezone: tz,
      enabled,
      concurrency_limit: Math.min(
        Math.max(Number(params.concurrency_limit ?? MAX_CONCURRENT_AGENT_TASKS), 1),
        MAX_CONCURRENT_AGENT_TASKS,
      ),
      timeout_minutes: Math.min(Math.max(Number(params.timeout_minutes ?? 30), 1), 240),
      stagger_seconds: Math.min(Math.max(Number(params.stagger_seconds ?? 0), 0), 3600),
      overlap_policy: params.overlap_policy || 'SKIP_IF_RUNNING',
      max_retries: Math.min(Math.max(Number(params.max_retries ?? 2), 0), 3),
      last_run_at: null,
      next_run_at: enabled
        ? this.computeNextRunAt(params.frequency, runTime, dayOfWeek, cronExpr, tz)
        : null,
      last_task_id: null,
      last_triggered_slot: null,
      created_by: params.created_by?.trim() || '安全治理管理员',
      created_at: nowIso,
      updated_at: nowIso,
    };

    this.state.scan_schedules.unshift(schedule);
    this.save();
    return schedule;
  }

  updateScanSchedule(
    scheduleId: string,
    patch: Partial<
      Pick<
        ScanSchedule,
        | 'name'
        | 'scope_type'
        | 'version_code'
        | 'repo_branch_id'
        | 'enabled'
        | 'frequency'
        | 'cron_expression'
        | 'run_time'
        | 'day_of_week'
        | 'timezone'
        | 'concurrency_limit'
        | 'timeout_minutes'
        | 'stagger_seconds'
        | 'overlap_policy'
        | 'max_retries'
      >
    >,
  ): ScanSchedule {
    const sched = this.state.scan_schedules.find((s) => s.id === scheduleId);
    if (!sched) throw new Error('扫描计划不存在。');

    if (typeof patch.name === 'string' && patch.name.trim()) sched.name = patch.name.trim();
    if (patch.scope_type === 'SINGLE_REPO' || patch.scope_type === 'VERSION_ALL') {
      sched.scope_type = patch.scope_type;
    }
    if (typeof patch.version_code === 'string' && patch.version_code.trim()) {
      sched.version_code = patch.version_code.trim();
    }
    if (sched.scope_type === 'SINGLE_REPO') {
      const targetRbId =
        patch.repo_branch_id !== undefined ? patch.repo_branch_id : sched.repo_branch_id;
      const rb = this.state.repo_branches.find((r) => r.id === targetRbId);
      if (!rb) throw new Error('单仓库计划必须关联有效的仓库分支资产。');
      sched.repo_branch_id = rb.id;
      sched.repo_name = rb.repo_name;
      sched.target_branch = rb.branch;
      sched.version_code = rb.version_code;
    } else {
      sched.repo_branch_id = null;
      sched.repo_name = null;
      sched.target_branch = null;
    }

    if (typeof patch.enabled === 'boolean') sched.enabled = patch.enabled;
    if (patch.frequency) sched.frequency = patch.frequency;
    if (typeof patch.run_time === 'string' && patch.run_time.trim()) {
      sched.run_time = patch.run_time.trim();
    }
    if (typeof patch.day_of_week === 'number') {
      sched.day_of_week = Math.min(Math.max(patch.day_of_week, 0), 6);
    }
    if (typeof patch.timezone === 'string' && patch.timezone.trim()) {
      const tz = patch.timezone.trim();
      if (!isValidTimeZone(tz)) throw new Error(`无效的时区标识符: ${tz}`);
      sched.timezone = tz;
    }

    const nextCron = buildCronForSchedule(
      sched.frequency,
      sched.run_time,
      sched.day_of_week,
      typeof patch.cron_expression === 'string' ? patch.cron_expression : sched.cron_expression,
    );
    if (!parseCronExpression(nextCron)) {
      throw new Error(`Cron 表达式格式无效（需要标准 5 段格式）: ${nextCron}`);
    }
    sched.cron_expression = nextCron;

    if (typeof patch.concurrency_limit === 'number') {
      sched.concurrency_limit = Math.min(
        Math.max(patch.concurrency_limit, 1),
        MAX_CONCURRENT_AGENT_TASKS,
      );
    }
    if (typeof patch.timeout_minutes === 'number') {
      sched.timeout_minutes = Math.min(Math.max(patch.timeout_minutes, 1), 240);
    }
    if (typeof patch.stagger_seconds === 'number') {
      sched.stagger_seconds = Math.min(Math.max(patch.stagger_seconds, 0), 3600);
    }
    if (patch.overlap_policy) sched.overlap_policy = patch.overlap_policy;
    if (typeof patch.max_retries === 'number') {
      sched.max_retries = Math.min(Math.max(patch.max_retries, 0), 3);
    }

    sched.next_run_at = sched.enabled
      ? this.computeNextRunAt(
          sched.frequency,
          sched.run_time,
          sched.day_of_week,
          sched.cron_expression,
          sched.timezone,
        )
      : null;
    sched.updated_at = new Date().toISOString();
    this.save();
    return sched;
  }

  triggerScanSchedule(scheduleId: string, actor = '后端持久定时调度器') {
    const sched = this.state.scan_schedules.find((s) => s.id === scheduleId);
    if (!sched) throw new Error('扫描计划不存在。');

    const targetIds =
      sched.scope_type === 'SINGLE_REPO' && sched.repo_branch_id
        ? [sched.repo_branch_id]
        : this.state.repo_branches
            .filter((r) => r.version_code === sched.version_code)
            .map((r) => r.id);

    if (targetIds.length === 0) {
      throw new Error(`计划关联的范围 (${sched.version_code}) 内没有可扫描的仓库资产。`);
    }

    const result = this.createScanTasks({
      mode: 'SCHEDULED',
      repo_branch_ids: targetIds,
      task_name: `计划触发 · ${sched.name}`,
      schedule_id: sched.id,
      overlap_policy: sched.overlap_policy,
      max_retries: sched.max_retries,
      concurrency_limit: sched.concurrency_limit,
      timeout_minutes: sched.timeout_minutes,
      created_by: actor,
    });

    const nowIso = new Date().toISOString();
    sched.last_run_at = nowIso;
    sched.next_run_at = sched.enabled
      ? this.computeNextRunAt(
          sched.frequency,
          sched.run_time,
          sched.day_of_week,
          sched.cron_expression,
          sched.timezone,
        )
      : null;
    sched.last_task_id = result.parent_task?.id || result.created_tasks[0]?.id || sched.last_task_id;
    sched.updated_at = nowIso;
    this.save();

    return {
      schedule: sched,
      ...result,
    };
  }

  deleteScanSchedule(scheduleId: string) {
    const idx = this.state.scan_schedules.findIndex((s) => s.id === scheduleId);
    if (idx === -1) throw new Error('扫描计划不存在。');
    this.state.scan_schedules.splice(idx, 1);
    this.save();
  }

  // --- Scheduler Recovery, Timeout Watchdog & Tick Loop ---

  recoverOnBoot(): void {
    const nowIso = new Date().toISOString();
    this.recoveredOnBootAt = nowIso;
    const activeLeafs = this.state.scan_tasks.filter(
      (t) => !t.is_batch_parent && (t.status === 'RUNNING' || t.status === 'QUEUED' || t.status === 'PENDING'),
    );
    this.recoveredRunningTasks = activeLeafs.length;

    // Recompute next_run_at cleanly in each schedule's configured timezone
    for (const sched of this.state.scan_schedules) {
      sched.timezone = normalizeTimeZone(sched.timezone);
      sched.next_run_at = sched.enabled
        ? this.computeNextRunAt(
            sched.frequency,
            sched.run_time,
            sched.day_of_week,
            sched.cron_expression,
            sched.timezone,
          )
        : null;
    }

    // Reconcile timeouts and task queue
    this.enforceTaskTimeouts(new Date());
    this.rebalanceTaskQueue();
    this.save();
  }

  private enforceTaskTimeouts(nowDate: Date): boolean {
    const nowMs = nowDate.getTime();
    const nowIso = nowDate.toISOString();
    let changed = false;

    const runningLeafs = this.state.scan_tasks.filter(
      (t) => !t.is_batch_parent && t.status === 'RUNNING',
    );
    for (const task of runningLeafs) {
      const timedOut = Boolean(task.timeout_at && nowMs >= Date.parse(task.timeout_at));
      const staleThresholdMs = task.execution_backend === 'SSH_CONTAINER' ? 300_000 : 120_000;
      const staleHeartbeat = Boolean(
        task.assigned_worker_id &&
          task.last_heartbeat_at &&
          nowMs - Date.parse(task.last_heartbeat_at) >= staleThresholdMs,
      );
      if (!timedOut && !staleHeartbeat) continue;

      const timeoutMins = task.timeout_minutes ?? 30;
      task.status = 'FAILED';
      task.execution_phase = 'FAILED';
      task.completed_at = nowIso;
      task.duration_ms = task.started_at
        ? Math.max(0, nowMs - Date.parse(task.started_at))
        : timeoutMins * 60_000;
      task.timeout_at = null;
      task.error_message = staleHeartbeat && !timedOut
        ? `执行容器 [${task.assigned_worker_id}] 心跳失联超过 ${Math.round(staleThresholdMs / 1000)} 秒，已触发故障回收`
        : `扫描超时（超过 ${timeoutMins} 分钟未完成扫描）`;
      task.status_message = staleHeartbeat && !timedOut
        ? '容器心跳失联，已触发自动故障回收'
        : '任务已触发超时保护并标记失败';
      this.releaseTaskFromWorkers(task.id);
      this.timedOutTasksMarked += 1;
      changed = true;

      if (task.retry_count < task.max_retries) {
        task.retry_count += 1;
        task.status = 'PENDING';
        task.execution_phase = 'QUEUED';
        task.assigned_worker_id = null;
        task.assigned_container = null;
        task.remote_pid = null;
        task.remote_work_dir = null;
        task.log_offset = 0;
        task.last_heartbeat_at = null;
        task.completed_at = null;
        task.started_at = null;
        task.status_message = `超时/失联自动第 ${task.retry_count}/${task.max_retries} 次重试已入队`;
      }
    }

    if (this.reconcileContainerWorkers(nowMs)) {
      changed = true;
    }
    return changed;
  }

  runSchedulerTick(nowOverride?: Date): {
    triggered_schedules: string[];
    timed_out_checked: boolean;
  } {
    const now = nowOverride || new Date();
    this.lastTickAt = now.toISOString();
    const triggeredSchedules: string[] = [];

    const timedOutChanged = this.enforceTaskTimeouts(now);
    let scheduleChanged = false;

    for (const sched of this.state.scan_schedules) {
      if (!sched.enabled) continue;
      const tz = normalizeTimeZone(sched.timezone);
      const parsed = parseCronExpression(sched.cron_expression);
      if (!parsed) continue;

      const zonedNow = getZonedDateParts(now, tz);
      if (!matchesZonedParts(parsed, zonedNow)) continue;

      // Idempotency guard: never trigger twice for the same zoned minute slot across server restarts
      if (sched.last_triggered_slot === zonedNow.slotKeyMinute) continue;

      // Check stagger window: if stagger_seconds > 0 and second-of-minute is earlier than stagger, wait within the minute (capped at 50s)
      if (sched.stagger_seconds > 0 && !nowOverride) {
        const currentSec = now.getSeconds();
        const waitOffset = Math.min(sched.stagger_seconds, 45);
        if (currentSec < waitOffset) continue;
      }

      sched.last_triggered_slot = zonedNow.slotKeyMinute;
      scheduleChanged = true;
      try {
        this.triggerScanSchedule(sched.id, '后端持久定时调度器');
        triggeredSchedules.push(sched.id);
      } catch {
        // Persist last_triggered_slot even if scope currently has no repos to avoid tight error loops
      }
    }

    if (timedOutChanged || scheduleChanged) {
      this.rebalanceTaskQueue();
      this.save();
    }

    return {
      triggered_schedules: triggeredSchedules,
      timed_out_checked: timedOutChanged,
    };
  }

  startScheduler(intervalMs = 15_000): void {
    this.recoverOnBoot();
    if (this.schedulerInterval) return;
    this.schedulerInterval = setInterval(() => {
      try {
        this.runSchedulerTick();
      } catch (err) {
        console.error('Scheduler tick error:', err);
      }
    }, intervalMs);
    this.schedulerInterval.unref();
  }

  stopScheduler(): void {
    if (this.schedulerInterval) {
      clearInterval(this.schedulerInterval);
      this.schedulerInterval = null;
    }
  }

  getSchedulerStatus(): SchedulerStatusInfo {
    const nowMs = Date.now();
    this.reconcileContainerWorkers(nowMs);
    const workers = this.state.container_workers || [];
    const onlineWorkers = workers.filter(
      (w) => w.enabled && (w.status === 'ONLINE' || w.status === 'BUSY'),
    );
    const dockerExecReady =
      process.env.SECGUARD_ALLOW_DOCKER_EXEC === 'true' &&
      workers.some((w) => w.enabled && w.dispatch_mode === 'DOCKER_EXEC');
    const totalWorkerSlots = onlineWorkers.reduce((sum, w) => sum + w.max_concurrency, 0);
    const busyWorkerSlots = onlineWorkers.reduce((sum, w) => sum + w.active_task_count, 0);

    const sshReadyAccounts = (this.state.compute_accounts || []).filter(
      (a) => a.status === 'ACTIVE' && Boolean(a.ssh_host && a.ssh_host.trim()),
    );
    const sshActiveTasks = (this.state.scan_tasks || []).filter(
      (t) => !t.is_batch_parent && t.status === 'RUNNING' && t.execution_backend === 'SSH_CONTAINER',
    );

    const leafTasks = this.state.scan_tasks.filter((t) => !t.is_batch_parent);
    return {
      running: Boolean(this.schedulerInterval),
      engine_type: 'BACKEND_PERSISTENT_LOOP',
      tick_interval_seconds: 15,
      last_tick_at: this.lastTickAt,
      recovered_on_boot_at: this.recoveredOnBootAt,
      recovered_running_tasks: this.recoveredRunningTasks,
      timed_out_tasks_marked: this.timedOutTasksMarked,
      active_schedules_count: this.state.scan_schedules.filter((s) => s.enabled).length,
      max_global_concurrency: MAX_CONCURRENT_AGENT_TASKS,
      active_running_slots: leafTasks.filter((t) => t.status === 'RUNNING').length,
      queued_waiting_count: leafTasks.filter(
        (t) => t.status === 'QUEUED' || t.status === 'PENDING',
      ).length,
      worker_adapter_connected:
        sshReadyAccounts.length > 0 ||
        onlineWorkers.length > 0 ||
        dockerExecReady ||
        Boolean(process.env.SECGUARD_AGENT_RUNNER_URL),
      online_workers_count: onlineWorkers.length,
      total_worker_slots: totalWorkerSlots,
      busy_worker_slots: busyWorkerSlots,
      ssh_ready_accounts_count: sshReadyAccounts.length,
      ssh_active_tasks_count: sshActiveTasks.length,
      pending_worker_endpoints: [
        'POST /api/compute-accounts/:id/probe-ssh (Phase 1 SSH 固定容器连通性与 codeagent 探测)',
        'GET /api/scan-tasks/:id/logs (Phase 1 SFTP 增量实时日志流读取)',
        'POST /api/scan-tasks/claim (Worker/Jenkins 算力感知公平调度出队)',
        'POST /api/scan-tasks/:id/complete (回传 SARIF / SKIPPED_UNCHANGED)',
      ],
    };
  }

  // --- Next-Morning Automated Scan Digest ---

  getOvernightScanDigest(versionFilter?: string): OvernightScanDigest {
    const schedMap = new Map(this.state.scan_schedules.map((s) => [s.id, s]));
    const scanRunMap = new Map(this.state.scan_runs.map((sr) => [sr.id, sr]));

    // Find scheduled batch parents (sorted newest first)
    const scheduledBatches = this.state.scan_tasks
      .filter(
        (t) =>
          t.is_batch_parent &&
          t.execution_mode === 'SCHEDULED' &&
          (!versionFilter || t.version_code === versionFilter),
      )
      .sort((a, b) => b.created_at.localeCompare(a.created_at));

    // Take latest batch per schedule/version so engineer sees the latest round per version
    const latestPerKey = new Map<string, ScanTask>();
    for (const batch of scheduledBatches) {
      const key = batch.schedule_id || batch.version_code;
      if (!latestPerKey.has(key)) {
        latestPerKey.set(key, batch);
      }
    }

    const latestBatches = Array.from(latestPerKey.values()).slice(0, 6);
    const batchItems: OvernightBatchItem[] = latestBatches.map((batch) => {
      const children = this.state.scan_tasks.filter((t) => t.parent_task_id === batch.id);
      const prevBatch = scheduledBatches.find(
        (b) =>
          b.id !== batch.id &&
          (b.schedule_id || b.version_code) === (batch.schedule_id || batch.version_code) &&
          b.created_at < batch.created_at,
      );

      let totalReported = 0;
      let newOpen = 0;
      let inheritedFp = 0;
      let fixed = 0;

      const failedRepos: OvernightBatchItem['failed_repos'] = [];
      const attentionRepos: OvernightBatchItem['attention_repos'] = [];

      for (const child of children) {
        const sr = child.scan_run_id ? scanRunMap.get(child.scan_run_id) : undefined;
        const rep = sr?.total_reported ?? child.findings_total_reported ?? 0;
        const childNew = sr?.new_open_count ?? child.findings_new_open ?? 0;
        const childFp = sr?.inherited_fp_count ?? child.findings_inherited_fp ?? 0;
        const childFixed = sr?.fixed_count ?? child.findings_fixed ?? 0;

        totalReported += rep;
        newOpen += childNew;
        inheritedFp += childFp;
        fixed += childFixed;

        if (child.status === 'FAILED') {
          failedRepos.push({
            task_id: child.id,
            repo_branch_id: child.repo_branch_id,
            repo_name: child.repo_name,
            target_branch: child.target_branch,
            error_message: child.error_message,
            retry_count: child.retry_count,
            max_retries: child.max_retries,
          });
        } else if (child.status === 'SUCCEEDED') {
          // Compare reliably against previous ScanRun on the same repo_branch_id if available
          const prevRun = child.repo_branch_id
            ? this.state.scan_runs.find(
                (r) =>
                  r.repo_branch_id === child.repo_branch_id &&
                  r.status === 'COMPLETED' &&
                  r.id !== sr?.id &&
                  (!sr || r.created_at <= sr.created_at),
              )
            : undefined;
          const prevReported = prevRun ? prevRun.total_reported : Math.max(0, rep - childNew);
          const deltaVsPrev = rep - prevReported;

          attentionRepos.push({
            task_id: child.id,
            repo_branch_id: child.repo_branch_id,
            repo_name: child.repo_name,
            target_branch: child.target_branch,
            total_reported: rep,
            new_open_count: childNew,
            inherited_fp_count: childFp,
            fixed_count: childFixed,
            previous_reported: prevReported,
            delta_vs_previous: deltaVsPrev,
            scan_run_id: sr?.id || null,
          });
        }
      }

      attentionRepos.sort(
        (a, b) =>
          b.new_open_count - a.new_open_count ||
          b.total_reported - a.total_reported,
      );

      const prevBatchReported = prevBatch ? prevBatch.findings_total_reported ?? null : null;
      const deltaBatch =
        prevBatchReported !== null ? totalReported - prevBatchReported : newOpen - fixed;

      const sched = batch.schedule_id ? schedMap.get(batch.schedule_id) : undefined;
      return {
        batch_id: batch.id,
        batch_name: batch.task_name,
        schedule_id: batch.schedule_id,
        schedule_name: sched?.name || null,
        version_code: batch.version_code,
        status: batch.status,
        total_repos: children.length || batch.total_subtasks,
        succeeded_count: children.filter((c) => c.status === 'SUCCEEDED').length,
        failed_count: failedRepos.length,
        running_or_queued_count: children.filter((c) => this.isTaskActive(c.status)).length,
        total_reported_findings: totalReported,
        new_open_findings: newOpen,
        inherited_fp_findings: inheritedFp,
        fixed_findings: fixed,
        previous_batch_id: prevBatch?.id || null,
        previous_reported_findings: prevBatchReported,
        delta_reported_vs_previous: deltaBatch,
        started_at: batch.started_at || batch.created_at,
        completed_at: batch.completed_at,
        duration_ms: batch.duration_ms ?? null,
        failed_repos: failedRepos,
        attention_repos: attentionRepos.slice(0, 8),
      };
    });

    return {
      generated_at: new Date().toISOString(),
      window_label: '最近一轮定时自动扫描汇总',
      versions_scanned: Array.from(new Set(batchItems.map((b) => b.version_code))),
      total_batches: batchItems.length,
      total_repos: batchItems.reduce((s, b) => s + b.total_repos, 0),
      succeeded_repos: batchItems.reduce((s, b) => s + b.succeeded_count, 0),
      failed_repos: batchItems.reduce((s, b) => s + b.failed_count, 0),
      running_or_queued_repos: batchItems.reduce((s, b) => s + b.running_or_queued_count, 0),
      total_reported_findings: batchItems.reduce((s, b) => s + b.total_reported_findings, 0),
      new_open_findings: batchItems.reduce((s, b) => s + b.new_open_findings, 0),
      inherited_fp_findings: batchItems.reduce((s, b) => s + b.inherited_fp_findings, 0),
      fixed_findings: batchItems.reduce((s, b) => s + b.fixed_findings, 0),
      batches: batchItems,
    };
  }

  // --- Alert Notifications ---

  emitAlertNotification(params: {
    category: AlertNotificationCategory;
    severity: AlertNotificationSeverity;
    title: string;
    message: string;
    source_type: string;
    source_id?: string | null;
    version_code?: string | null;
    repo_branch_id?: string | null;
    target_route: string;
    dedup_key?: string | null;
  }): AlertNotification {
    const nowIso = new Date().toISOString();
    if (params.dedup_key) {
      const existing = this.state.alert_notifications.find(
        (n) => n.dedup_key === params.dedup_key && n.status === 'UNREAD',
      );
      if (existing) {
        existing.title = params.title;
        existing.message = params.message;
        existing.source_id = params.source_id ?? existing.source_id;
        existing.created_at = nowIso;
        return existing;
      }
    }
    const created: AlertNotification = {
      id: `alt-${crypto.randomUUID().slice(0, 8)}`,
      category: params.category,
      severity: params.severity,
      title: params.title,
      message: params.message,
      source_type: params.source_type,
      source_id: params.source_id ?? null,
      version_code: params.version_code ?? null,
      repo_branch_id: params.repo_branch_id ?? null,
      target_route: params.target_route,
      dedup_key: params.dedup_key ?? null,
      status: 'UNREAD',
      acknowledged_by: null,
      acknowledged_at: null,
      created_at: nowIso,
    };
    this.state.alert_notifications.unshift(created);
    if (this.state.alert_notifications.length > 500) {
      this.state.alert_notifications.length = 500;
    }
    return created;
  }

  listAlertNotifications(filters?: {
    status?: string;
    severity?: string;
    category?: string;
    version?: string;
    limit?: number;
  }) {
    const all = this.state.alert_notifications;
    const unread_count = all.filter((n) => n.status === 'UNREAD').length;
    let list = all;
    if (filters?.status) {
      list = list.filter((n) => n.status === filters.status);
    }
    if (filters?.severity) {
      list = list.filter((n) => n.severity === filters.severity);
    }
    if (filters?.category) {
      list = list.filter((n) => n.category === filters.category);
    }
    if (filters?.version) {
      list = list.filter((n) => n.version_code === filters.version);
    }
    const total = list.length;
    const limit = filters?.limit && filters.limit > 0 ? Math.min(filters.limit, 200) : 50;
    return {
      unread_count,
      total,
      notifications: list.slice(0, limit),
    };
  }

  markAlertRead(id: string): AlertNotification {
    const item = this.state.alert_notifications.find((n) => n.id === id);
    if (!item) throw new Error('告警通知不存在。');
    if (item.status === 'UNREAD') {
      item.status = 'READ';
      this.save();
    }
    return item;
  }

  acknowledgeAlert(id: string, actor: string): AlertNotification {
    const item = this.state.alert_notifications.find((n) => n.id === id);
    if (!item) throw new Error('告警通知不存在。');
    item.status = 'ACKNOWLEDGED';
    item.acknowledged_by = actor.trim() || '安全治理管理员';
    item.acknowledged_at = new Date().toISOString();
    this.save();
    return item;
  }

  markAllAlertsRead(): number {
    let count = 0;
    for (const item of this.state.alert_notifications) {
      if (item.status === 'UNREAD') {
        item.status = 'READ';
        count++;
      }
    }
    if (count > 0) this.save();
    return count;
  }

  // --- Append-Only Audit Operation Logs ---

  appendAuditLog(params: {
    actor: string;
    actor_role?: string;
    action: string;
    action_label: string;
    module: AuditModule;
    target_type: string;
    target_id: string;
    target_name: string;
    result?: AuditResult;
    client_ip?: string;
    request_path?: string;
    summary: string;
    before_state?: Record<string, unknown> | null;
    after_state?: Record<string, unknown> | null;
  }): AuditLogEntry {
    const entry: AuditLogEntry = {
      id: `aud-${crypto.randomUUID().slice(0, 10)}`,
      actor: params.actor.trim() || '安全治理管理员',
      actor_role: params.actor_role || 'ADMIN',
      action: params.action,
      action_label: params.action_label,
      module: params.module,
      target_type: params.target_type,
      target_id: params.target_id,
      target_name: params.target_name,
      result: params.result || 'SUCCESS',
      client_ip: params.client_ip || '127.0.0.1',
      request_path: params.request_path || '',
      summary: params.summary,
      before_state: params.before_state ?? null,
      after_state: params.after_state ?? null,
      created_at: new Date().toISOString(),
    };
    this.state.audit_logs.unshift(entry);
    if (this.state.audit_logs.length > 5000) {
      this.state.audit_logs.length = 5000;
    }
    this.save();
    return entry;
  }

  queryAuditLogs(filters?: {
    module?: string;
    result?: string;
    action?: string;
    actor?: string;
    search?: string;
    page?: number;
    page_size?: number;
  }) {
    const all = this.state.audit_logs;
    const todayPrefix = new Date().toISOString().slice(0, 10);
    const stats = {
      total: all.length,
      success_count: all.filter((l) => l.result === 'SUCCESS').length,
      failed_count: all.filter((l) => l.result === 'FAILED').length,
      denied_count: all.filter((l) => l.result === 'DENIED').length,
      today_count: all.filter((l) => l.created_at.startsWith(todayPrefix)).length,
    };

    let filtered = all;
    if (filters?.module && filters.module !== 'ALL') {
      filtered = filtered.filter((l) => l.module === filters.module);
    }
    if (filters?.result && filters.result !== 'ALL') {
      filtered = filtered.filter((l) => l.result === filters.result);
    }
    if (filters?.action) {
      filtered = filtered.filter((l) => l.action === filters.action);
    }
    if (filters?.actor) {
      const a = filters.actor.toLowerCase();
      filtered = filtered.filter((l) => l.actor.toLowerCase().includes(a));
    }
    if (filters?.search) {
      const q = filters.search.toLowerCase();
      filtered = filtered.filter(
        (l) =>
          l.actor.toLowerCase().includes(q) ||
          l.action.toLowerCase().includes(q) ||
          l.action_label.toLowerCase().includes(q) ||
          l.target_name.toLowerCase().includes(q) ||
          l.target_id.toLowerCase().includes(q) ||
          l.summary.toLowerCase().includes(q) ||
          l.request_path.toLowerCase().includes(q),
      );
    }

    const total = filtered.length;
    const pageSize = Math.min(Math.max(Number(filters?.page_size || 20), 5), 100);
    const page = Math.max(Number(filters?.page || 1), 1);
    const start = (page - 1) * pageSize;

    return {
      total,
      page,
      page_size: pageSize,
      logs: filtered.slice(start, start + pageSize),
      stats,
    };
  }

  // --- AI Agent Compute Resource Pool Management ---

  listComputeAccounts(filters?: {
    tier?: ComputeAccountTier | 'ALL';
    status?: ComputeAccountStatus | 'ALL';
    search?: string;
  }) {
    const all = this.state.compute_accounts;
    const activeSlotMap = new Map<string, number>();
    for (const task of this.state.scan_tasks) {
      if (!task.is_batch_parent && task.status === 'RUNNING' && task.compute_account_id) {
        activeSlotMap.set(
          task.compute_account_id,
          (activeSlotMap.get(task.compute_account_id) || 0) + 1,
        );
      }
    }
    const boundRepoMap = new Map<string, number>();
    let boundRepoCount = 0;
    let unboundRepoCount = 0;
    for (const rb of this.state.repo_branches) {
      if (rb.compute_account_id) {
        boundRepoMap.set(rb.compute_account_id, (boundRepoMap.get(rb.compute_account_id) || 0) + 1);
        boundRepoCount += 1;
      } else {
        unboundRepoCount += 1;
      }
    }

    const defaultAcc =
      all.find((a) => a.is_default && a.status === 'ACTIVE') ||
      all.find((a) => a.is_default) ||
      null;

    const summary = {
      total_accounts: all.length,
      active_accounts: all.filter((a) => a.status === 'ACTIVE').length,
      dev_default_count: all.filter((a) => a.account_tier === 'DEV_DEFAULT').length,
      team_shared_count: all.filter((a) => a.account_tier === 'TEAM_SHARED').length,
      dedicated_count: all.filter((a) => a.account_tier === 'DEDICATED').length,
      exhausted_count: all.filter((a) => a.status === 'QUOTA_EXHAUSTED').length,
      disabled_count: all.filter((a) => a.status === 'DISABLED').length,
      total_concurrency: all
        .filter((a) => a.status === 'ACTIVE')
        .reduce((sum, a) => sum + a.max_concurrency, 0),
      active_slots: Array.from(activeSlotMap.values()).reduce((sum, n) => sum + n, 0),
      total_daily_quota: all
        .filter((a) => a.status !== 'DISABLED')
        .reduce((sum, a) => sum + a.daily_quota_limit, 0),
      used_today: all.reduce((sum, a) => sum + a.used_today, 0),
      bound_repo_count: boundRepoCount,
      unbound_repo_count: unboundRepoCount,
      default_account_id: defaultAcc?.id || null,
      default_account_name: defaultAcc?.name || null,
    };

    let filtered = [...all];
    if (filters?.tier && filters.tier !== 'ALL') {
      filtered = filtered.filter((a) => a.account_tier === filters.tier);
    }
    if (filters?.status && filters.status !== 'ALL') {
      filtered = filtered.filter((a) => a.status === filters.status);
    }
    if (filters?.search && filters.search.trim()) {
      const q = filters.search.trim().toLowerCase();
      filtered = filtered.filter(
        (a) =>
          a.name.toLowerCase().includes(q) ||
          a.owner_name.toLowerCase().includes(q) ||
          a.team_name.toLowerCase().includes(q) ||
          a.provider.toLowerCase().includes(q) ||
          a.model_name.toLowerCase().includes(q) ||
          a.id.toLowerCase().includes(q),
      );
    }

    const tierOrder: Record<ComputeAccountTier, number> = {
      DEV_DEFAULT: 0,
      TEAM_SHARED: 1,
      DEDICATED: 2,
    };
    filtered.sort((a, b) => {
      if (a.is_default !== b.is_default) return a.is_default ? -1 : 1;
      if (tierOrder[a.account_tier] !== tierOrder[b.account_tier]) {
        return tierOrder[a.account_tier] - tierOrder[b.account_tier];
      }
      return b.created_at.localeCompare(a.created_at);
    });

    return {
      accounts: filtered.map((a) => this.toPublicComputeAccount(a, activeSlotMap, boundRepoMap)),
      summary,
      resolution_policy: [
        '1. 优先使用仓库显式绑定的独立/指定算力账号 (REPO_BOUND)',
        '2. 未绑定或绑定账号配额耗尽/停用时，按仓库所属子系统自动匹配对应团队共享资源池 (TEAM_POOL)',
        '3. 新接入或联调阶段无团队共享池匹配时，自动回退至全局默认研发调试账号 (GLOBAL_DEFAULT)',
      ],
    };
  }

  createComputeAccount(payload: {
    name: string;
    account_tier: ComputeAccountTier;
    provider?: string;
    model_name?: string;
    api_base_url?: string;
    owner_name: string;
    team_name?: string;
    raw_api_key?: string;
    max_concurrency?: number;
    daily_quota_limit?: number;
    is_default?: boolean;
    note?: string;
    ssh_host?: string;
    ssh_port?: number;
    ssh_username?: string;
    raw_ssh_password?: string;
    agent_cli?: AgentCliType;
    secguard_bin?: string;
    ssh_work_dir?: string;
  }): ComputeAccount {
    const name = payload.name.trim();
    const provider = (payload.provider || 'DeepSeek').trim();
    const modelName = (payload.model_name || 'DeepSeek-Flash').trim();
    const apiBaseUrl = (payload.api_base_url || 'https://llm-gateway.internal.corp/v1').trim();
    const ownerName = payload.owner_name.trim();
    const rawKey = (payload.raw_api_key || '').trim();

    if (!name || !provider || !modelName || !ownerName) {
      throw new Error('请填写算力账号名称、模型厂商、模型名称与归属人。');
    }

    const urlCheck = validateExternalWebhookUrl(apiBaseUrl);
    if (!urlCheck.valid) {
      throw new Error(`API Base URL 校验失败: ${urlCheck.reason}`);
    }

    let sshHost = (payload.ssh_host || '').trim();
    if (sshHost) {
      const hCheck = validateSshHost(sshHost);
      if (!hCheck.valid) throw new Error(hCheck.reason);
      sshHost = hCheck.value;
    }
    const pCheck = validateSshPort(payload.ssh_port ?? 22);
    if (!pCheck.valid) throw new Error(pCheck.reason);

    const uCheck = validateSshUsername(payload.ssh_username || 'secguard');
    if (!uCheck.valid) throw new Error(uCheck.reason);

    const binCheck = validateSecguardCommand(payload.secguard_bin || '/secguard-clang/secguard', 'Agent Slash 扫描指令');
    if (!binCheck.valid) throw new Error(binCheck.reason);

    const workDirCheck = validatePosixPath(payload.ssh_work_dir || '/tmp/secguard-runs', '远程工作目录');
    if (!workDirCheck.valid) throw new Error(workDirCheck.reason);

    const rawSshPassword = (payload.raw_ssh_password || '').trim();
    const agentCli: AgentCliType = payload.agent_cli || 'codeagent';

    if (payload.is_default) {
      for (const acc of this.state.compute_accounts) {
        acc.is_default = false;
      }
    }

    const nowIso = new Date().toISOString();
    const record: ComputeAccountRecord = {
      id: `cmp-${crypto.randomUUID().slice(0, 8)}`,
      name,
      account_tier: payload.account_tier,
      provider,
      model_name: modelName,
      api_base_url: apiBaseUrl,
      owner_name: ownerName,
      team_name: (payload.team_name || '').trim(),
      masked_api_key: rawKey ? maskSecret(rawKey) : 'Agent 托管免密',
      encrypted_secret: rawKey ? encryptSecret(rawKey) : '',
      max_concurrency: Math.min(Math.max(Number(payload.max_concurrency ?? 2), 1), 20),
      daily_quota_limit: Math.min(Math.max(Number(payload.daily_quota_limit ?? 150), 1), 10000),
      used_today: 0,
      status: 'ACTIVE',
      is_default: Boolean(payload.is_default),
      note: (payload.note || '').trim(),
      ssh_host: sshHost,
      ssh_port: pCheck.value,
      ssh_username: uCheck.value,
      masked_ssh_password: rawSshPassword ? maskSecret(rawSshPassword) : '',
      encrypted_ssh_password: rawSshPassword ? encryptSecret(rawSshPassword) : '',
      agent_cli: agentCli,
      secguard_bin: binCheck.value,
      ssh_work_dir: workDirCheck.value,
      ssh_verified_at: null,
      ssh_probe_summary: null,
      last_used_at: null,
      created_at: nowIso,
    };

    this.state.compute_accounts.unshift(record);
    this.save();
    return this.toPublicComputeAccount(record, new Map(), new Map());
  }

  updateComputeAccount(
    id: string,
    patch: {
      name?: string;
      account_tier?: ComputeAccountTier;
      provider?: string;
      model_name?: string;
      api_base_url?: string;
      owner_name?: string;
      team_name?: string;
      raw_api_key?: string;
      max_concurrency?: number;
      daily_quota_limit?: number;
      status?: ComputeAccountStatus;
      is_default?: boolean;
      note?: string;
      ssh_host?: string;
      ssh_port?: number;
      ssh_username?: string;
      raw_ssh_password?: string;
      agent_cli?: AgentCliType;
      secguard_bin?: string;
      ssh_work_dir?: string;
    },
  ): { account: ComputeAccount; before_snapshot: Record<string, unknown> } {
    const acc = this.state.compute_accounts.find((a) => a.id === id);
    if (!acc) throw new Error('算力账号不存在。');

    const before_snapshot = {
      name: acc.name,
      account_tier: acc.account_tier,
      status: acc.status,
      max_concurrency: acc.max_concurrency,
      daily_quota_limit: acc.daily_quota_limit,
      is_default: acc.is_default,
      ssh_host: acc.ssh_host || '',
      agent_cli: acc.agent_cli || 'codeagent',
    };

    if (typeof patch.api_base_url === 'string' && patch.api_base_url.trim()) {
      const urlCheck = validateExternalWebhookUrl(patch.api_base_url.trim());
      if (!urlCheck.valid) {
        throw new Error(`API Base URL 校验失败: ${urlCheck.reason}`);
      }
      acc.api_base_url = patch.api_base_url.trim();
    }

    if (typeof patch.name === 'string' && patch.name.trim()) acc.name = patch.name.trim();
    if (patch.account_tier) acc.account_tier = patch.account_tier;
    if (typeof patch.provider === 'string' && patch.provider.trim()) acc.provider = patch.provider.trim();
    if (typeof patch.model_name === 'string' && patch.model_name.trim()) {
      acc.model_name = patch.model_name.trim();
    }
    if (typeof patch.owner_name === 'string' && patch.owner_name.trim()) {
      acc.owner_name = patch.owner_name.trim();
    }
    if (typeof patch.team_name === 'string') acc.team_name = patch.team_name.trim();
    if (typeof patch.note === 'string') acc.note = patch.note.trim();

    if (typeof patch.ssh_host === 'string') {
      const trimmedHost = patch.ssh_host.trim();
      if (!trimmedHost) {
        acc.ssh_host = '';
        acc.ssh_verified_at = null;
        acc.ssh_probe_summary = null;
      } else {
        const hCheck = validateSshHost(trimmedHost);
        if (!hCheck.valid) throw new Error(hCheck.reason);
        if (acc.ssh_host !== hCheck.value) {
          acc.ssh_verified_at = null;
          acc.ssh_probe_summary = null;
        }
        acc.ssh_host = hCheck.value;
      }
    }
    if (patch.ssh_port !== undefined) {
      const pCheck = validateSshPort(patch.ssh_port);
      if (!pCheck.valid) throw new Error(pCheck.reason);
      acc.ssh_port = pCheck.value;
    }
    if (typeof patch.ssh_username === 'string' && patch.ssh_username.trim()) {
      const uCheck = validateSshUsername(patch.ssh_username);
      if (!uCheck.valid) throw new Error(uCheck.reason);
      acc.ssh_username = uCheck.value;
    }
    if (typeof patch.raw_ssh_password === 'string' && patch.raw_ssh_password.trim()) {
      const rawPwd = patch.raw_ssh_password.trim();
      acc.masked_ssh_password = maskSecret(rawPwd);
      acc.encrypted_ssh_password = encryptSecret(rawPwd);
      acc.ssh_verified_at = null;
    }
    if (patch.agent_cli) {
      acc.agent_cli = patch.agent_cli;
    }
    if (typeof patch.secguard_bin === 'string' && patch.secguard_bin.trim()) {
      const bCheck = validateSecguardCommand(patch.secguard_bin, 'Agent Slash 扫描指令');
      if (!bCheck.valid) throw new Error(bCheck.reason);
      acc.secguard_bin = bCheck.value;
    }
    if (typeof patch.ssh_work_dir === 'string' && patch.ssh_work_dir.trim()) {
      const wCheck = validatePosixPath(patch.ssh_work_dir, '远程工作目录');
      if (!wCheck.valid) throw new Error(wCheck.reason);
      acc.ssh_work_dir = wCheck.value;
    }

    if (typeof patch.raw_api_key === 'string' && patch.raw_api_key.trim()) {
      const raw = patch.raw_api_key.trim();
      acc.masked_api_key = maskSecret(raw);
      acc.encrypted_secret = encryptSecret(raw);
    }

    if (typeof patch.max_concurrency === 'number') {
      acc.max_concurrency = Math.min(Math.max(patch.max_concurrency, 1), 20);
    }
    if (typeof patch.daily_quota_limit === 'number') {
      acc.daily_quota_limit = Math.min(Math.max(patch.daily_quota_limit, 1), 10000);
      if (acc.status === 'QUOTA_EXHAUSTED' && acc.used_today < acc.daily_quota_limit) {
        acc.status = 'ACTIVE';
      }
    }
    if (patch.status) {
      acc.status = patch.status;
    }

    if (patch.is_default === true) {
      if (acc.status === 'DISABLED') {
        throw new Error('已停用的算力账号不能设为全局默认账号，请先恢复启用。');
      }
      for (const item of this.state.compute_accounts) {
        item.is_default = item.id === acc.id;
      }
    } else if (patch.is_default === false) {
      acc.is_default = false;
    }

    if (acc.status !== 'ACTIVE') {
      const boundCount = this.state.repo_branches.filter(
        (r) => r.compute_account_id === acc.id,
      ).length;
      if (boundCount > 0) {
        this.emitAlertNotification({
          category: 'CREDENTIAL_ALERT',
          severity: 'MEDIUM',
          title: `算力账号已变为 ${acc.status}：${acc.name}`,
          message: `该账号当前直绑 ${boundCount} 个仓库分支；扫描调度期间将自动按团队共享池或全局默认账号兜底`,
          source_type: 'COMPUTE_ACCOUNT',
          source_id: acc.id,
          target_route: 'compute-pool',
          dedup_key: `compute-status:${acc.id}:${acc.status}`,
        });
      }
    }

    this.save();
    const listRes = this.listComputeAccounts();
    const updated = listRes.accounts.find((a) => a.id === acc.id)!;
    return { account: updated, before_snapshot };
  }

  setDefaultComputeAccount(id: string): ComputeAccount {
    const target = this.state.compute_accounts.find((a) => a.id === id);
    if (!target) throw new Error('算力账号不存在。');
    if (target.status === 'DISABLED') {
      throw new Error('已停用的算力账号不能设为全局默认账号，请先启用。');
    }
    for (const acc of this.state.compute_accounts) {
      acc.is_default = acc.id === id;
    }
    this.save();
    return this.listComputeAccounts().accounts.find((a) => a.id === id)!;
  }

  resetComputeAccountQuota(id: string): ComputeAccount {
    const target = this.state.compute_accounts.find((a) => a.id === id);
    if (!target) throw new Error('算力账号不存在。');
    target.used_today = 0;
    if (target.status === 'QUOTA_EXHAUSTED') {
      target.status = 'ACTIVE';
    }
    this.save();
    return this.listComputeAccounts().accounts.find((a) => a.id === id)!;
  }

  deleteComputeAccount(id: string): { deleted: boolean; cleared_repo_count: number; name: string } {
    const idx = this.state.compute_accounts.findIndex((a) => a.id === id);
    if (idx === -1) throw new Error('算力账号不存在。');
    const target = this.state.compute_accounts[idx];
    if (target.is_default) {
      throw new Error('当前为全局默认兜底账号，请先将其他可用账号设为默认后再删除。');
    }
    this.state.compute_accounts.splice(idx, 1);
    let clearedRepoCount = 0;
    for (const rb of this.state.repo_branches) {
      if (rb.compute_account_id === id) {
        rb.compute_account_id = null;
        clearedRepoCount += 1;
      }
    }
    this.save();
    return { deleted: true, cleared_repo_count: clearedRepoCount, name: target.name };
  }

  batchAssignComputeAccounts(params: {
    mode: 'USE_GLOBAL_DEFAULT' | 'USE_TEAM_POOL' | 'AUTO_DEDICATED_1V1' | 'BIND_SPECIFIC';
    scope: 'ALL' | 'VERSION' | 'REPO_IDS';
    version_code?: string;
    repo_branch_ids?: string[];
    compute_account_id?: string;
  }) {
    let targets: RepoBranch[] = [];
    if (params.scope === 'ALL') {
      targets = [...this.state.repo_branches];
    } else if (params.scope === 'VERSION') {
      const ver = (params.version_code || '').trim();
      if (!ver) throw new Error('按版本批量分配时必须指定 version_code。');
      targets = this.state.repo_branches.filter((r) => r.version_code === ver);
    } else {
      const idSet = new Set(params.repo_branch_ids || []);
      targets = this.state.repo_branches.filter((r) => idSet.has(r.id));
    }

    if (targets.length === 0) {
      throw new Error('当前筛选范围内没有可分配的仓库分支资产。');
    }

    const activeAccounts = this.state.compute_accounts.filter((a) => a.status === 'ACTIVE');
    const defaultAcc =
      activeAccounts.find((a) => a.is_default) ||
      activeAccounts.find((a) => a.account_tier === 'DEV_DEFAULT');
    const dedicatedAccounts = activeAccounts.filter((a) => a.account_tier === 'DEDICATED');

    if (params.mode === 'USE_GLOBAL_DEFAULT' && !defaultAcc) {
      throw new Error('当前没有可用的全局默认调试账号，请先启用或设置默认账号。');
    }
    if (params.mode === 'AUTO_DEDICATED_1V1' && dedicatedAccounts.length === 0) {
      throw new Error('算力池中没有处于 ACTIVE 状态的员工独立账号 (DEDICATED)。');
    }
    if (params.mode === 'BIND_SPECIFIC') {
      const specific = activeAccounts.find((a) => a.id === params.compute_account_id);
      if (!specific) {
        throw new Error('指定的算力账号不存在或当前未处于可用 (ACTIVE) 状态。');
      }
    }

    const repoDedicatedMap = new Map<string, string>();
    const assignments: Array<{
      repo_branch_id: string;
      repo_name: string;
      branch: string;
      version_code: string;
      compute_account_id: string | null;
      effective_account_name: string | null;
      resolve_mode: string;
    }> = [];

    let rrIdx = 0;
    for (const rb of targets) {
      if (params.mode === 'USE_GLOBAL_DEFAULT') {
        rb.compute_account_id = defaultAcc!.id;
      } else if (params.mode === 'USE_TEAM_POOL') {
        rb.compute_account_id = null;
      } else if (params.mode === 'BIND_SPECIFIC') {
        rb.compute_account_id = params.compute_account_id!;
      } else {
        // AUTO_DEDICATED_1V1: keep consistent dedicated account per repo_name across branches
        let chosenId = repoDedicatedMap.get(rb.repo_name);
        if (!chosenId) {
          const ownerShort = rb.dev_owner.split(' ')[0];
          const ownerMatches = dedicatedAccounts.filter(
            (a) => a.owner_name.includes(ownerShort) || a.name.includes(rb.repo_name),
          );
          const candidatePool = ownerMatches.length > 0 ? ownerMatches : dedicatedAccounts;
          chosenId = candidatePool[rrIdx % candidatePool.length].id;
          repoDedicatedMap.set(rb.repo_name, chosenId);
          rrIdx += 1;
        }
        rb.compute_account_id = chosenId;
      }

      const resolved = this.resolveComputeAccountForRepo(rb);
      assignments.push({
        repo_branch_id: rb.id,
        repo_name: rb.repo_name,
        branch: rb.branch,
        version_code: rb.version_code,
        compute_account_id: rb.compute_account_id ?? null,
        effective_account_name: resolved.account?.name || null,
        resolve_mode: resolved.resolve_mode,
      });
    }

    this.save();
    return {
      mode: params.mode,
      updated_count: targets.length,
      assignments: assignments.slice(0, 100),
    };
  }

  // --- Fixed Container Runner Pool & Compute-Aware Fair Dispatch ---

  private reconcileContainerWorkers(nowMs = Date.now()): boolean {
    const workers = this.state.container_workers || [];
    const runningTasks = this.state.scan_tasks.filter(
      (t) => !t.is_batch_parent && t.status === 'RUNNING' && t.assigned_worker_id,
    );
    const activeIdsByWorker = new Map<string, string[]>();
    for (const rt of runningTasks) {
      const wid = rt.assigned_worker_id as string;
      const list = activeIdsByWorker.get(wid) || [];
      list.push(rt.id);
      activeIdsByWorker.set(wid, list);
    }

    let changed = false;
    for (const w of workers) {
      const activeIds = activeIdsByWorker.get(w.id) || [];
      if (
        w.active_task_count !== activeIds.length ||
        w.current_task_ids.join(',') !== activeIds.join(',')
      ) {
        w.current_task_ids = activeIds;
        w.active_task_count = activeIds.length;
        changed = true;
      }

      let nextStatus = w.status;
      if (!w.enabled) {
        nextStatus = 'DISABLED';
      } else if (w.dispatch_mode === 'DOCKER_EXEC') {
        const allowDockerExec = process.env.SECGUARD_ALLOW_DOCKER_EXEC === 'true';
        if (!allowDockerExec) {
          nextStatus = 'OFFLINE';
        } else {
          nextStatus = activeIds.length >= w.max_concurrency ? 'BUSY' : 'ONLINE';
        }
      } else {
        const lastHbMs = w.last_heartbeat_at ? Date.parse(w.last_heartbeat_at) : 0;
        const alive = lastHbMs > 0 && nowMs - lastHbMs < 90_000;
        if (!alive) {
          nextStatus = 'OFFLINE';
        } else {
          nextStatus = activeIds.length >= w.max_concurrency ? 'BUSY' : 'ONLINE';
        }
      }
      if (w.status !== nextStatus) {
        w.status = nextStatus;
        changed = true;
      }
    }
    return changed;
  }

  listContainerWorkers(): ContainerWorker[] {
    if (this.reconcileContainerWorkers(Date.now())) {
      this.save();
    }
    return (this.state.container_workers || []).map((w) => ({
      ...w,
      current_task_ids: [...w.current_task_ids],
      labels: [...w.labels],
      capabilities: { ...w.capabilities },
    }));
  }

  createContainerWorker(payload: {
    id?: string;
    name: string;
    container_name: string;
    host_label?: string;
    dispatch_mode?: ContainerWorkerDispatchMode;
    agent_cli?: AgentCliType;
    secguard_bin?: string;
    workspace_root?: string;
    max_concurrency?: number;
    enabled?: boolean;
    labels?: string[];
  }): ContainerWorker {
    const containerName = payload.container_name.trim();
    if (!containerName || !/^[a-zA-Z0-9][a-zA-Z0-9._-]{1,127}$/.test(containerName)) {
      throw new Error('容器名称格式无效（仅支持字母、数字、点、下划线与中划线）。');
    }
    const id =
      payload.id?.trim() ||
      `cw-${containerName.toLowerCase().replace(/[^a-z0-9_-]/g, '-')}`.slice(0, 48);
    if (this.state.container_workers.some((w) => w.id === id)) {
      throw new Error(`容器节点标识 ${id} 已存在。`);
    }
    const nowIso = new Date().toISOString();
    const worker: ContainerWorker = {
      id,
      name: payload.name.trim() || containerName,
      container_name: containerName,
      host_label: (payload.host_label || 'local-docker').trim(),
      dispatch_mode: payload.dispatch_mode === 'DOCKER_EXEC' ? 'DOCKER_EXEC' : 'PULL_WORKER',
      agent_cli:
        payload.agent_cli === 'claude' || payload.agent_cli === 'secguard-only'
          ? payload.agent_cli
          : 'opencode',
      secguard_bin: (payload.secguard_bin || '/secguard-clang/secguard').trim(),
      workspace_root: (payload.workspace_root || '/tmp/secguard-work').trim(),
      max_concurrency: Math.min(Math.max(Number(payload.max_concurrency ?? 1), 1), 8),
      active_task_count: 0,
      current_task_ids: [],
      status: 'OFFLINE',
      enabled: payload.enabled !== false,
      labels: Array.isArray(payload.labels) ? payload.labels.filter(Boolean) : ['c-cpp', 'sgre'],
      capabilities: {},
      last_heartbeat_at: null,
      last_probe_at: null,
      last_error: null,
      created_at: nowIso,
      updated_at: nowIso,
    };
    this.state.container_workers.unshift(worker);
    this.reconcileContainerWorkers(Date.now());
    this.save();
    return worker;
  }

  updateContainerWorker(
    id: string,
    patch: {
      name?: string;
      container_name?: string;
      host_label?: string;
      dispatch_mode?: ContainerWorkerDispatchMode;
      agent_cli?: AgentCliType;
      secguard_bin?: string;
      workspace_root?: string;
      max_concurrency?: number;
      enabled?: boolean;
      labels?: string[];
    },
  ): ContainerWorker {
    const worker = this.state.container_workers.find((w) => w.id === id);
    if (!worker) throw new Error('固定容器节点不存在。');
    if (typeof patch.name === 'string' && patch.name.trim()) worker.name = patch.name.trim();
    if (typeof patch.container_name === 'string' && patch.container_name.trim()) {
      const cname = patch.container_name.trim();
      if (!/^[a-zA-Z0-9][a-zA-Z0-9._-]{1,127}$/.test(cname)) {
        throw new Error('容器名称格式无效。');
      }
      worker.container_name = cname;
    }
    if (typeof patch.host_label === 'string') worker.host_label = patch.host_label.trim();
    if (patch.dispatch_mode === 'PULL_WORKER' || patch.dispatch_mode === 'DOCKER_EXEC') {
      worker.dispatch_mode = patch.dispatch_mode;
    }
    if (
      patch.agent_cli === 'opencode' ||
      patch.agent_cli === 'claude' ||
      patch.agent_cli === 'secguard-only'
    ) {
      worker.agent_cli = patch.agent_cli;
    }
    if (typeof patch.secguard_bin === 'string' && patch.secguard_bin.trim()) {
      worker.secguard_bin = patch.secguard_bin.trim();
    }
    if (typeof patch.workspace_root === 'string' && patch.workspace_root.trim()) {
      worker.workspace_root = patch.workspace_root.trim();
    }
    if (typeof patch.max_concurrency === 'number') {
      worker.max_concurrency = Math.min(Math.max(patch.max_concurrency, 1), 8);
    }
    if (typeof patch.enabled === 'boolean') worker.enabled = patch.enabled;
    if (Array.isArray(patch.labels)) worker.labels = patch.labels.filter(Boolean);
    worker.updated_at = new Date().toISOString();
    this.reconcileContainerWorkers(Date.now());
    this.save();
    return worker;
  }

  deleteContainerWorker(id: string): ContainerWorker {
    const idx = this.state.container_workers.findIndex((w) => w.id === id);
    if (idx === -1) throw new Error('固定容器节点不存在。');
    const [removed] = this.state.container_workers.splice(idx, 1);
    this.save();
    return removed;
  }

  upsertContainerWorkerFromHeartbeat(payload: {
    worker_id: string;
    container_name?: string;
    host_label?: string;
    agent_cli?: AgentCliType;
    secguard_bin?: string;
    workspace_root?: string;
    max_concurrency?: number;
    capabilities?: ContainerWorkerCapabilities;
    labels?: string[];
    last_error?: string | null;
  }): ContainerWorker {
    const nowMs = Date.now();
    const nowIso = new Date(nowMs).toISOString();
    const workerId = payload.worker_id.trim();
    let worker = this.state.container_workers.find((w) => w.id === workerId);
    if (!worker) {
      worker = {
        id: workerId,
        name: payload.container_name?.trim() || workerId,
        container_name: payload.container_name?.trim() || workerId,
        host_label: payload.host_label?.trim() || 'docker-container',
        dispatch_mode: 'PULL_WORKER',
        agent_cli:
          payload.agent_cli === 'claude' || payload.agent_cli === 'secguard-only'
            ? payload.agent_cli
            : 'opencode',
        secguard_bin: payload.secguard_bin?.trim() || '/secguard-clang/secguard',
        workspace_root: payload.workspace_root?.trim() || '/tmp/secguard-work',
        max_concurrency: Math.min(Math.max(Number(payload.max_concurrency ?? 1), 1), 8),
        active_task_count: 0,
        current_task_ids: [],
        status: 'ONLINE',
        enabled: true,
        labels: Array.isArray(payload.labels) ? payload.labels : ['c-cpp', 'sgre'],
        capabilities: payload.capabilities || {},
        last_heartbeat_at: nowIso,
        last_probe_at: nowIso,
        last_error: payload.last_error ?? null,
        created_at: nowIso,
        updated_at: nowIso,
      };
      this.state.container_workers.unshift(worker);
    } else {
      if (payload.container_name?.trim()) worker.container_name = payload.container_name.trim();
      if (payload.host_label?.trim()) worker.host_label = payload.host_label.trim();
      if (
        payload.agent_cli === 'opencode' ||
        payload.agent_cli === 'claude' ||
        payload.agent_cli === 'secguard-only'
      ) {
        worker.agent_cli = payload.agent_cli;
      }
      if (payload.secguard_bin?.trim()) worker.secguard_bin = payload.secguard_bin.trim();
      if (payload.workspace_root?.trim()) worker.workspace_root = payload.workspace_root.trim();
      if (typeof payload.max_concurrency === 'number') {
        worker.max_concurrency = Math.min(Math.max(payload.max_concurrency, 1), 8);
      }
      if (payload.capabilities) {
        worker.capabilities = { ...worker.capabilities, ...payload.capabilities };
        worker.last_probe_at = nowIso;
      }
      if (Array.isArray(payload.labels) && payload.labels.length > 0) {
        worker.labels = payload.labels;
      }
      if (payload.last_error !== undefined) {
        worker.last_error = payload.last_error;
      }
      worker.last_heartbeat_at = nowIso;
      worker.updated_at = nowIso;
    }
    this.reconcileContainerWorkers(nowMs);
    this.save();
    return worker;
  }

  recordContainerWorkerProbe(
    id: string,
    capabilities: ContainerWorkerCapabilities,
    errorMessage: string | null,
  ): ContainerWorker {
    const worker = this.state.container_workers.find((w) => w.id === id);
    if (!worker) throw new Error('固定容器节点不存在。');
    const nowIso = new Date().toISOString();
    worker.capabilities = { ...worker.capabilities, ...capabilities };
    worker.last_probe_at = nowIso;
    worker.last_error = errorMessage;
    worker.updated_at = nowIso;
    if (!errorMessage && worker.dispatch_mode === 'DOCKER_EXEC' && worker.enabled) {
      worker.last_heartbeat_at = nowIso;
    }
    this.reconcileContainerWorkers(Date.now());
    this.save();
    return worker;
  }

  buildSkillPolicySnapshot(): {
    disabled_skills: string[];
    shadow_skills: string[];
    sgre_exempt_macros: string[];
    skill_thresholds: Record<string, number>;
  } {
    const configs = Object.values(this.state.skill_configs || {});
    const disabled: string[] = [];
    const shadow: string[] = [];
    const exemptMacros = new Set<string>();
    const thresholds: Record<string, number> = {};

    for (const cfg of configs) {
      if (cfg.mode === 'DISABLED') {
        disabled.push(cfg.skill_id);
      } else if (cfg.mode === 'SHADOW') {
        shadow.push(cfg.skill_id);
      }
      thresholds[cfg.skill_id] = cfg.confidence_threshold;
      for (const mac of cfg.treesitter_exempt_macros || []) {
        if (mac && mac.trim()) exemptMacros.add(mac.trim());
      }
    }

    return {
      disabled_skills: disabled,
      shadow_skills: shadow,
      sgre_exempt_macros: Array.from(exemptMacros),
      skill_thresholds: thresholds,
    };
  }

  claimNextTaskForWorker(
    workerId: string,
    workerMeta?: {
      container_name?: string;
      agent_cli?: AgentCliType;
      max_concurrency?: number;
      capabilities?: ContainerWorkerCapabilities;
    },
  ): {
    claimed: boolean;
    reason?: string;
    task: ScanTask | null;
    git_credential?: {
      token_id: string;
      token_name: string;
      username: string;
      secret: string;
    } | null;
    compute_credential?: {
      compute_account_id: string;
      account_name: string;
      account_tier: ComputeAccountTier;
      resolve_mode: ComputeResolveMode;
      provider: string;
      model_name: string;
      api_base_url: string;
      api_key: string;
      remaining_daily_quota: number;
    } | null;
    skill_policy?: {
      disabled_skills: string[];
      shadow_skills: string[];
      sgre_exempt_macros: string[];
      skill_thresholds: Record<string, number>;
    };
    execution_plan?: {
      agent_cli: AgentCliType;
      secguard_bin: string;
      workspace_root: string;
      skip_if_unchanged: boolean;
      heartbeat_interval_seconds: number;
    };
  } {
    const nowMs = Date.now();
    const nowIso = new Date(nowMs).toISOString();

    const worker = this.upsertContainerWorkerFromHeartbeat({
      worker_id: workerId,
      container_name: workerMeta?.container_name,
      agent_cli: workerMeta?.agent_cli,
      max_concurrency: workerMeta?.max_concurrency,
      capabilities: workerMeta?.capabilities,
    });

    if (!worker.enabled) {
      return { claimed: false, reason: 'WORKER_DISABLED', task: null };
    }
    if (worker.active_task_count >= worker.max_concurrency) {
      return { claimed: false, reason: 'WORKER_AT_CAPACITY', task: null };
    }

    const leafTasks = this.state.scan_tasks.filter((t) => !t.is_batch_parent);
    const runningLeaves = leafTasks.filter((t) => t.status === 'RUNNING');
    if (runningLeaves.length >= MAX_CONCURRENT_AGENT_TASKS) {
      return { claimed: false, reason: 'GLOBAL_CONCURRENCY_FULL', task: null };
    }

    const runningRepoSet = new Set(
      runningLeaves.filter((t) => t.repo_branch_id).map((t) => t.repo_branch_id as string),
    );
    const runningByParent = new Map<string, number>();
    const runningByComputeAccount = new Map<string, number>();
    for (const rt of runningLeaves) {
      if (rt.parent_task_id) {
        runningByParent.set(rt.parent_task_id, (runningByParent.get(rt.parent_task_id) || 0) + 1);
      }
      if (rt.compute_account_id) {
        runningByComputeAccount.set(
          rt.compute_account_id,
          (runningByComputeAccount.get(rt.compute_account_id) || 0) + 1,
        );
      }
    }

    const parentMap = new Map(
      this.state.scan_tasks.filter((t) => t.is_batch_parent).map((p) => [p.id, p]),
    );
    const repoMap = new Map(this.state.repo_branches.map((r) => [r.id, r]));

    // Candidates: QUEUED/PENDING tasks + any legacy unclaimed RUNNING tasks
    const candidates = leafTasks.filter(
      (t) =>
        t.status === 'QUEUED' ||
        t.status === 'PENDING' ||
        (t.status === 'RUNNING' && !t.assigned_worker_id && !t.status_message.startsWith('Worker [')),
    );

    const scoredCandidates: Array<{
      task: ScanTask;
      rb?: RepoBranch;
      resolvedCompute: { account: ComputeAccountRecord | null; resolve_mode: ComputeResolveMode };
      score: number;
    }> = [];

    for (const candidate of candidates) {
      const rb = candidate.repo_branch_id ? repoMap.get(candidate.repo_branch_id) : undefined;

      // Never run 2 tasks on the same repo branch concurrently
      if (
        candidate.status !== 'RUNNING' &&
        candidate.repo_branch_id &&
        runningRepoSet.has(candidate.repo_branch_id)
      ) {
        continue;
      }

      // Enforce batch concurrency limit
      if (candidate.status !== 'RUNNING' && candidate.parent_task_id) {
        const parent = parentMap.get(candidate.parent_task_id);
        const batchCap = Math.min(
          Math.max(parent?.concurrency_limit ?? MAX_CONCURRENT_AGENT_TASKS, 1),
          MAX_CONCURRENT_AGENT_TASKS,
        );
        if ((runningByParent.get(candidate.parent_task_id) || 0) >= batchCap) {
          continue;
        }
      }

      // Compute-Aware Eligibility Filter: skip tasks whose resolved compute account is saturated or unavailable
      // so they do NOT head-of-line block tasks belonging to other compute accounts/teams!
      const resolvedCompute = rb
        ? this.resolveComputeAccountForRepo(rb, false)
        : { account: null, resolve_mode: 'UNCONFIGURED' as ComputeResolveMode };

      const acc = resolvedCompute.account;
      const activeOnAccount = acc ? runningByComputeAccount.get(acc.id) || 0 : 0;
      if (acc && activeOnAccount >= Math.max(1, acc.max_concurrency)) {
        continue;
      }

      // Fair Priority Score = modeBoost + agingBonus - accountLoadPenalty - retryPenalty
      const modeBoost =
        candidate.execution_mode === 'MANUAL'
          ? 40
          : candidate.execution_mode === 'BATCH'
            ? 20
            : 10;
      const waitMinutes = Math.max(0, (nowMs - Date.parse(candidate.created_at)) / 60_000);
      const agingBonus = Math.min(120, waitMinutes * 2);
      const accountLoadPenalty = activeOnAccount * 15;
      const retryPenalty = (candidate.retry_count || 0) * 5;
      const score = modeBoost + agingBonus - accountLoadPenalty - retryPenalty;

      scoredCandidates.push({ task: candidate, rb, resolvedCompute, score });
    }

    if (scoredCandidates.length === 0) {
      return { claimed: false, reason: 'NO_ELIGIBLE_TASKS', task: null };
    }

    scoredCandidates.sort((a, b) => {
      if (b.score !== a.score) return b.score - a.score;
      return a.task.created_at.localeCompare(b.task.created_at);
    });

    const chosen = scoredCandidates[0];
    const task = chosen.task;
    const rb = chosen.rb;

    const timeoutMins = task.timeout_minutes ?? 30;
    task.status = 'RUNNING';
    task.started_at = task.started_at || nowIso;
    task.timeout_at = new Date(nowMs + timeoutMins * 60_000).toISOString();
    task.last_heartbeat_at = nowIso;
    task.assigned_worker_id = worker.id;
    task.assigned_container = worker.container_name;
    task.status_message = `容器节点 [${worker.container_name}] (${worker.agent_cli}) 已领取任务，正在执行 secguard-clang 扫描`;

    let gitCredential: {
      token_id: string;
      token_name: string;
      username: string;
      secret: string;
    } | null = null;
    if (task.token_id) {
      const tok = this.state.git_tokens.find((t) => t.id === task.token_id);
      if (tok) {
        tok.last_used_at = nowIso;
        gitCredential = {
          token_id: tok.id,
          token_name: tok.name,
          username: tok.username,
          secret: decryptSecret(tok.encrypted_secret),
        };
      }
    }

    let computeCredential: {
      compute_account_id: string;
      account_name: string;
      account_tier: ComputeAccountTier;
      resolve_mode: ComputeResolveMode;
      provider: string;
      model_name: string;
      api_base_url: string;
      api_key: string;
      remaining_daily_quota: number;
    } | null = null;

    if (rb) {
      const resolved = this.resolveComputeAccountForRepo(rb, true);
      if (resolved.account) {
        const acc = resolved.account;
        acc.used_today += 1;
        acc.last_used_at = nowIso;
        if (acc.used_today >= acc.daily_quota_limit) {
          acc.status = 'QUOTA_EXHAUSTED';
          this.emitAlertNotification({
            category: 'CREDENTIAL_ALERT',
            severity: 'HIGH',
            title: `算力账号今日配额已耗尽：${acc.name}`,
            message: `账号 ${acc.owner_name} (${acc.model_name}) 今日已使用 ${acc.used_today}/${acc.daily_quota_limit} 次，后续仓库扫描将自动降级至团队共享池或全局默认账号`,
            source_type: 'COMPUTE_ACCOUNT',
            source_id: acc.id,
            target_route: 'compute-pool',
            dedup_key: `compute-exhausted:${acc.id}`,
          });
        }
        task.compute_account_id = acc.id;
        task.compute_account_name = acc.name;
        task.compute_resolve_mode = resolved.resolve_mode;
        computeCredential = {
          compute_account_id: acc.id,
          account_name: acc.name,
          account_tier: acc.account_tier,
          resolve_mode: resolved.resolve_mode,
          provider: acc.provider,
          model_name: acc.model_name,
          api_base_url: acc.api_base_url,
          api_key: acc.encrypted_secret ? decryptSecret(acc.encrypted_secret) : '',
          remaining_daily_quota: Math.max(0, acc.daily_quota_limit - acc.used_today),
        };
      }
    }

    this.reconcileContainerWorkers(nowMs);
    this.rebalanceTaskQueue();
    this.save();

    return {
      claimed: true,
      task,
      git_credential: gitCredential,
      compute_credential: computeCredential,
      skill_policy: this.buildSkillPolicySnapshot(),
      execution_plan: {
        agent_cli: worker.agent_cli,
        secguard_bin: worker.secguard_bin,
        workspace_root: worker.workspace_root,
        skip_if_unchanged: true,
        heartbeat_interval_seconds: 20,
      },
    };
  }

  // --- Enterprise Employee Access Control & Dynamic Repo-Owner RBAC ---

  listPlatformMembers(): PlatformMember[] {
    const members = this.state.platform_members || [];
    return members.map((m) => {
      const owned = this.state.repo_branches.filter(
        (rb) => matchesOwnerIdentity(m, rb.dev_owner) || matchesOwnerIdentity(m, rb.security_owner),
      );
      const uniqueRepoNames = Array.from(new Set(owned.map((r) => r.repo_name)));
      return {
        ...m,
        owned_repo_ids: owned.map((r) => r.id),
        owned_repo_names: uniqueRepoNames,
      };
    });
  }

  createPlatformMember(payload: {
    username: string;
    display_name: string;
    email?: string;
    department?: string;
    emp_no?: string;
    role: PlatformRole;
    auth_source?: AuthSource;
    enabled?: boolean;
    note?: string;
  }): PlatformMember {
    const username = payload.username.trim().toLowerCase();
    const displayName = payload.display_name.trim() || username;
    if (!username || !/^[a-z0-9._@-]{2,64}$/i.test(username)) {
      throw new Error('员工账号 (username) 必须为 2-64 位字母、数字或 . _ - @ 字符。');
    }
    if (this.state.platform_members.some((m) => m.username.toLowerCase() === username)) {
      throw new Error(`员工账号 ${username} 已存在，请勿重复添加。`);
    }
    const nowIso = new Date().toISOString();
    const member: PlatformMember = {
      id: `mbr-${crypto.randomUUID().slice(0, 8)}`,
      username,
      display_name: displayName,
      email: (payload.email || `${username}@corp.internal`).trim(),
      department: (payload.department || '研发部门').trim(),
      emp_no: (payload.emp_no || '').trim(),
      role: payload.role,
      auth_source: payload.auth_source || 'ENTERPRISE_SYNC',
      enabled: payload.enabled !== false,
      note: (payload.note || '').trim(),
      last_login_at: null,
      created_at: nowIso,
      updated_at: nowIso,
    };
    this.state.platform_members.unshift(member);
    this.save();
    return this.listPlatformMembers().find((m) => m.id === member.id)!;
  }

  updatePlatformMember(
    id: string,
    patch: {
      display_name?: string;
      email?: string;
      department?: string;
      emp_no?: string;
      role?: PlatformRole;
      enabled?: boolean;
      note?: string;
    },
  ): { member: PlatformMember; before_snapshot: Record<string, unknown> } {
    const target = this.state.platform_members.find((m) => m.id === id);
    if (!target) throw new Error('成员记录不存在。');

    const activeAdmins = this.state.platform_members.filter(
      (m) => m.role === 'ADMIN' && m.enabled,
    );
    const wouldLoseLastAdmin =
      target.role === 'ADMIN' &&
      target.enabled &&
      activeAdmins.length <= 1 &&
      ((patch.role && patch.role !== 'ADMIN') || patch.enabled === false);

    if (wouldLoseLastAdmin) {
      throw new Error('系统至少保留一名处于启用状态的平台管理员 (ADMIN)，无法降权或禁用最后一位管理员。');
    }

    const before_snapshot = {
      role: target.role,
      enabled: target.enabled,
      department: target.department,
    };

    if (typeof patch.display_name === 'string' && patch.display_name.trim()) {
      target.display_name = patch.display_name.trim();
    }
    if (typeof patch.email === 'string') target.email = patch.email.trim();
    if (typeof patch.department === 'string') target.department = patch.department.trim();
    if (typeof patch.emp_no === 'string') target.emp_no = patch.emp_no.trim();
    if (patch.role) target.role = patch.role;
    if (typeof patch.enabled === 'boolean') target.enabled = patch.enabled;
    if (typeof patch.note === 'string') target.note = patch.note.trim();
    target.updated_at = new Date().toISOString();

    this.save();
    return {
      member: this.listPlatformMembers().find((m) => m.id === target.id)!,
      before_snapshot,
    };
  }

  deletePlatformMember(id: string): PlatformMember {
    const idx = this.state.platform_members.findIndex((m) => m.id === id);
    if (idx === -1) throw new Error('成员记录不存在。');
    const target = this.state.platform_members[idx];
    const activeAdmins = this.state.platform_members.filter(
      (m) => m.role === 'ADMIN' && m.enabled,
    );
    if (target.role === 'ADMIN' && target.enabled && activeAdmins.length <= 1) {
      throw new Error('不能删除系统最后一位处于启用状态的平台管理员 (ADMIN)。');
    }
    this.state.platform_members.splice(idx, 1);
    this.save();
    return target;
  }

  syncMembersFromRepoOwners(): { created_count: number; created_usernames: string[] } {
    const ignoredNames = new Set(['待指定', '待指派', '安全团队', '安全治理团队', '-', '']);
    const existingSet = new Set(
      this.state.platform_members.flatMap((m) => [
        m.username.toLowerCase(),
        m.display_name.toLowerCase(),
      ]),
    );

    const parsedCandidates = new Map<string, { username: string; display_name: string; department: string }>();

    const parseOwnerEntry = (raw: string, fallbackDept: string) => {
      const segments = raw
        .split(/[,，;；/、|]+/)
        .map((s) => s.trim())
        .filter(Boolean);
      for (const seg of segments) {
        if (ignoredNames.has(seg)) continue;
        const parenMatch = /^(.+?)\s*\(([^)]+)\)$/.exec(seg);
        let displayName = seg;
        let username = seg;
        if (parenMatch) {
          displayName = parenMatch[1].trim();
          username = parenMatch[2].trim();
        } else if (seg.includes('@')) {
          username = seg.split('@')[0].trim();
          displayName = username;
        }
        const unameNorm = username.toLowerCase().replace(/[^a-z0-9._@-]/g, '');
        if (!unameNorm || unameNorm.length < 2) continue;
        if (existingSet.has(unameNorm) || existingSet.has(displayName.toLowerCase())) continue;
        if (!parsedCandidates.has(unameNorm)) {
          parsedCandidates.set(unameNorm, {
            username: unameNorm,
            display_name: displayName || unameNorm,
            department: fallbackDept,
          });
        }
      }
    };

    for (const rb of this.state.repo_branches) {
      parseOwnerEntry(rb.dev_owner, `${rb.subsystem || '业务研发'}团队`);
      parseOwnerEntry(rb.security_owner, '产品安全团队');
    }

    const nowIso = new Date().toISOString();
    const createdUsernames: string[] = [];
    for (const cand of parsedCandidates.values()) {
      this.state.platform_members.push({
        id: `mbr-${crypto.randomUUID().slice(0, 8)}`,
        username: cand.username,
        display_name: cand.display_name,
        email: `${cand.username}@corp.internal`,
        department: cand.department,
        emp_no: '',
        role: 'VIEWER',
        auth_source: 'ENTERPRISE_SYNC',
        enabled: true,
        note: '从资产管理责任人字段自动同步接入；自动继承名下仓库扫描执行与研判权',
        last_login_at: null,
        created_at: nowIso,
        updated_at: nowIso,
      });
      createdUsernames.push(cand.username);
    }

    if (createdUsernames.length > 0) {
      this.save();
    }
    return {
      created_count: createdUsernames.length,
      created_usernames: createdUsernames,
    };
  }

  updateRepoCommitBaseline(repoBranchId: string, commitSha: string): void {
    const rb = this.state.repo_branches.find((r) => r.id === repoBranchId);
    if (!rb) return;
    rb.last_commit_sha = commitSha;
    this.save();
  }

  // --- Phase 1 SSH Execution & Live Log Streaming Helpers ---

  private getSafeTaskLogPath(taskId: string): string {
    if (!SAFE_TASK_ID_RE.test(taskId)) {
      throw new Error('非法任务 ID。');
    }
    if (!fs.existsSync(TASK_LOG_DIR)) {
      fs.mkdirSync(TASK_LOG_DIR, { recursive: true });
    }
    const resolved = path.resolve(TASK_LOG_DIR, `${taskId}.log`);
    if (!resolved.startsWith(TASK_LOG_DIR + path.sep)) {
      throw new Error('非法任务日志路径。');
    }
    return resolved;
  }

  appendTaskLog(taskId: string, chunk: string): void {
    if (!chunk) return;
    const sanitized = sanitizeLogText(chunk);
    if (!sanitized) return;
    const filePath = this.getSafeTaskLogPath(taskId);
    fs.appendFileSync(filePath, sanitized, 'utf8');
  }

  readTaskLog(taskId: string, maxBytes = 256 * 1024): {
    content: string;
    totalBytes: number;
    truncated: boolean;
  } {
    const filePath = this.getSafeTaskLogPath(taskId);
    if (!fs.existsSync(filePath)) {
      return { content: '', totalBytes: 0, truncated: false };
    }
    const stat = fs.statSync(filePath);
    const totalBytes = stat.size;
    if (totalBytes === 0) {
      return { content: '', totalBytes: 0, truncated: false };
    }
    const readLen = Math.min(totalBytes, maxBytes);
    const startOffset = Math.max(0, totalBytes - readLen);
    const fd = fs.openSync(filePath, 'r');
    try {
      const buf = Buffer.alloc(readLen);
      fs.readSync(fd, buf, 0, readLen, startOffset);
      return {
        content: buf.toString('utf8'),
        totalBytes,
        truncated: startOffset > 0,
      };
    } finally {
      fs.closeSync(fd);
    }
  }

  getScanTaskLogsResponse(taskId: string): ScanTaskLogsResponse {
    const task = this.state.scan_tasks.find((t) => t.id === taskId);
    if (!task) throw new Error('扫描任务不存在。');
    const logFile = this.readTaskLog(taskId);
    const content = logFile.content || task.execution_log_tail || '';
    return {
      task_id: task.id,
      status: task.status,
      execution_backend: task.execution_backend,
      execution_phase: task.execution_phase || 'QUEUED',
      ssh_host: task.ssh_host || null,
      agent_cli: task.agent_cli || null,
      remote_pid: task.remote_pid ?? null,
      log_content: content,
      log_bytes: logFile.totalBytes || Buffer.byteLength(content, 'utf8'),
      updated_at: task.last_heartbeat_at || task.completed_at || task.started_at || task.created_at,
    };
  }

  getDecryptedComputeSshConfig(accountId: string): ComputeSshConfig | null {
    const acc = this.state.compute_accounts.find((a) => a.id === accountId);
    if (!acc || !acc.ssh_host?.trim()) return null;
    return {
      accountId: acc.id,
      sshHost: acc.ssh_host.trim(),
      sshPort: acc.ssh_port || 22,
      sshUsername: acc.ssh_username || 'secguard',
      sshPassword: acc.encrypted_ssh_password ? decryptSecret(acc.encrypted_ssh_password) : '',
      agentCli: acc.agent_cli || 'codeagent',
      secguardBin: acc.secguard_bin || '/secguard-clang/secguard',
      sshWorkDir: acc.ssh_work_dir || '/tmp/secguard-runs',
      provider: acc.provider,
      modelName: acc.model_name,
      apiBaseUrl: acc.api_base_url,
      apiKey: acc.encrypted_secret ? decryptSecret(acc.encrypted_secret) : '',
    };
  }

  getDecryptedGitCredential(tokenId: string | null): { username: string; secret: string } | null {
    if (!tokenId) return null;
    const tok = this.state.git_tokens.find((t) => t.id === tokenId);
    if (!tok) return null;
    return {
      username: tok.username || 'oauth2',
      secret: tok.encrypted_secret ? decryptSecret(tok.encrypted_secret) : '',
    };
  }

  recordComputeSshProbe(accountId: string, reachable: boolean, summary: string): ComputeAccount {
    const acc = this.state.compute_accounts.find((a) => a.id === accountId);
    if (!acc) throw new Error('算力账号不存在。');
    acc.ssh_verified_at = reachable ? new Date().toISOString() : null;
    acc.ssh_probe_summary = summary.slice(0, 500);
    this.save();
    return this.listComputeAccounts().accounts.find((a) => a.id === accountId)!;
  }

  getSkillPolicySnapshot(): {
    disabled_skills: string[];
    shadow_skills: string[];
    sgre_exempt_macros: string[];
    skill_thresholds: Record<string, number>;
  } {
    const disabled_skills: string[] = [];
    const shadow_skills: string[] = [];
    const sgre_exempt_macros: string[] = [];
    const skill_thresholds: Record<string, number> = {};
    for (const [skillId, cfg] of Object.entries(this.state.skill_configs || {})) {
      if (cfg.mode === 'DISABLED') {
        disabled_skills.push(skillId);
      } else if (cfg.mode === 'SHADOW') {
        shadow_skills.push(skillId);
      }
      skill_thresholds[skillId] = cfg.confidence_threshold;
      for (const macro of cfg.treesitter_exempt_macros || []) {
        if (macro && !sgre_exempt_macros.includes(macro)) {
          sgre_exempt_macros.push(macro);
        }
      }
    }
    return { disabled_skills, shadow_skills, sgre_exempt_macros, skill_thresholds };
  }

  getRunningSshTasks(): ScanTask[] {
    return this.state.scan_tasks.filter(
      (t) =>
        !t.is_batch_parent &&
        t.status === 'RUNNING' &&
        t.execution_backend === 'SSH_CONTAINER' &&
        Boolean(t.compute_account_id) &&
        Boolean(t.remote_work_dir),
    );
  }

  selectDispatchableSshCandidates(): Array<{
    task: ScanTask;
    repoBranch: RepoBranch | null;
    ssh: ComputeSshConfig;
    accountName: string;
  }> {
    const nowMs = Date.now();
    const leafTasks = this.state.scan_tasks.filter((t) => !t.is_batch_parent);
    const runningLeaves = leafTasks.filter((t) => t.status === 'RUNNING');
    if (runningLeaves.length >= MAX_CONCURRENT_AGENT_TASKS) {
      return [];
    }

    const runningRepoSet = new Set(
      runningLeaves.filter((t) => t.repo_branch_id).map((t) => t.repo_branch_id as string),
    );
    const runningByParent = new Map<string, number>();
    const runningByComputeAccount = new Map<string, number>();
    for (const rt of runningLeaves) {
      if (rt.parent_task_id) {
        runningByParent.set(rt.parent_task_id, (runningByParent.get(rt.parent_task_id) || 0) + 1);
      }
      if (rt.compute_account_id) {
        runningByComputeAccount.set(
          rt.compute_account_id,
          (runningByComputeAccount.get(rt.compute_account_id) || 0) + 1,
        );
      }
    }

    const parentMap = new Map(
      this.state.scan_tasks.filter((t) => t.is_batch_parent).map((p) => [p.id, p]),
    );
    const repoMap = new Map(this.state.repo_branches.map((r) => [r.id, r]));

    const queued = leafTasks.filter((t) => t.status === 'QUEUED' || t.status === 'PENDING');
    const scored: Array<{
      task: ScanTask;
      repoBranch: RepoBranch | null;
      ssh: ComputeSshConfig;
      accountName: string;
      accountId: string;
      maxConcurrency: number;
      score: number;
    }> = [];

    for (const candidate of queued) {
      if (candidate.repo_branch_id && runningRepoSet.has(candidate.repo_branch_id)) {
        continue;
      }
      if (candidate.parent_task_id) {
        const parent = parentMap.get(candidate.parent_task_id);
        const batchCap = Math.min(
          Math.max(parent?.concurrency_limit ?? MAX_CONCURRENT_AGENT_TASKS, 1),
          MAX_CONCURRENT_AGENT_TASKS,
        );
        if ((runningByParent.get(candidate.parent_task_id) || 0) >= batchCap) {
          continue;
        }
      }

      const rb = candidate.repo_branch_id ? repoMap.get(candidate.repo_branch_id) || null : null;
      const resolved = rb
        ? this.resolveComputeAccountForRepo(rb, false)
        : { account: null, resolve_mode: 'UNCONFIGURED' as ComputeResolveMode };
      const acc = resolved.account;
      if (!acc || acc.status !== 'ACTIVE' || !acc.ssh_host?.trim()) {
        continue;
      }

      const activeOnAcc = runningByComputeAccount.get(acc.id) || 0;
      if (activeOnAcc >= Math.max(1, acc.max_concurrency)) {
        continue;
      }

      const ssh = this.getDecryptedComputeSshConfig(acc.id);
      if (!ssh) continue;

      const modeBoost =
        candidate.execution_mode === 'MANUAL'
          ? 40
          : candidate.execution_mode === 'BATCH'
            ? 20
            : 10;
      const waitMinutes = Math.max(0, (nowMs - Date.parse(candidate.created_at)) / 60_000);
      const agingBonus = Math.min(120, waitMinutes * 2);
      const accountLoadPenalty = activeOnAcc * 15;
      const retryPenalty = candidate.retry_count * 10;
      const score = modeBoost + agingBonus - accountLoadPenalty - retryPenalty;

      scored.push({
        task: candidate,
        repoBranch: rb,
        ssh,
        accountName: acc.name,
        accountId: acc.id,
        maxConcurrency: Math.max(1, acc.max_concurrency),
        score,
      });
    }

    scored.sort((a, b) => b.score - a.score);

    const availableSlots = MAX_CONCURRENT_AGENT_TASKS - runningLeaves.length;
    const selected: Array<{
      task: ScanTask;
      repoBranch: RepoBranch | null;
      ssh: ComputeSshConfig;
      accountName: string;
    }> = [];
    const pickedRepos = new Set(runningRepoSet);
    const pickedParent = new Map(runningByParent);
    const pickedAcc = new Map(runningByComputeAccount);

    for (const item of scored) {
      if (selected.length >= availableSlots) break;
      if (item.task.repo_branch_id && pickedRepos.has(item.task.repo_branch_id)) continue;
      if (item.task.parent_task_id) {
        const parent = parentMap.get(item.task.parent_task_id);
        const batchCap = Math.min(
          Math.max(parent?.concurrency_limit ?? MAX_CONCURRENT_AGENT_TASKS, 1),
          MAX_CONCURRENT_AGENT_TASKS,
        );
        if ((pickedParent.get(item.task.parent_task_id) || 0) >= batchCap) continue;
      }
      const accCount = pickedAcc.get(item.accountId) || 0;
      if (accCount >= item.maxConcurrency) continue;

      if (item.task.repo_branch_id) pickedRepos.add(item.task.repo_branch_id);
      if (item.task.parent_task_id) {
        pickedParent.set(item.task.parent_task_id, (pickedParent.get(item.task.parent_task_id) || 0) + 1);
      }
      pickedAcc.set(item.accountId, accCount + 1);
      selected.push({
        task: item.task,
        repoBranch: item.repoBranch,
        ssh: item.ssh,
        accountName: item.accountName,
      });
    }

    return selected;
  }

  markSshTaskLaunching(taskId: string, sshHost: string, agentCli: AgentCliType, computeId: string, computeName: string): void {
    const task = this.state.scan_tasks.find((t) => t.id === taskId);
    if (!task) return;
    const nowMs = Date.now();
    const nowIso = new Date(nowMs).toISOString();
    const timeoutMins = task.timeout_minutes ?? 60;
    task.status = 'RUNNING';
    task.execution_backend = 'SSH_CONTAINER';
    task.execution_phase = 'GIT_CLONE';
    task.ssh_host = sshHost;
    task.agent_cli = agentCli;
    task.compute_account_id = computeId;
    task.compute_account_name = computeName;
    task.assigned_worker_id = sshHost;
    task.assigned_container = `${sshHost} (${agentCli})`;
    task.started_at = task.started_at || nowIso;
    task.last_heartbeat_at = nowIso;
    task.timeout_at = new Date(nowMs + timeoutMins * 60_000).toISOString();
    task.status_message = `正在 SSH 登录容器 ${sshHost} 并启动 ${agentCli} 扫描流程...`;
    this.rebalanceTaskQueue();
    this.save();
  }

  markSshTaskDispatched(params: {
    taskId: string;
    remotePid: number;
    remoteWorkDir: string;
    executionPhase: ScanExecutionPhase;
    initialLog?: string;
  }): void {
    const task = this.state.scan_tasks.find((t) => t.id === params.taskId);
    if (!task) return;
    const nowIso = new Date().toISOString();
    task.remote_pid = params.remotePid;
    task.remote_work_dir = params.remoteWorkDir;
    task.execution_phase = params.executionPhase;
    task.last_heartbeat_at = nowIso;
    task.status_message = `已拉起容器进程 PID=${params.remotePid}，正在实时同步 SFTP 日志`;
    if (params.initialLog) {
      this.appendTaskLog(task.id, params.initialLog);
      const tail = this.sanitizeExecutionLogTail(this.readTaskLog(task.id, 8192).content);
      if (tail) task.execution_log_tail = tail;
    }

    if (task.compute_account_id) {
      const acc = this.state.compute_accounts.find((a) => a.id === task.compute_account_id);
      if (acc) {
        acc.used_today += 1;
        acc.last_used_at = nowIso;
        if (acc.used_today >= acc.daily_quota_limit) {
          acc.status = 'QUOTA_EXHAUSTED';
        }
      }
    }
    this.rebalanceTaskQueue();
    this.save();
  }

  updateSshTaskProgress(
    taskId: string,
    opts: {
      logOffset: number;
      executionPhase?: ScanExecutionPhase | null;
      statusMessage?: string;
      newLogChunk?: string;
    },
  ): void {
    const task = this.state.scan_tasks.find((t) => t.id === taskId);
    if (!task || task.status !== 'RUNNING') return;
    const nowMs = Date.now();
    const nowIso = new Date(nowMs).toISOString();
    task.log_offset = opts.logOffset;
    task.last_heartbeat_at = nowIso;
    if (opts.executionPhase) {
      task.execution_phase = opts.executionPhase;
    }
    if (opts.statusMessage) {
      task.status_message = opts.statusMessage;
    }
    if (opts.newLogChunk) {
      this.appendTaskLog(task.id, opts.newLogChunk);
      const tail = this.sanitizeExecutionLogTail(this.readTaskLog(task.id, 8192).content);
      if (tail) task.execution_log_tail = tail;
    }
    this.save();
  }

  markSshTaskFailedOrRetry(taskId: string, errorMessage: string, extraLog?: string): void {
    const task = this.state.scan_tasks.find((t) => t.id === taskId);
    if (!task) return;
    if (extraLog) {
      this.appendTaskLog(task.id, extraLog);
    }
    const nowMs = Date.now();
    const nowIso = new Date(nowMs).toISOString();
    const tail = this.sanitizeExecutionLogTail(this.readTaskLog(task.id, 8192).content);
    if (tail) task.execution_log_tail = tail;

    task.timeout_at = null;
    task.last_heartbeat_at = nowIso;
    task.remote_pid = null;
    task.remote_work_dir = null;
    task.duration_ms = task.started_at ? Math.max(0, nowMs - Date.parse(task.started_at)) : null;

    if (task.retry_count < task.max_retries) {
      task.retry_count += 1;
      task.status = 'QUEUED';
      task.execution_phase = 'QUEUED';
      task.started_at = null;
      task.completed_at = null;
      task.error_message = errorMessage.trim();
      task.log_offset = 0;
      task.status_message = `SSH 执行异常，已排入第 ${task.retry_count}/${task.max_retries} 次自动重试 (${errorMessage.slice(0, 60)})`;
      this.rebalanceTaskQueue();
      this.save();
      return;
    }

    task.status = 'FAILED';
    task.execution_phase = 'FAILED';
    task.completed_at = nowIso;
    task.error_message = errorMessage.trim();
    task.status_message = 'SSH 固定容器执行失败';
    this.emitAlertNotification({
      category: 'SCAN_FAILED',
      severity: 'HIGH',
      title: `扫描任务失败：${task.repo_name} (${task.target_branch})`,
      message: task.error_message,
      source_type: 'SCAN_TASK',
      source_id: task.id,
      version_code: task.version_code,
      repo_branch_id: task.repo_branch_id,
      target_route: 'scan-tasks',
      dedup_key: `task-failed:${task.id}`,
    });
    this.rebalanceTaskQueue();
    this.save();
  }

  // --- Two-Tier secguard.toml Configuration Management ---

  private getOrBuildPlatformDefaultUserRecord(): SecguardTomlRecord & { customized: boolean } {
    if (!Array.isArray(this.state.secguard_toml_configs)) {
      this.state.secguard_toml_configs = [];
    }
    const existing = this.state.secguard_toml_configs.find(
      (c) => c.scope_type === 'USER' && c.scope_key === '__default__',
    );
    if (existing) {
      return { ...existing, customized: true };
    }
    const def = createDefaultUserTomlStructured();
    return {
      id: 'toml-user-default',
      scope_type: 'USER',
      scope_key: '__default__',
      override_mode: 'PLATFORM_OVERWRITE',
      inject_enabled: true,
      raw_toml: serializeSecguardToml(def, {
        scopeType: 'USER',
        scopeLabel: '平台全局默认用户基线',
      }),
      structured: def,
      updated_at: new Date().toISOString(),
      updated_by: '系统默认基线',
      customized: false,
    };
  }

  getUserSecguardTomlBundle(
    username: string,
    canEditPlatformDefault: boolean,
  ): SecguardUserTomlBundle {
    const cleanUser = (username || 'secguard-admin').trim().toLowerCase();
    const platformDefault = this.getOrBuildPlatformDefaultUserRecord();
    const personalExisting = (this.state.secguard_toml_configs || []).find(
      (c) => c.scope_type === 'USER' && c.scope_key.toLowerCase() === cleanUser,
    );

    const personal: SecguardTomlRecord & { customized: boolean } = personalExisting
      ? { ...personalExisting, customized: true }
      : {
          ...platformDefault,
          id: `toml-user-${cleanUser}`,
          scope_key: cleanUser,
          raw_toml: serializeSecguardToml(platformDefault.structured, {
            scopeType: 'USER',
            scopeLabel: `个人配置 (${cleanUser})`,
          }),
          customized: false,
        };

    const effectiveUser: SecguardTomlRecord =
      personalExisting && personalExisting.inject_enabled ? personalExisting : platformDefault;

    return {
      target_path: SECGUARD_USER_TOML_PATH,
      platform_default: platformDefault,
      personal,
      effective_user: effectiveUser,
      can_edit_personal: true,
      can_edit_platform_default: canEditPlatformDefault,
    };
  }

  upsertUserSecguardToml(params: {
    targetScope: 'PERSONAL' | 'PLATFORM_DEFAULT';
    username: string;
    injectEnabled?: boolean;
    rawToml?: string;
    structured?: Partial<SecguardTomlStructured>;
    actor: string;
    clientIp?: string;
    canEditPlatformDefault: boolean;
  }): SecguardUserTomlBundle {
    if (!Array.isArray(this.state.secguard_toml_configs)) {
      this.state.secguard_toml_configs = [];
    }
    const cleanUser = (params.username || 'secguard-admin').trim().toLowerCase();
    const scopeKey = params.targetScope === 'PLATFORM_DEFAULT' ? '__default__' : cleanUser;
    const platformDefault = this.getOrBuildPlatformDefaultUserRecord();

    let nextStructured: SecguardTomlStructured;
    let nextRawToml: string;

    if (typeof params.rawToml === 'string' && params.rawToml.trim().length > 0) {
      const parsed = parseSecguardToml(params.rawToml);
      if (!parsed.valid) {
        throw new Error(`TOML 语法校验失败：${parsed.errors[0]}`);
      }
      nextStructured = parsed.structured;
      nextRawToml = params.rawToml.trimEnd() + '\n';
    } else if (params.structured) {
      nextStructured = normalizeStructuredConfig(params.structured);
      nextRawToml = serializeSecguardToml(nextStructured, {
        scopeType: 'USER',
        scopeLabel:
          scopeKey === '__default__' ? '平台全局默认用户基线' : `个人配置 (${cleanUser})`,
      });
    } else {
      throw new Error('请提供 raw_toml 或 structured 配置内容。');
    }

    const nowIso = new Date().toISOString();
    const idx = this.state.secguard_toml_configs.findIndex(
      (c) => c.scope_type === 'USER' && c.scope_key.toLowerCase() === scopeKey,
    );
    const nextRecord: SecguardTomlRecord = {
      id: idx >= 0 ? this.state.secguard_toml_configs[idx].id : `toml-user-${scopeKey}`,
      scope_type: 'USER',
      scope_key: scopeKey,
      override_mode: 'PLATFORM_OVERWRITE',
      inject_enabled:
        params.injectEnabled !== undefined
          ? Boolean(params.injectEnabled)
          : idx >= 0
            ? this.state.secguard_toml_configs[idx].inject_enabled
            : true,
      raw_toml: nextRawToml,
      structured: nextStructured,
      updated_at: nowIso,
      updated_by: params.actor,
    };

    if (idx >= 0) {
      this.state.secguard_toml_configs[idx] = nextRecord;
    } else {
      this.state.secguard_toml_configs.push(nextRecord);
    }

    this.save();
    this.appendAuditLog({
      actor: params.actor,
      actor_role: scopeKey === '__default__' ? 'ADMIN' : 'OWNER',
      action: 'SECGUARD_TOML_USER_UPDATE',
      action_label:
        scopeKey === '__default__'
          ? '更新全局默认 ~/.codeagent/secguard.toml'
          : '更新个人 ~/.codeagent/secguard.toml',
      module: 'RULE',
      target_type: 'SECGUARD_TOML_USER',
      target_id: scopeKey,
      target_name: SECGUARD_USER_TOML_PATH,
      result: 'SUCCESS',
      client_ip: params.clientIp || '127.0.0.1',
      request_path: 'PUT /api/secguard-toml/user',
      summary: `更新用户级配置 ${SECGUARD_USER_TOML_PATH} (${scopeKey === '__default__' ? '全局默认基线' : cleanUser})，注入开关=${nextRecord.inject_enabled ? '开启' : '关闭'}`,
    });

    return this.getUserSecguardTomlBundle(cleanUser, params.canEditPlatformDefault);
  }

  resetPersonalSecguardToml(
    username: string,
    actor: string,
    canEditPlatformDefault: boolean,
    clientIp?: string,
  ): SecguardUserTomlBundle {
    const cleanUser = (username || 'secguard-admin').trim().toLowerCase();
    if (Array.isArray(this.state.secguard_toml_configs)) {
      const before = this.state.secguard_toml_configs.length;
      this.state.secguard_toml_configs = this.state.secguard_toml_configs.filter(
        (c) => !(c.scope_type === 'USER' && c.scope_key.toLowerCase() === cleanUser),
      );
      if (this.state.secguard_toml_configs.length !== before) {
        this.save();
        this.appendAuditLog({
          actor,
          actor_role: 'OWNER',
          action: 'SECGUARD_TOML_USER_RESET',
          action_label: '重置个人 ~/.codeagent/secguard.toml',
          module: 'RULE',
          target_type: 'SECGUARD_TOML_USER',
          target_id: cleanUser,
          target_name: SECGUARD_USER_TOML_PATH,
          result: 'SUCCESS',
          client_ip: clientIp || '127.0.0.1',
          request_path: 'DELETE /api/secguard-toml/user',
          summary: `清除个人用户级配置覆盖 (${cleanUser})，恢复继承平台全局默认基线`,
        });
      }
    }
    return this.getUserSecguardTomlBundle(cleanUser, canEditPlatformDefault);
  }

  listRepoSecguardTomlOverview(
    canEditRepoFn: (repo: RepoBranch) => boolean,
    version?: string,
  ): SecguardRepoTomlOverviewRow[] {
    const userDefault = normalizeStructuredConfig(
      this.getOrBuildPlatformDefaultUserRecord().structured,
    );
    const repoConfigs = new Map(
      (this.state.secguard_toml_configs || [])
        .filter((c) => c.scope_type === 'REPO')
        .map((c) => [c.scope_key, c]),
    );
    return this.state.repo_branches
      .filter((r) => !version || r.version_code === version)
      .map((rb) => {
        const cfg = repoConfigs.get(rb.id);
        const eff = cfg ? normalizeStructuredConfig(cfg.structured) : userDefault;
        return {
          repo_branch_id: rb.id,
          repo_name: rb.repo_name,
          branch: rb.branch,
          version_code: rb.version_code,
          subsystem: rb.subsystem,
          dev_owner: rb.dev_owner,
          security_owner: rb.security_owner,
          customized: Boolean(cfg),
          override_mode: cfg ? cfg.override_mode : 'FALLBACK_IF_MISSING',
          exclude_paths_count: eff.exclude.paths.length,
          disabled_types_count: eff.disabled_types.types.length,
          skip_detectors_count: eff.scan.skip_detectors.length,
          contracts_count: countSecguardContracts(eff),
          memory_pressure_enabled: eff.scan.memory_pressure_enabled,
          updated_at: cfg ? cfg.updated_at : null,
          updated_by: cfg ? cfg.updated_by : null,
          can_edit: canEditRepoFn(rb),
        };
      });
  }

  getRepoSecguardTomlBundle(
    repoBranchId: string,
    username: string,
    canEdit: boolean,
  ): SecguardRepoTomlBundle {
    const rb = this.state.repo_branches.find((r) => r.id === repoBranchId);
    if (!rb) {
      throw new Error('仓库分支资产不存在。');
    }
    const userBundle = this.getUserSecguardTomlBundle(username, false);
    const userStructured = normalizeStructuredConfig(userBundle.effective_user.structured);
    const existing = (this.state.secguard_toml_configs || []).find(
      (c) => c.scope_type === 'REPO' && c.scope_key === rb.id,
    );
    const defaultRepoStructured = createDefaultRepoTomlStructured({
      repo_name: rb.repo_name,
      subsystem: rb.subsystem,
      userBaseline: userStructured,
    });
    const repoStructured = existing
      ? normalizeStructuredConfig(existing.structured)
      : defaultRepoStructured;
    const repoConfig: SecguardTomlRecord & { customized: boolean } = existing
      ? { ...existing, structured: repoStructured, customized: true }
      : {
          id: `toml-repo-${rb.id}`,
          scope_type: 'REPO',
          scope_key: rb.id,
          override_mode: 'PLATFORM_OVERWRITE',
          inject_enabled: true,
          raw_toml: serializeSecguardToml(defaultRepoStructured, {
            scopeType: 'REPO',
            scopeLabel: `${rb.repo_name} (${rb.branch})`,
          }),
          structured: defaultRepoStructured,
          updated_at: rb.created_at,
          updated_by: '默认继承用户基线',
          customized: false,
        };

    const preview = computeEffectiveRepoPreview(
      userStructured,
      repoConfig.structured,
      Boolean(existing),
      repoConfig.override_mode,
    );

    return {
      target_path: SECGUARD_REPO_TOML_PATH,
      repo: {
        id: rb.id,
        repo_name: rb.repo_name,
        branch: rb.branch,
        version_code: rb.version_code,
        subsystem: rb.subsystem,
        dev_owner: rb.dev_owner,
        security_owner: rb.security_owner,
      },
      repo_config: repoConfig,
      effective_user_config: { ...userBundle.effective_user, structured: userStructured },
      merged_preview: {
        effective_toml: serializeSecguardToml(preview.merged, {
          scopeType: 'REPO',
          scopeLabel:
            existing && repoConfig.override_mode !== 'DISABLED'
              ? `${rb.repo_name} (${rb.branch}) · 仓库级整文件覆盖生效`
              : `${rb.repo_name} (${rb.branch}) · 沿用用户级基线`,
        }),
        effective_structured: preview.merged,
        overridden_keys: preview.overriddenKeys,
      },
      can_edit: canEdit,
    };
  }

  upsertRepoSecguardToml(params: {
    repoBranchId: string;
    overrideMode?: SecguardRepoOverrideMode;
    rawToml?: string;
    structured?: Partial<SecguardTomlStructured>;
    actor: string;
    username: string;
    canEdit: boolean;
    clientIp?: string;
  }): SecguardRepoTomlBundle {
    const rb = this.state.repo_branches.find((r) => r.id === params.repoBranchId);
    if (!rb) {
      throw new Error('仓库分支资产不存在。');
    }
    if (!Array.isArray(this.state.secguard_toml_configs)) {
      this.state.secguard_toml_configs = [];
    }

    const existingIdx = this.state.secguard_toml_configs.findIndex(
      (c) => c.scope_type === 'REPO' && c.scope_key === rb.id,
    );
    const existing = existingIdx >= 0 ? this.state.secguard_toml_configs[existingIdx] : null;

    let nextStructured: SecguardTomlStructured;
    let nextRawToml: string;

    if (typeof params.rawToml === 'string' && params.rawToml.trim().length > 0) {
      const parsed = parseSecguardToml(params.rawToml);
      if (!parsed.valid) {
        throw new Error(`TOML 语法校验失败：${parsed.errors[0]}`);
      }
      nextStructured = parsed.structured;
      nextRawToml = params.rawToml.trimEnd() + '\n';
    } else if (params.structured) {
      nextStructured = normalizeStructuredConfig(params.structured);
      nextRawToml = serializeSecguardToml(nextStructured, {
        scopeType: 'REPO',
        scopeLabel: `${rb.repo_name} (${rb.branch})`,
      });
    } else {
      throw new Error('请提供 raw_toml 或 structured 配置内容。');
    }

    const nextMode: SecguardRepoOverrideMode =
      params.overrideMode || existing?.override_mode || 'PLATFORM_OVERWRITE';
    const nowIso = new Date().toISOString();
    const record: SecguardTomlRecord = {
      id: existing?.id || `toml-repo-${rb.id}`,
      scope_type: 'REPO',
      scope_key: rb.id,
      override_mode: nextMode,
      inject_enabled: nextMode !== 'DISABLED',
      raw_toml: nextRawToml,
      structured: nextStructured,
      updated_at: nowIso,
      updated_by: params.actor,
    };

    if (existingIdx >= 0) {
      this.state.secguard_toml_configs[existingIdx] = record;
    } else {
      this.state.secguard_toml_configs.push(record);
    }

    this.save();
    this.appendAuditLog({
      actor: params.actor,
      actor_role: 'OWNER',
      action: 'SECGUARD_TOML_REPO_UPDATE',
      action_label: '更新仓库级 .codeagent/secguard-clang/secguard.toml',
      module: 'RULE',
      target_type: 'REPO_BRANCH',
      target_id: rb.id,
      target_name: `${rb.repo_name} (${rb.branch})`,
      result: 'SUCCESS',
      client_ip: params.clientIp || '127.0.0.1',
      request_path: `PUT /api/repos/${rb.id}/secguard-toml`,
      summary: `更新仓库「${rb.repo_name} (${rb.branch})」的 ${SECGUARD_REPO_TOML_PATH}，注入策略=${nextMode}，禁用类型=${nextStructured.disabled_types.types.length}，跳过检测器=${nextStructured.scan.skip_detectors.length}，契约数=${countSecguardContracts(nextStructured)}`,
    });

    return this.getRepoSecguardTomlBundle(rb.id, params.username, params.canEdit);
  }

  resetRepoSecguardToml(
    repoBranchId: string,
    actor: string,
    username: string,
    canEdit: boolean,
    clientIp?: string,
  ): SecguardRepoTomlBundle {
    const rb = this.state.repo_branches.find((r) => r.id === repoBranchId);
    if (!rb) {
      throw new Error('仓库分支资产不存在。');
    }
    if (Array.isArray(this.state.secguard_toml_configs)) {
      const before = this.state.secguard_toml_configs.length;
      this.state.secguard_toml_configs = this.state.secguard_toml_configs.filter(
        (c) => !(c.scope_type === 'REPO' && c.scope_key === rb.id),
      );
      if (this.state.secguard_toml_configs.length !== before) {
        this.save();
        this.appendAuditLog({
          actor,
          actor_role: 'OWNER',
          action: 'SECGUARD_TOML_REPO_RESET',
          action_label: '清除仓库级 secguard.toml 覆盖',
          module: 'RULE',
          target_type: 'REPO_BRANCH',
          target_id: rb.id,
          target_name: `${rb.repo_name} (${rb.branch})`,
          result: 'SUCCESS',
          client_ip: clientIp || '127.0.0.1',
          request_path: `DELETE /api/repos/${rb.id}/secguard-toml`,
          summary: `清除仓库「${rb.repo_name} (${rb.branch})」平台托管的 ${SECGUARD_REPO_TOML_PATH}，恢复继承用户级基线或 Git 仓库自带配置`,
        });
      }
    }
    return this.getRepoSecguardTomlBundle(rb.id, username, canEdit);
  }

  resolveEffectiveTomlForTask(
    createdBy: string,
    repoBranchId: string | null,
  ): {
    userToml: string | null;
    repoToml: string | null;
    repoOverrideMode: SecguardRepoOverrideMode;
  } {
    const configs = this.state.secguard_toml_configs || [];
    const tokens = extractIdentityTokens(createdBy || '');
    const personal = configs.find(
      (c) => c.scope_type === 'USER' && c.scope_key !== '__default__' && tokens.includes(c.scope_key.toLowerCase()),
    );
    const platformDefault = this.getOrBuildPlatformDefaultUserRecord();
    const chosenUser = personal || platformDefault;
    const userToml = chosenUser.inject_enabled ? chosenUser.raw_toml : null;

    const repoCfg = repoBranchId
      ? configs.find((c) => c.scope_type === 'REPO' && c.scope_key === repoBranchId)
      : undefined;
    if (!repoCfg || repoCfg.override_mode === 'DISABLED') {
      return {
        userToml,
        repoToml: null,
        repoOverrideMode: repoCfg?.override_mode || 'DISABLED',
      };
    }
    return {
      userToml,
      repoToml: repoCfg.raw_toml,
      repoOverrideMode: repoCfg.override_mode,
    };
  }
}

export const db = new SecGuardStore();
