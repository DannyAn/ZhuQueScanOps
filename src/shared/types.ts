export type FindingStatus =
  | 'OPEN'
  | 'CONFIRMED_TP'
  | 'CONFIRMED_FP'
  | 'INHERITED_FP'
  | 'FIXED';

export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';

export type FpReasonCategory =
  | 'macro_contract'
  | 'caller_invariant'
  | 'unreachable_branch'
  | 'custom_allocator'
  | 'hardware_mmio'
  | 'sanitized_upstream'
  | 'other';

export const FP_REASON_LABELS: Record<FpReasonCategory, { label: string; description: string }> = {
  macro_contract: {
    label: '宏展开契约 (macro_contract)',
    description: 'ASSERT / BUG_ON / LIKELY 等编译宏已确保前置条件成立',
  },
  caller_invariant: {
    label: '调用方前置不变量 (caller_invariant)',
    description: '跨翻译单元或上层调用栈已校验指针/长度边界',
  },
  unreachable_branch: {
    label: '不可达分支 (unreachable_branch)',
    description: '受限于编译选项宏、状态机互斥或配置常量，路径实际不可达',
  },
  custom_allocator: {
    label: '自定义内存池契约 (custom_allocator)',
    description: '项目自定义 slab/arena 分配器生命周期导致误报 UAF 或泄漏',
  },
  hardware_mmio: {
    label: '硬件寄存器 / MMIO (hardware_mmio)',
    description: '底层驱动对固定物理地址或 DMA 缓冲区指针解引用',
  },
  sanitized_upstream: {
    label: '上游已净化校验 (sanitized_upstream)',
    description: '入口层已完成长度截断或格式转义，污点路径实际已阻断',
  },
  other: {
    label: '其他误报归因 (other)',
    description: '其他特定业务语义导致的误报场景',
  },
};

export type DtsTicketStatus = 'OPEN' | 'IN_PROGRESS' | 'RESOLVED' | 'CLOSED';

export type ScanTriggerMode = 'SCHEDULED_WORKER' | 'CI_PUSH' | 'MANUAL_UPLOAD' | 'PRECHECK_SKIP';

export type ScanRunStatus = 'COMPLETED' | 'SKIPPED_UNCHANGED' | 'FAILED';

export type GitProvider =
  | 'OPEN_ZONE'
  | 'CODEHUB_YELLOW'
  | 'CODEHUB_GREEN'
  | 'GITLAB'
  | 'GITHUB'
  | 'GITEE'
  | 'SELF_HOSTED';

export const GIT_PROVIDER_META: Record<
  GitProvider,
  { label: string; defaultDomain: string }
> = {
  OPEN_ZONE: { label: 'Open (开放区)', defaultDomain: 'open.test.com' },
  CODEHUB_YELLOW: { label: 'CodeHub (黄区)', defaultDomain: 'codehub-y.test.com' },
  CODEHUB_GREEN: { label: 'CodeHub (绿区)', defaultDomain: 'codehub-g.test.com' },
  GITLAB: { label: 'GitLab', defaultDomain: 'gitlab.internal.corp' },
  GITHUB: { label: 'GitHub', defaultDomain: 'github.com' },
  GITEE: { label: 'Gitee 企业版', defaultDomain: 'gitee.com' },
  SELF_HOSTED: { label: '自建 Git / Gerrit', defaultDomain: 'git.internal.corp' },
};

export interface GitTokenRecord {
  id: string;
  name: string;
  provider: GitProvider;
  host_domain: string;
  username: string;
  masked_token: string;
  encrypted_secret: string;
  scope: string;
  created_at: string;
  last_used_at: string | null;
}

export interface GitTokenPublic {
  id: string;
  name: string;
  provider: GitProvider;
  host_domain: string;
  username: string;
  masked_token: string;
  scope: string;
  created_at: string;
  last_used_at: string | null;
}

export type ComputeAccountTier = 'DEV_DEFAULT' | 'TEAM_SHARED' | 'DEDICATED';

export type ComputeAccountStatus = 'ACTIVE' | 'QUOTA_EXHAUSTED' | 'DISABLED';

export type ComputeResolveMode =
  | 'REPO_BOUND'
  | 'TEAM_POOL'
  | 'GLOBAL_DEFAULT'
  | 'UNCONFIGURED';

export interface ComputeAccount {
  id: string;
  name: string;
  account_tier: ComputeAccountTier;
  provider: string;
  model_name: string;
  api_base_url: string;
  owner_name: string;
  team_name: string;
  masked_api_key: string;
  ssh_host: string;
  ssh_port: number;
  ssh_username: string;
  masked_ssh_password: string;
  agent_cli: AgentCliType;
  secguard_bin: string;
  ssh_work_dir: string;
  ssh_verified_at: string | null;
  ssh_probe_summary: string | null;
  max_concurrency: number;
  active_slots: number;
  daily_quota_limit: number;
  used_today: number;
  status: ComputeAccountStatus;
  is_default: boolean;
  bound_repo_count: number;
  note: string;
  last_used_at: string | null;
  created_at: string;
}

export interface ComputeAccountRecord extends Omit<ComputeAccount, 'active_slots' | 'bound_repo_count'> {
  encrypted_secret: string;
  encrypted_ssh_password: string;
}

export interface RepoBranch {
  id: string;
  repo_name: string;
  subsystem: string;
  git_url: string;
  branch: string;
  version_code: string;
  dev_owner: string;
  security_owner: string;
  dts_project_key: string;
  dts_default_assignee: string;
  token_id: string | null;
  compute_account_id?: string | null;
  auto_dts_enabled: boolean;
  auto_dts_min_severity: Severity;
  scan_cron: string;
  last_commit_sha: string;
  last_scan_id: string | null;
  last_scan_at: string | null;
  last_scan_status: ScanRunStatus | null;
  ci_push_enabled: boolean;
  inherited_from_version?: string | null;
  inherited_from_repo_branch_id?: string | null;
  inherited_at?: string | null;
  created_at: string;
}

export interface ScanRun {
  id: string;
  repo_branch_id: string;
  repo_name: string;
  branch: string;
  version_code: string;
  commit_sha: string;
  previous_commit_sha: string | null;
  trigger_mode: ScanTriggerMode;
  status: ScanRunStatus;
  total_reported: number;
  new_open_count: number;
  inherited_fp_count: number;
  fixed_count: number;
  auto_dts_count: number;
  duration_ms: number;
  summary_note: string;
  created_at: string;
}

export interface Finding {
  id: string;
  repo_branch_id: string;
  repo_name: string;
  branch: string;
  version_code: string;
  fingerprint: string;
  rule_id: string;
  severity: Severity;
  file_path: string;
  start_line: number;
  end_line: number;
  function_name: string;
  message: string;
  code_snippet: string;
  agent_reasoning: string;
  status: FindingStatus;
  fp_reason_category: FpReasonCategory | null;
  triage_note: string;
  triaged_by: string | null;
  triaged_at: string | null;
  inherited_from_scan_id: string | null;
  first_seen_scan_id: string;
  last_seen_scan_id: string;
  dts_ticket_id: string | null;
  created_at: string;
  updated_at: string;
}

export interface FpLedgerEntry {
  id: string;
  repo_name: string;
  branch: string;
  fingerprint: string;
  rule_id: string;
  file_path: string;
  function_name: string;
  fp_reason_category: FpReasonCategory;
  triage_note: string;
  triaged_by: string;
  source_scan_id: string;
  hit_count: number;
  created_at: string;
  last_inherited_at: string | null;
}

export interface DtsTicket {
  id: string;
  ticket_key: string;
  finding_id: string;
  repo_branch_id: string;
  repo_name: string;
  branch: string;
  version_code: string;
  project_key: string;
  assignee: string;
  reporter: string;
  priority: 'P0' | 'P1' | 'P2' | 'P3';
  status: DtsTicketStatus;
  title: string;
  description: string;
  rule_id: string;
  file_path: string;
  start_line: number;
  created_at: string;
  updated_at: string;
}

export interface DtsSettings {
  api_base_url: string;
  default_project_key: string;
  masked_api_token: string;
  encrypted_api_token: string;
  auto_submit_enabled: boolean;
  webhook_mode: 'INTERNAL_LEDGER' | 'EXTERNAL_API';
  updated_at: string;
}

export interface VersionSummary {
  version_code: string;
  repo_count: number;
  total_findings: number;
  open_count: number;
  confirmed_tp_count: number;
  confirmed_fp_count: number;
  inherited_fp_count: number;
  fixed_count: number;
  dts_ticket_count: number;
  dts_open_count: number;
  skipped_unchanged_runs: number;
  triage_completion_rate: number;
}

export interface RepoMatrixRow extends RepoBranch {
  token_name: string | null;
  compute_account_name?: string | null;
  effective_compute_account_id?: string | null;
  effective_compute_account_name?: string | null;
  effective_compute_owner?: string | null;
  compute_resolve_mode?: ComputeResolveMode;
  total_findings: number;
  open_count: number;
  confirmed_tp_count: number;
  confirmed_fp_count: number;
  inherited_fp_count: number;
  fixed_count: number;
  dts_ticket_count: number;
  critical_open_count: number;
  active_task_id?: string | null;
  active_task_status?: ScanTaskStatus | null;
}

export type SkillDomainCategory =
  | 'MEMORY_SAFETY'
  | 'BOUNDS_ARITHMETIC'
  | 'CONCURRENCY_SIGNAL'
  | 'INJECTION_CRYPTO'
  | 'CONTRACT_RESOURCE';

export const SKILL_DOMAIN_LABELS: Record<
  SkillDomainCategory,
  { label: string; shortLabel: string; description: string }
> = {
  MEMORY_SAFETY: {
    label: '内存与指针生命周期',
    shortLabel: '内存指针',
    description: '空指针、UAF、双重/非法释放、内存泄漏、栈逃逸与未初始化使用',
  },
  BOUNDS_ARITHMETIC: {
    label: '缓冲区与算术边界',
    shortLabel: '边界算术',
    description: '缓冲区溢出、越界读写、无界拷贝、整数溢出、符号比较与 sizeof 误用',
  },
  CONCURRENCY_SIGNAL: {
    label: '并发、锁与信号安全',
    shortLabel: '并发信号',
    description: '自旋锁/互斥锁死锁、并发竞态与异步信号处理非安全调用',
  },
  INJECTION_CRYPTO: {
    label: '注入、密钥与加密安全',
    shortLabel: '注入密码',
    description: '命令注入、格式化字符串、路径穿越、弱密码算法与硬编码密钥',
  },
  CONTRACT_RESOURCE: {
    label: '类型、契约与资源管理',
    shortLabel: '契约资源',
    description: '参数类型失配、数据表示对齐、隐式契约、资源泄漏、穿透与高危函数',
  },
};

export type SkillExecutionMode = 'ENFORCED' | 'SHADOW' | 'DISABLED';

export interface AgentSkillConfig {
  skill_id: string;
  mode: SkillExecutionMode;
  confidence_threshold: number;
  custom_prompt_hint: string;
  treesitter_exempt_macros: string[];
  updated_at: string;
  updated_by: string;
}

export interface RuleAnalyticsRow {
  skill_id: string;
  skill_name: string;
  rule_id: string;
  domain: SkillDomainCategory;
  cwe_ids: string[];
  default_severity: Severity;
  summary: string;
  treesitter_stage: string;
  agent_skill_stage: string;
  mode: SkillExecutionMode;
  confidence_threshold: number;
  custom_prompt_hint: string;
  treesitter_exempt_macros: string[];
  updated_at: string;
  updated_by: string;
  total_findings: number;
  open_count: number;
  confirmed_tp_count: number;
  confirmed_fp_count: number;
  inherited_fp_count: number;
  fp_rate: number;
  top_fp_category: FpReasonCategory | null;
  category_breakdown: Array<{
    category: FpReasonCategory;
    count: number;
    percentage: number;
  }>;
  tuning_recommendation: string;
}

// --- Version Asset Inheritance ---

export interface InheritDraftItem {
  source_repo_branch_id: string;
  repo_name: string;
  subsystem: string;
  git_url: string;
  source_branch: string;
  target_branch: string;
  dev_owner: string;
  security_owner: string;
  dts_project_key: string;
  dts_default_assignee: string;
  token_id: string | null;
  token_name: string | null;
  compute_account_id?: string | null;
  scan_cron: string;
  auto_dts_enabled: boolean;
  auto_dts_min_severity: Severity;
  ci_push_enabled: boolean;
}

export interface InheritPrecheckItem {
  source_repo_branch_id: string;
  repo_name: string;
  git_url: string;
  source_branch: string;
  target_branch: string;
  valid: boolean;
  issues: string[];
}

export interface InheritPrecheckResult {
  ready: boolean;
  source_version: string;
  target_version: string;
  target_version_exists: boolean;
  total_count: number;
  valid_count: number;
  error_count: number;
  global_errors: string[];
  items: InheritPrecheckItem[];
}

export interface VersionInheritanceResultItem {
  repo_name: string;
  git_url: string;
  source_branch: string;
  target_branch: string;
  source_repo_branch_id: string;
  new_repo_branch_id: string | null;
  status: 'CREATED' | 'FAILED';
  reason?: string;
}

export interface VersionInheritanceRecord {
  id: string;
  source_version: string;
  target_version: string;
  total_requested: number;
  created_count: number;
  failed_count: number;
  status: 'COMPLETED' | 'PARTIAL_FAILED' | 'FAILED';
  created_by: string;
  created_at: string;
  results: VersionInheritanceResultItem[];
}

// --- AI Agent Scan Tasks & Schedules ---

export type ScanExecutionMode = 'MANUAL' | 'BATCH' | 'SCHEDULED';

export type ScanTaskStatus =
  | 'PENDING'
  | 'QUEUED'
  | 'RUNNING'
  | 'SUCCEEDED'
  | 'PARTIAL_FAILED'
  | 'FAILED'
  | 'CANCELLED';

export type ScanExecutionPhase =
  | 'QUEUED'
  | 'GIT_CLONE'
  | 'AGENT_MODEL_SWITCH'
  | 'SECGUARD_SCAN'
  | 'SARIF_COLLECT'
  | 'COMPLETED'
  | 'FAILED'
  | 'CANCELLED';

export interface ScanTargetSnapshot {
  git_url: string;
  branch: string;
  version_code: string;
  commit_sha_at_creation: string;
  captured_at: string;
}

export interface ScanTask {
  id: string;
  task_name: string;
  is_batch_parent: boolean;
  parent_task_id: string | null;
  schedule_id: string | null;
  execution_mode: ScanExecutionMode;
  status: ScanTaskStatus;
  version_code: string;
  repo_branch_id: string | null;
  repo_name: string;
  git_url: string;
  target_branch: string;
  target_snapshot?: ScanTargetSnapshot | null;
  token_id: string | null;
  token_name: string | null;
  compute_account_id?: string | null;
  compute_account_name?: string | null;
  compute_resolve_mode?: ComputeResolveMode | null;
  scan_run_id: string | null;
  previous_scan_run_id?: string | null;
  findings_total_reported?: number | null;
  findings_new_open?: number | null;
  findings_inherited_fp?: number | null;
  findings_fixed?: number | null;
  total_subtasks: number;
  completed_subtasks: number;
  failed_subtasks: number;
  cancelled_subtasks: number;
  retry_count: number;
  max_retries: number;
  concurrency_limit?: number;
  timeout_minutes?: number;
  timeout_at?: string | null;
  duration_ms?: number | null;
  execution_backend: 'QUEUE_ADAPTER' | 'SSH_CONTAINER' | 'SARIF_CALLBACK';
  assigned_worker_id?: string | null;
  assigned_container?: string | null;
  ssh_host?: string | null;
  agent_cli?: AgentCliType | null;
  execution_phase?: ScanExecutionPhase | null;
  remote_pid?: number | null;
  remote_work_dir?: string | null;
  log_offset?: number;
  force_full_scan?: boolean;
  last_heartbeat_at?: string | null;
  execution_log_tail?: string | null;
  status_message: string;
  error_message: string | null;
  created_by: string;
  created_at: string;
  started_at: string | null;
  completed_at: string | null;
}

export interface ScanTaskLogsResponse {
  task_id: string;
  status: ScanTaskStatus;
  execution_phase: ScanExecutionPhase | null;
  execution_backend: string;
  ssh_host: string | null;
  agent_cli: AgentCliType | null;
  remote_pid: number | null;
  log_content: string;
  log_bytes: number;
  updated_at: string;
}

export interface ComputeSshProbeResult {
  account_id: string;
  ssh_host: string;
  ssh_port: number;
  agent_cli: AgentCliType;
  reachable: boolean;
  probed_at: string;
  message: string;
  capabilities: {
    os_arch?: string;
    has_git?: boolean;
    has_agent_cli?: boolean;
    agent_cli_path?: string;
    has_secguard?: boolean;
    work_dir_writable?: boolean;
    disk_free_gb?: number | null;
  };
}

export interface ScanTaskPrecheckItem {
  repo_branch_id: string;
  repo_name: string;
  version_code: string;
  branch: string;
  git_url: string;
  eligible: boolean;
  status: 'READY' | 'RUNNING_CONFLICT' | 'INVALID';
  reason?: string;
  active_task_id?: string | null;
}

export interface ScanTaskPrecheckResult {
  total_selected: number;
  submittable_count: number;
  running_conflict_count: number;
  invalid_count: number;
  items: ScanTaskPrecheckItem[];
}

export type ScheduleFrequency = 'DAILY' | 'WEEKLY' | 'CUSTOM_CRON';

export type OverlapPolicy = 'SKIP_IF_RUNNING' | 'QUEUE_AFTER_CURRENT';

export interface ScanSchedule {
  id: string;
  name: string;
  scope_type: 'SINGLE_REPO' | 'VERSION_ALL';
  version_code: string;
  repo_branch_id: string | null;
  repo_name: string | null;
  target_branch: string | null;
  frequency: ScheduleFrequency;
  cron_expression: string;
  run_time: string;
  day_of_week: number;
  timezone: string;
  enabled: boolean;
  concurrency_limit: number;
  timeout_minutes: number;
  stagger_seconds: number;
  overlap_policy: OverlapPolicy;
  max_retries: number;
  last_run_at: string | null;
  next_run_at: string | null;
  last_task_id: string | null;
  last_triggered_slot?: string | null;
  created_by: string;
  created_at: string;
  updated_at: string;
}

export interface SchedulerStatusInfo {
  running: boolean;
  engine_type: 'BACKEND_PERSISTENT_LOOP';
  tick_interval_seconds: number;
  last_tick_at: string | null;
  recovered_on_boot_at: string | null;
  recovered_running_tasks: number;
  timed_out_tasks_marked: number;
  active_schedules_count: number;
  max_global_concurrency: number;
  active_running_slots: number;
  queued_waiting_count: number;
  worker_adapter_connected: boolean;
  ssh_ready_accounts_count?: number;
  ssh_active_tasks_count?: number;
  online_workers_count?: number;
  total_worker_slots?: number;
  busy_worker_slots?: number;
  pending_worker_endpoints: string[];
}

export interface OvernightBatchItem {
  batch_id: string;
  batch_name: string;
  schedule_id: string | null;
  schedule_name: string | null;
  version_code: string;
  status: ScanTaskStatus;
  total_repos: number;
  succeeded_count: number;
  failed_count: number;
  running_or_queued_count: number;
  total_reported_findings: number;
  new_open_findings: number;
  inherited_fp_findings: number;
  fixed_findings: number;
  previous_batch_id: string | null;
  previous_reported_findings: number | null;
  delta_reported_vs_previous: number | null;
  started_at: string | null;
  completed_at: string | null;
  duration_ms: number | null;
  failed_repos: Array<{
    task_id: string;
    repo_branch_id: string | null;
    repo_name: string;
    target_branch: string;
    error_message: string | null;
    retry_count: number;
    max_retries: number;
  }>;
  attention_repos: Array<{
    task_id: string;
    repo_branch_id: string | null;
    repo_name: string;
    target_branch: string;
    total_reported: number;
    new_open_count: number;
    inherited_fp_count: number;
    fixed_count: number;
    previous_reported: number | null;
    delta_vs_previous: number | null;
    scan_run_id: string | null;
  }>;
}

export interface OvernightScanDigest {
  generated_at: string;
  window_label: string;
  versions_scanned: string[];
  total_batches: number;
  total_repos: number;
  succeeded_repos: number;
  failed_repos: number;
  running_or_queued_repos: number;
  total_reported_findings: number;
  new_open_findings: number;
  inherited_fp_findings: number;
  fixed_findings: number;
  batches: OvernightBatchItem[];
}

// --- Alert Notifications ---

export type AlertNotificationCategory =
  | 'CRITICAL_FINDING'
  | 'SCAN_FAILED'
  | 'SCHEDULE_MISSED'
  | 'DTS_FAILED'
  | 'CREDENTIAL_ALERT'
  | 'SYSTEM';

export type AlertNotificationSeverity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'INFO';

export type AlertNotificationStatus = 'UNREAD' | 'READ' | 'ACKNOWLEDGED';

export interface AlertNotification {
  id: string;
  category: AlertNotificationCategory;
  severity: AlertNotificationSeverity;
  title: string;
  message: string;
  source_type: string;
  source_id: string | null;
  version_code: string | null;
  repo_branch_id: string | null;
  target_route: string;
  dedup_key?: string | null;
  status: AlertNotificationStatus;
  acknowledged_by: string | null;
  acknowledged_at: string | null;
  created_at: string;
}

// --- Audit Operation Logs (Read-Only) ---

export type AuditModule =
  | 'ASSET'
  | 'CREDENTIAL'
  | 'SCANNING'
  | 'DEFECT'
  | 'RULE'
  | 'SYSTEM'
  | 'AUTH';

export type AuditResult = 'SUCCESS' | 'FAILED' | 'DENIED';

export interface AuditLogEntry {
  id: string;
  actor: string;
  actor_role: string;
  action: string;
  action_label: string;
  module: AuditModule;
  target_type: string;
  target_id: string;
  target_name: string;
  result: AuditResult;
  client_ip: string;
  request_path: string;
  summary: string;
  before_state: Record<string, unknown> | null;
  after_state: Record<string, unknown> | null;
  created_at: string;
}

// --- Enterprise Employee Auth & Dynamic Repo-Owner RBAC ---

export type PlatformRole = 'ADMIN' | 'SECURITY_ENGINEER' | 'AUDITOR' | 'VIEWER';

export type AuthSource = 'LOCAL_DEV' | 'OIDC' | 'OAUTH2' | 'TRUSTED_HEADER' | 'ENTERPRISE_SYNC';

export interface PlatformMember {
  id: string;
  username: string;
  display_name: string;
  email: string;
  department: string;
  emp_no: string;
  role: PlatformRole;
  auth_source: AuthSource;
  enabled: boolean;
  note: string;
  owned_repo_ids?: string[];
  owned_repo_names?: string[];
  last_login_at: string | null;
  created_at: string;
  updated_at: string;
}

export interface AuthenticatedUser {
  user_id: string;
  username: string;
  display_name: string;
  email: string;
  department: string;
  emp_no: string;
  role: PlatformRole;
  roles: string[];
  auth_source: AuthSource;
}

export interface EffectivePermissions {
  can_manage_system: boolean;
  can_manage_assets: boolean;
  can_manage_skills: boolean;
  can_view_audit_logs: boolean;
  can_execute_any_scan: boolean;
  executable_repo_ids: string[];
  owned_repo_ids: string[];
  owned_repo_count: number;
  is_read_only_viewer: boolean;
}

export interface DevSwitchableIdentity {
  username: string;
  display_name: string;
  department: string;
  role: PlatformRole;
  owned_repo_count: number;
  description: string;
}

export interface AuthMeResponse {
  sso_enabled: boolean;
  sso_provider: string;
  sso_login_url: string;
  authenticated: boolean;
  user: AuthenticatedUser | null;
  permissions: EffectivePermissions;
  dev_switchable_users?: DevSwitchableIdentity[];
}

export interface GitProbeResult {
  repo_branch_id: string;
  repo_name: string;
  branch: string;
  git_url: string;
  reachable: boolean;
  remote_commit_sha: string | null;
  recorded_commit_sha: string;
  changed_vs_recorded: boolean;
  baseline_updated: boolean;
  message: string;
}

// --- Fixed Container Runner Pool & Dispatch ---

export type ContainerWorkerDispatchMode = 'PULL_WORKER' | 'DOCKER_EXEC';

export type ContainerWorkerStatus = 'ONLINE' | 'BUSY' | 'OFFLINE' | 'DISABLED';

export type AgentCliType = 'codeagent' | 'opencode' | 'claude' | 'secguard-only';

export interface ContainerWorkerCapabilities {
  has_git?: boolean;
  has_secguard?: boolean;
  has_agent_cli?: boolean;
  agent_version?: string;
  disk_free_gb?: number | null;
}

export interface ContainerWorker {
  id: string;
  name: string;
  container_name: string;
  host_label: string;
  dispatch_mode: ContainerWorkerDispatchMode;
  agent_cli: AgentCliType;
  secguard_bin: string;
  workspace_root: string;
  max_concurrency: number;
  active_task_count: number;
  current_task_ids: string[];
  status: ContainerWorkerStatus;
  enabled: boolean;
  labels: string[];
  capabilities: ContainerWorkerCapabilities;
  last_heartbeat_at: string | null;
  last_probe_at?: string | null;
  last_error: string | null;
  created_at: string;
  updated_at: string;
}

// --- Two-Tier secguard-clang TOML Configuration (~/.codeagent/secguard.toml + .codeagent/secguard-clang/secguard.toml) ---

export type SecguardTomlScope = 'USER' | 'REPO';

export type SecguardRepoOverrideMode = 'PLATFORM_OVERWRITE' | 'FALLBACK_IF_MISSING' | 'DISABLED';

export interface SecguardTomlStructured {
  trusted_macros: {
    names: string[];
  };
  iterator_macros: {
    macros: Record<string, number[]>;
  };
  banned_functions: {
    names: string[];
  };
  exclude: {
    paths: string[];
  };
  disabled_types: {
    types: string[];
  };
  allocators: {
    names: string[];
  };
  deallocators: {
    names: string[];
  };
  ownership_transfer_calls: {
    names: string[];
  };
  nullability: {
    non_null_returns: {
      names: string[];
    };
  };
  integer_overflow: {
    truncating_wrappers: Record<string, number>;
  };
  uninit: {
    initialization_macros: string[];
  };
  scan: {
    skip_detectors: string[];
    memory_pressure_enabled: boolean;
    memory_high_watermark_mb: number;
    memory_low_watermark_mb: number;
    max_cached_trees: number;
    cfg_cache_max_entries: number;
    cfg_cache_max_total_nodes: number;
    go_mem_limit_mb: number;
    go_gc_percent: number;
    sqlite_cache_mb: number;
    sqlite_mmap_mb: number;
    graph_builders_concurrency: number;
    detector_concurrency: number;
    plan_concurrency: number;
  };
}

export interface SecguardTomlRecord {
  id: string;
  scope_type: SecguardTomlScope;
  scope_key: string;
  override_mode: SecguardRepoOverrideMode;
  inject_enabled: boolean;
  raw_toml: string;
  structured: SecguardTomlStructured;
  updated_at: string;
  updated_by: string;
}

export interface SecguardUserTomlBundle {
  target_path: string;
  platform_default: SecguardTomlRecord & { customized: boolean };
  personal: SecguardTomlRecord & { customized: boolean };
  effective_user: SecguardTomlRecord;
  can_edit_personal: boolean;
  can_edit_platform_default: boolean;
}

export interface SecguardRepoTomlBundle {
  target_path: string;
  repo: {
    id: string;
    repo_name: string;
    branch: string;
    version_code: string;
    subsystem: string;
    dev_owner: string;
    security_owner: string;
  };
  repo_config: SecguardTomlRecord & { customized: boolean };
  effective_user_config: SecguardTomlRecord;
  merged_preview: {
    effective_toml: string;
    effective_structured: SecguardTomlStructured;
    overridden_keys: string[];
  };
  can_edit: boolean;
}

export interface SecguardRepoTomlOverviewRow {
  repo_branch_id: string;
  repo_name: string;
  branch: string;
  version_code: string;
  subsystem: string;
  dev_owner: string;
  security_owner: string;
  customized: boolean;
  override_mode: SecguardRepoOverrideMode;
  exclude_paths_count: number;
  disabled_types_count: number;
  skip_detectors_count: number;
  contracts_count: number;
  memory_pressure_enabled: boolean;
  updated_at: string | null;
  updated_by: string | null;
  can_edit: boolean;
}
