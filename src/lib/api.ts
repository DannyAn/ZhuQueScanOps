import type {
  AgentCliType,
  AlertNotification,
  AuditLogEntry,
  AuthMeResponse,
  AuthSource,
  ComputeAccount,
  ComputeAccountStatus,
  ComputeAccountTier,
  ComputeSshProbeResult,
  DtsSettings,
  DtsTicket,
  DtsTicketStatus,
  Finding,
  FpLedgerEntry,
  FpReasonCategory,
  GitProbeResult,
  GitProvider,
  GitTokenPublic,
  InheritPrecheckResult,
  OverlapPolicy,
  OvernightScanDigest,
  PlatformMember,
  PlatformRole,
  RepoBranch,
  RepoMatrixRow,
  RuleAnalyticsRow,
  ScanExecutionMode,
  ScanRun,
  ScanSchedule,
  ScanTask,
  ScanTaskLogsResponse,
  ScanTaskPrecheckResult,
  ScheduleFrequency,
  SchedulerStatusInfo,
  SecguardRepoOverrideMode,
  SecguardRepoTomlBundle,
  SecguardRepoTomlOverviewRow,
  SecguardTomlStructured,
  SecguardUserTomlBundle,
  Severity,
  SkillExecutionMode,
  VersionInheritanceRecord,
  VersionSummary,
} from '../shared/types';

export interface OverviewResponse {
  versions: VersionSummary[];
  matrix: RepoMatrixRow[];
  rules: RuleAnalyticsRow[];
  recent_scans: ScanRun[];
  fp_ledger_count: number;
  token_count: number;
}

export interface EnrichedFinding extends Finding {
  dev_owner: string;
  dts_project_key: string;
  dts_default_assignee: string;
  dts_ticket: DtsTicket | null;
}

let activeAuthToken: string | null = null;

export function setAuthToken(token: string | null) {
  activeAuthToken = token;
}

export function getAuthToken(): string | null {
  return activeAuthToken;
}

async function request<T>(url: string, options?: RequestInit): Promise<T> {
  const headers = new Headers(options?.headers || undefined);
  if (!(options?.body instanceof FormData) && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }
  if (activeAuthToken && !headers.has('Authorization')) {
    headers.set('Authorization', `Bearer ${activeAuthToken}`);
  }
  const res = await fetch(url, {
    ...options,
    headers,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.error || `请求失败 (${res.status})`);
  }
  return data as T;
}

export const api = {
  getOverview(version?: string) {
    const q = version ? `?version=${encodeURIComponent(version)}` : '';
    return request<OverviewResponse>(`/api/overview${q}`);
  },

  getRepos(version?: string, search?: string) {
    const params = new URLSearchParams();
    if (version) params.set('version', version);
    if (search) params.set('search', search);
    const qs = params.toString();
    return request<{ repos: RepoMatrixRow[] }>(`/api/repos${qs ? `?${qs}` : ''}`);
  },

  createRepo(payload: Partial<RepoBranch>) {
    return request<{ repo: RepoBranch }>('/api/repos', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  },

  updateRepo(id: string, payload: Partial<RepoBranch>) {
    return request<{ repo: RepoBranch }>(`/api/repos/${encodeURIComponent(id)}`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
    });
  },

  deleteRepo(id: string) {
    return request<{ deleted: boolean }>(`/api/repos/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    });
  },

  importRepos(format: 'yaml' | 'csv', content: string) {
    return request<{
      total_processed: number;
      created: number;
      updated: number;
      errors: string[];
    }>('/api/repos/import', {
      method: 'POST',
      body: JSON.stringify({ format, content }),
    });
  },

  getFindings(params: {
    version?: string;
    repo_branch_id?: string;
    status?: string;
    severity?: string;
    rule_id?: string;
    search?: string;
    limit?: number;
  }) {
    const qs = new URLSearchParams();
    Object.entries(params).forEach(([k, v]) => {
      if (v !== undefined && v !== '') qs.set(k, String(v));
    });
    return request<{ total: number; findings: EnrichedFinding[] }>(
      `/api/findings?${qs.toString()}`,
    );
  },

  triageFinding(
    id: string,
    payload: {
      action: 'CONFIRM_TP' | 'MARK_FP' | 'REOPEN';
      fp_reason_category?: FpReasonCategory;
      triage_note?: string;
      triaged_by?: string;
    },
  ) {
    return request<{ finding: Finding }>(`/api/findings/${encodeURIComponent(id)}/triage`, {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  },

  batchTriage(payload: {
    finding_ids: string[];
    action: 'CONFIRM_TP' | 'MARK_FP' | 'REOPEN';
    fp_reason_category?: FpReasonCategory;
    triage_note?: string;
    triaged_by?: string;
  }) {
    return request<{ updated_count: number }>('/api/findings/batch-triage', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  },

  createDtsTicket(
    findingId: string,
    payload: {
      assignee?: string;
      project_key?: string;
      priority?: 'P0' | 'P1' | 'P2' | 'P3';
      title?: string;
      description?: string;
      reporter?: string;
    },
  ) {
    return request<{ ticket: DtsTicket }>(`/api/findings/${encodeURIComponent(findingId)}/dts`, {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  },

  batchCreateDts(payload: {
    finding_ids: string[];
    assignee?: string;
    project_key?: string;
    priority?: 'P0' | 'P1' | 'P2' | 'P3';
    reporter?: string;
  }) {
    return request<{ created_count: number; tickets: DtsTicket[] }>('/api/findings/batch-dts', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  },

  getDtsTickets(version?: string, status?: string) {
    const qs = new URLSearchParams();
    if (version) qs.set('version', version);
    if (status) qs.set('status', status);
    return request<{ tickets: DtsTicket[] }>(`/api/dts?${qs.toString()}`);
  },

  updateDtsTicket(id: string, payload: { status?: DtsTicketStatus; assignee?: string }) {
    return request<{ ticket: DtsTicket }>(`/api/dts/${encodeURIComponent(id)}`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
    });
  },

  uploadSarifFile(formData: FormData) {
    return request<{
      scan_run: ScanRun;
      new_open_count: number;
      inherited_fp_count: number;
      fixed_count: number;
      auto_dts_count: number;
    }>('/api/scans/upload-sarif', {
      method: 'POST',
      body: formData,
    });
  },

  runPrecheckBatch(payload: {
    version_code?: string;
    repo_branch_ids?: string[];
    probe_live_git?: boolean;
    changed_ratio?: number;
  }) {
    return request<{
      checked_count: number;
      skipped_count: number;
      scanned_count: number;
      estimated_tokens_saved: number;
      skipped_runs: ScanRun[];
      scanned_runs: ScanRun[];
    }>('/api/scans/precheck-batch', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  },

  getTokensAndSettings() {
    return request<{
      tokens: GitTokenPublic[];
      dts_settings: Omit<DtsSettings, 'encrypted_api_token'>;
    }>('/api/tokens');
  },

  createToken(payload: {
    name: string;
    provider: GitProvider;
    host_domain: string;
    username: string;
    raw_token: string;
    scope: string;
  }) {
    return request<{ token: GitTokenPublic }>('/api/tokens', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  },

  deleteToken(id: string) {
    return request<{ deleted: boolean }>(`/api/tokens/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    });
  },

  updateDtsSettings(payload: {
    api_base_url?: string;
    default_project_key?: string;
    raw_api_token?: string;
    auto_submit_enabled?: boolean;
    webhook_mode?: 'INTERNAL_LEDGER' | 'EXTERNAL_API';
  }) {
    return request<{ dts_settings: Omit<DtsSettings, 'encrypted_api_token'> }>(
      '/api/settings/dts',
      {
        method: 'PUT',
        body: JSON.stringify(payload),
      },
    );
  },

  getRuleAnalytics(version?: string) {
    const q = version ? `?version=${encodeURIComponent(version)}` : '';
    return request<{
      rules: RuleAnalyticsRow[];
      fp_ledger: FpLedgerEntry[];
      override_yaml: string;
    }>(`/api/analytics/rules${q}`);
  },

  getSkills(version?: string) {
    const q = version ? `?version=${encodeURIComponent(version)}` : '';
    return request<{
      skills: RuleAnalyticsRow[];
      fp_ledger: FpLedgerEntry[];
      override_yaml: string;
      total_skills: number;
      enforced_count: number;
      shadow_count: number;
      disabled_count: number;
    }>(`/api/skills${q}`);
  },

  updateSkillPolicy(
    skillId: string,
    payload: {
      mode?: SkillExecutionMode;
      confidence_threshold?: number;
      custom_prompt_hint?: string;
      treesitter_exempt_macros?: string[];
    },
  ) {
    return request<{ skill: RuleAnalyticsRow }>(`/api/skills/${encodeURIComponent(skillId)}`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
    });
  },

  getAutomationBundle() {
    return request<{
      sample_yaml: string;
      import_script_py: string;
      worker_script_py: string;
      ci_upload_sh: string;
    }>('/api/automation/bundle');
  },

  // Version Asset Inheritance
  getInheritanceLogs() {
    return request<{ logs: VersionInheritanceRecord[] }>('/api/versions/inheritance-logs');
  },

  precheckVersionInheritance(payload: {
    source_version: string;
    target_version: string;
    items: Array<{
      source_repo_branch_id: string;
      target_branch: string;
      dev_owner?: string;
      dts_project_key?: string;
    }>;
  }) {
    return request<InheritPrecheckResult>('/api/versions/inherit/precheck', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  },

  executeVersionInheritance(payload: {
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
  }) {
    return request<{ record: VersionInheritanceRecord }>('/api/versions/inherit', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  },

  // AI Agent Scan Tasks
  getScanTasks(params?: {
    version?: string;
    execution_mode?: string;
    status?: string;
    kind?: 'all' | 'batches' | 'tasks';
    parent_task_id?: string;
    schedule_id?: string;
    search?: string;
    top_level_only?: boolean;
  }) {
    const qs = new URLSearchParams();
    if (params) {
      Object.entries(params).forEach(([k, v]) => {
        if (v !== undefined && v !== '' && v !== 'all') qs.set(k, String(v));
      });
    }
    const query = qs.toString();
    return request<{
      tasks: ScanTask[];
      stats: {
        total: number;
        pending_or_queued: number;
        running: number;
        succeeded: number;
        partial_failed: number;
        failed: number;
        cancelled: number;
      };
      scheduler_status: SchedulerStatusInfo;
      adapter_info: {
        connected: boolean;
        max_concurrency: number;
        active_running_slots: number;
        queued_waiting_count: number;
        pending_endpoints: string[];
      };
    }>(`/api/scan-tasks${query ? `?${query}` : ''}`);
  },

  getScanTaskDetail(id: string) {
    return request<{ task: ScanTask; subtasks: ScanTask[] }>(
      `/api/scan-tasks/${encodeURIComponent(id)}`,
    );
  },

  precheckScanTasks(payload: { repo_branch_ids?: string[]; version_code?: string }) {
    return request<ScanTaskPrecheckResult>('/api/scan-tasks/precheck', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  },

  createScanTasks(payload: {
    mode: ScanExecutionMode;
    repo_branch_ids?: string[];
    version_code?: string;
    task_name?: string;
    created_by?: string;
    concurrency_limit?: number;
    timeout_minutes?: number;
    force_full_scan?: boolean;
  }) {
    return request<{
      parent_task: ScanTask | null;
      created_tasks: ScanTask[];
      skipped: Array<{ repo_branch_id: string; repo_name: string; branch: string; reason: string }>;
      failed: Array<{ repo_branch_id: string; repo_name: string; branch: string; reason: string }>;
    }>('/api/scan-tasks', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  },

  getScanTaskLogs(id: string) {
    return request<ScanTaskLogsResponse>(
      `/api/scan-tasks/${encodeURIComponent(id)}/logs`,
    );
  },

  cancelScanTask(id: string) {
    return request<{ task: ScanTask }>(`/api/scan-tasks/${encodeURIComponent(id)}/cancel`, {
      method: 'POST',
    });
  },

  retryScanTask(id: string) {
    return request<{ task: ScanTask }>(`/api/scan-tasks/${encodeURIComponent(id)}/retry`, {
      method: 'POST',
    });
  },

  // Scheduler Status & Next-Morning Digest
  getSchedulerStatus() {
    return request<SchedulerStatusInfo>('/api/scheduler/status');
  },

  getScanDigest(version?: string) {
    const q = version ? `?version=${encodeURIComponent(version)}` : '';
    return request<OvernightScanDigest>(`/api/scan-digest${q}`);
  },

  // Scan Schedules
  getScanSchedules(version?: string) {
    const q = version ? `?version=${encodeURIComponent(version)}` : '';
    return request<{ schedules: ScanSchedule[]; scheduler_status?: SchedulerStatusInfo }>(
      `/api/scan-schedules${q}`,
    );
  },

  createScanSchedule(payload: {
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
  }) {
    return request<{ schedule: ScanSchedule }>('/api/scan-schedules', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  },

  updateScanSchedule(
    id: string,
    payload: Partial<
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
  ) {
    return request<{ schedule: ScanSchedule }>(`/api/scan-schedules/${encodeURIComponent(id)}`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
    });
  },

  triggerScanSchedule(id: string) {
    return request<{
      schedule: ScanSchedule;
      parent_task: ScanTask | null;
      created_tasks: ScanTask[];
      skipped: Array<{ repo_branch_id: string; repo_name: string; branch: string; reason: string }>;
      failed: Array<{ repo_branch_id: string; repo_name: string; branch: string; reason: string }>;
    }>(`/api/scan-schedules/${encodeURIComponent(id)}/trigger`, {
      method: 'POST',
    });
  },

  deleteScanSchedule(id: string) {
    return request<{ deleted: boolean }>(`/api/scan-schedules/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    });
  },

  // Alert Notifications
  getNotifications(params?: {
    status?: string;
    severity?: string;
    category?: string;
    version?: string;
    limit?: number;
  }) {
    const qs = new URLSearchParams();
    if (params) {
      Object.entries(params).forEach(([k, v]) => {
        if (v !== undefined && v !== '' && v !== 'all') qs.set(k, String(v));
      });
    }
    const query = qs.toString();
    return request<{
      unread_count: number;
      total: number;
      notifications: AlertNotification[];
    }>(`/api/notifications${query ? `?${query}` : ''}`);
  },

  markNotificationRead(id: string) {
    return request<{ notification: AlertNotification }>(
      `/api/notifications/${encodeURIComponent(id)}/read`,
      { method: 'POST' },
    );
  },

  acknowledgeNotification(id: string, acknowledgedBy?: string) {
    return request<{ notification: AlertNotification }>(
      `/api/notifications/${encodeURIComponent(id)}/acknowledge`,
      {
        method: 'POST',
        body: JSON.stringify(acknowledgedBy ? { acknowledged_by: acknowledgedBy } : {}),
      },
    );
  },

  markAllNotificationsRead() {
    return request<{ updated_count: number }>('/api/notifications/read-all', {
      method: 'POST',
    });
  },

  // Read-Only Security Audit Logs
  getAuditLogs(params?: {
    module?: string;
    result?: string;
    action?: string;
    actor?: string;
    search?: string;
    page?: number;
    page_size?: number;
  }) {
    const qs = new URLSearchParams();
    if (params) {
      Object.entries(params).forEach(([k, v]) => {
        if (v !== undefined && v !== '' && v !== 'ALL') qs.set(k, String(v));
      });
    }
    const query = qs.toString();
    return request<{
      total: number;
      page: number;
      page_size: number;
      logs: AuditLogEntry[];
      stats: {
        total: number;
        success_count: number;
        failed_count: number;
        denied_count: number;
        today_count: number;
      };
    }>(`/api/audit-logs${query ? `?${query}` : ''}`);
  },

  // AI Agent Compute Resource Pool
  getComputeAccounts(params?: {
    tier?: ComputeAccountTier | 'ALL';
    status?: ComputeAccountStatus | 'ALL';
    search?: string;
  }) {
    const qs = new URLSearchParams();
    if (params) {
      Object.entries(params).forEach(([k, v]) => {
        if (v !== undefined && v !== '' && v !== 'ALL') qs.set(k, String(v));
      });
    }
    const query = qs.toString();
    return request<{
      accounts: ComputeAccount[];
      summary: {
        total_accounts: number;
        active_accounts: number;
        dev_default_count: number;
        team_shared_count: number;
        dedicated_count: number;
        exhausted_count: number;
        disabled_count: number;
        total_concurrency: number;
        active_slots: number;
        total_daily_quota: number;
        used_today: number;
        bound_repo_count: number;
        unbound_repo_count: number;
        default_account_id: string | null;
        default_account_name: string | null;
      };
      resolution_policy: string[];
    }>(`/api/compute-accounts${query ? `?${query}` : ''}`);
  },

  createComputeAccount(payload: {
    name: string;
    account_tier: ComputeAccountTier;
    provider: string;
    model_name: string;
    api_base_url: string;
    owner_name: string;
    team_name?: string;
    raw_api_key: string;
    ssh_host?: string;
    ssh_port?: number;
    ssh_username?: string;
    raw_ssh_password?: string;
    agent_cli?: AgentCliType;
    secguard_bin?: string;
    ssh_work_dir?: string;
    max_concurrency?: number;
    daily_quota_limit?: number;
    is_default?: boolean;
    note?: string;
  }) {
    return request<{ account: ComputeAccount }>('/api/compute-accounts', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  },

  updateComputeAccount(
    id: string,
    payload: {
      name?: string;
      account_tier?: ComputeAccountTier;
      provider?: string;
      model_name?: string;
      api_base_url?: string;
      owner_name?: string;
      team_name?: string;
      raw_api_key?: string;
      ssh_host?: string;
      ssh_port?: number;
      ssh_username?: string;
      raw_ssh_password?: string;
      agent_cli?: AgentCliType;
      secguard_bin?: string;
      ssh_work_dir?: string;
      max_concurrency?: number;
      daily_quota_limit?: number;
      status?: ComputeAccountStatus;
      is_default?: boolean;
      note?: string;
    },
  ) {
    return request<{ account: ComputeAccount }>(`/api/compute-accounts/${encodeURIComponent(id)}`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
    });
  },

  probeComputeAccountSsh(id: string) {
    return request<{ probe: ComputeSshProbeResult; account: ComputeAccount }>(
      `/api/compute-accounts/${encodeURIComponent(id)}/probe-ssh`,
      { method: 'POST' },
    );
  },

  setDefaultComputeAccount(id: string) {
    return request<{ account: ComputeAccount }>(
      `/api/compute-accounts/${encodeURIComponent(id)}/set-default`,
      { method: 'POST' },
    );
  },

  resetComputeAccountQuota(id: string) {
    return request<{ account: ComputeAccount }>(
      `/api/compute-accounts/${encodeURIComponent(id)}/reset-quota`,
      { method: 'POST' },
    );
  },

  deleteComputeAccount(id: string) {
    return request<{ deleted: boolean; cleared_repo_count: number }>(
      `/api/compute-accounts/${encodeURIComponent(id)}`,
      { method: 'DELETE' },
    );
  },

  batchAssignComputeAccounts(payload: {
    mode: 'USE_GLOBAL_DEFAULT' | 'USE_TEAM_POOL' | 'AUTO_DEDICATED_1V1' | 'BIND_SPECIFIC';
    scope: 'ALL' | 'VERSION' | 'REPO_IDS';
    version_code?: string;
    repo_branch_ids?: string[];
    compute_account_id?: string;
  }) {
    return request<{
      mode: string;
      updated_count: number;
      assignments: Array<{
        repo_branch_id: string;
        repo_name: string;
        branch: string;
        version_code: string;
        compute_account_id: string | null;
        effective_account_name: string | null;
        resolve_mode: string;
      }>;
    }>('/api/compute-accounts/batch-assign', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  },

  // Enterprise Auth & Access Control
  getAuthMe() {
    return request<AuthMeResponse>('/api/auth/me');
  },

  devSwitchIdentity(username: string) {
    return request<{ token: string } & AuthMeResponse>('/api/auth/dev-switch', {
      method: 'POST',
      body: JSON.stringify({ username }),
    });
  },

  logout() {
    return request<{ ok: boolean }>('/api/auth/logout', { method: 'POST' });
  },

  getMembers(params?: { role?: string; search?: string }) {
    const qs = new URLSearchParams();
    if (params?.role && params.role !== 'ALL') qs.set('role', params.role);
    if (params?.search) qs.set('search', params.search);
    const query = qs.toString();
    return request<{
      members: PlatformMember[];
      stats: {
        total: number;
        admin_count: number;
        sec_eng_count: number;
        auditor_count: number;
        repo_owner_count: number;
        viewer_only_count: number;
      };
      sso_integration: {
        sso_enabled: boolean;
        sso_provider: string;
        trusted_headers: string[];
        admin_allowlist: string[];
      };
    }>(`/api/access/members${query ? `?${query}` : ''}`);
  },

  createMember(payload: {
    username: string;
    display_name: string;
    email?: string;
    department?: string;
    emp_no?: string;
    role: PlatformRole;
    auth_source?: AuthSource;
    enabled?: boolean;
    note?: string;
  }) {
    return request<{ member: PlatformMember }>('/api/access/members', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  },

  updateMember(
    id: string,
    payload: {
      display_name?: string;
      email?: string;
      department?: string;
      emp_no?: string;
      role?: PlatformRole;
      enabled?: boolean;
      note?: string;
    },
  ) {
    return request<{ member: PlatformMember }>(`/api/access/members/${encodeURIComponent(id)}`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
    });
  },

  deleteMember(id: string) {
    return request<{ deleted: boolean; id: string }>(
      `/api/access/members/${encodeURIComponent(id)}`,
      { method: 'DELETE' },
    );
  },

  syncMembersFromRepos() {
    return request<{ created_count: number; created_usernames: string[] }>(
      '/api/access/members/sync-from-repos',
      { method: 'POST' },
    );
  },

  probeRepoGit(id: string, payload?: { update_baseline?: boolean }) {
    return request<GitProbeResult>(`/api/repos/${encodeURIComponent(id)}/probe-git`, {
      method: 'POST',
      body: JSON.stringify(payload || {}),
    });
  },

  // Two-Tier secguard.toml Configuration
  getUserSecguardToml() {
    return request<SecguardUserTomlBundle>('/api/secguard-toml/user');
  },

  saveUserSecguardToml(payload: {
    target_scope: 'PERSONAL' | 'PLATFORM_DEFAULT';
    inject_enabled?: boolean;
    raw_toml?: string;
    structured?: Partial<SecguardTomlStructured>;
  }) {
    return request<SecguardUserTomlBundle>('/api/secguard-toml/user', {
      method: 'PUT',
      body: JSON.stringify(payload),
    });
  },

  resetPersonalSecguardToml() {
    return request<SecguardUserTomlBundle>('/api/secguard-toml/user', {
      method: 'DELETE',
    });
  },

  getRepoTomlOverview(version?: string) {
    const q = version ? `?version=${encodeURIComponent(version)}` : '';
    return request<{ repos: SecguardRepoTomlOverviewRow[] }>(`/api/secguard-toml/repos${q}`);
  },

  getRepoSecguardToml(repoBranchId: string) {
    return request<SecguardRepoTomlBundle>(
      `/api/repos/${encodeURIComponent(repoBranchId)}/secguard-toml`,
    );
  },

  saveRepoSecguardToml(
    repoBranchId: string,
    payload: {
      override_mode?: SecguardRepoOverrideMode;
      raw_toml?: string;
      structured?: Partial<SecguardTomlStructured>;
    },
  ) {
    return request<SecguardRepoTomlBundle>(
      `/api/repos/${encodeURIComponent(repoBranchId)}/secguard-toml`,
      {
        method: 'PUT',
        body: JSON.stringify(payload),
      },
    );
  },

  resetRepoSecguardToml(repoBranchId: string) {
    return request<SecguardRepoTomlBundle>(
      `/api/repos/${encodeURIComponent(repoBranchId)}/secguard-toml`,
      {
        method: 'DELETE',
      },
    );
  },
};
