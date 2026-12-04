import {
  ChevronDown,
  ChevronRight,
  Cpu,
  Edit3,
  Layers,
  Plus,
  RotateCcw,
  Search,
  Server,
  Star,
  Trash2,
  X,
} from 'lucide-react';
import { useCallback, useEffect, useState } from 'react';
import { api } from '../lib/api';
import { useAuth } from '../lib/auth';
import {
  validateAgentSlashCommand,
  validateIntRange,
  validateNonEmpty,
  validatePosixPath,
  validateSafeHttpUrl,
  validateSshHost,
  validateSshUsername,
} from '../lib/validation';
import type {
  AgentCliType,
  ComputeAccount,
  ComputeAccountStatus,
  ComputeAccountTier,
  VersionSummary,
} from '../shared/types';
import { PaginationBar, usePagination } from './PaginationBar';
import { formatShortTime } from './StatusText';

interface Props {
  versions: VersionSummary[];
  selectedVersion?: string;
  onDataChanged: () => void;
  onNotify: (msg: string, isError?: boolean) => void;
}

const TIER_META: Record<ComputeAccountTier, { label: string; cls: string }> = {
  DEV_DEFAULT: { label: '全局默认调试', cls: 'text-[#C9372C] font-semibold' },
  TEAM_SHARED: { label: '团队共享池', cls: 'text-blue-700 font-semibold' },
  DEDICATED: { label: '员工独立账号', cls: 'text-slate-700 font-medium' },
};

const STATUS_META: Record<ComputeAccountStatus, { label: string; cls: string }> = {
  ACTIVE: { label: '可用 (ACTIVE)', cls: 'text-emerald-700 font-medium' },
  QUOTA_EXHAUSTED: { label: '今日配额耗尽', cls: 'text-amber-700 font-medium' },
  DISABLED: { label: '已停用', cls: 'text-slate-400 font-medium' },
};

const MODEL_PROVIDER_CATALOG: Array<{
  provider: string;
  label: string;
  models: Array<{ value: string; label: string }>;
}> = [
  {
    provider: 'DeepSeek',
    label: 'DeepSeek',
    models: [
      { value: 'DeepSeek-Flash', label: 'DeepSeek-Flash（默认 · 高速扫描）' },
      { value: 'DeepSeek-V4-1017', label: 'DeepSeek-V4-1017' },
    ],
  },
  {
    provider: '智谱 AI',
    label: '智谱 AI (GLM)',
    models: [
      { value: 'GLM-5.3', label: 'GLM-5.3' },
      { value: 'GLM-5.3-Auto', label: 'GLM-5.3-Auto' },
    ],
  },
];

const KNOWN_PROVIDERS = new Set(MODEL_PROVIDER_CATALOG.map((p) => p.provider));

function isKnownModelForProvider(provider: string, model: string): boolean {
  const found = MODEL_PROVIDER_CATALOG.find((p) => p.provider === provider);
  return Boolean(found?.models.some((m) => m.value === model));
}

export function ComputePoolView({
  versions,
  selectedVersion = '',
  onDataChanged,
  onNotify,
}: Props) {
  const { permissions } = useAuth();
  const [accounts, setAccounts] = useState<ComputeAccount[]>([]);
  const [summary, setSummary] = useState<{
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
  } | null>(null);
  const [loading, setLoading] = useState(true);

  const [tierFilter, setTierFilter] = useState<ComputeAccountTier | 'ALL'>('ALL');
  const [statusFilter, setStatusFilter] = useState<ComputeAccountStatus | 'ALL'>('ALL');
  const [search, setSearch] = useState('');

  // Create / Edit modal state
  const [modalOpen, setModalOpen] = useState(false);
  const [editing, setEditing] = useState<ComputeAccount | null>(null);
  const [saving, setSaving] = useState(false);
  const [probingId, setProbingId] = useState<string | null>(null);
  const [advancedOpen, setAdvancedOpen] = useState(false);
  const [customProviderMode, setCustomProviderMode] = useState(false);
  const [customModelMode, setCustomModelMode] = useState(false);
  const [formState, setFormState] = useState({
    name: '',
    account_tier: 'DEDICATED' as ComputeAccountTier,
    provider: 'DeepSeek',
    model_name: 'DeepSeek-Flash',
    api_base_url: 'https://llm-gateway.internal.corp/v1',
    owner_name: '',
    team_name: '',
    raw_api_key: '',
    ssh_host: '',
    ssh_port: 22,
    ssh_username: 'secguard',
    raw_ssh_password: '',
    agent_cli: 'codeagent' as AgentCliType,
    secguard_bin: '/secguard-clang/secguard',
    ssh_work_dir: '/tmp/secguard-runs',
    max_concurrency: 2,
    daily_quota_limit: 120,
    status: 'ACTIVE' as ComputeAccountStatus,
    is_default: false,
    note: '',
  });

  // Batch assign modal state
  const [batchOpen, setBatchOpen] = useState(false);
  const [batchSaving, setBatchSaving] = useState(false);
  const [batchForm, setBatchForm] = useState({
    mode: 'USE_TEAM_POOL' as
      | 'USE_GLOBAL_DEFAULT'
      | 'USE_TEAM_POOL'
      | 'AUTO_DEDICATED_1V1'
      | 'BIND_SPECIFIC',
    scope: (selectedVersion ? 'VERSION' : 'ALL') as 'ALL' | 'VERSION',
    version_code: selectedVersion || versions[0]?.version_code || 'V4.0.0-RC2',
    compute_account_id: '',
  });

  const loadPool = useCallback(async () => {
    setLoading(true);
    try {
      const res = await api.getComputeAccounts({
        tier: tierFilter,
        status: statusFilter,
        search: search.trim() || undefined,
      });
      setAccounts(res.accounts);
      setSummary(res.summary);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : '加载算力资源池失败', true);
    } finally {
      setLoading(false);
    }
  }, [tierFilter, statusFilter, search, onNotify]);

  useEffect(() => {
    void loadPool();
  }, [loadPool]);

  const pagination = usePagination(accounts, 12);
  useEffect(() => {
    pagination.resetPage();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [tierFilter, statusFilter, search]);

  const openCreateModal = () => {
    setEditing(null);
    setAdvancedOpen(false);
    setCustomProviderMode(false);
    setCustomModelMode(false);
    setFormState({
      name: '',
      account_tier: 'DEDICATED',
      provider: 'DeepSeek',
      model_name: 'DeepSeek-Flash',
      api_base_url: 'https://llm-gateway.internal.corp/v1',
      owner_name: '',
      team_name: '',
      raw_api_key: '',
      ssh_host: '',
      ssh_port: 22,
      ssh_username: 'secguard',
      raw_ssh_password: '',
      agent_cli: 'codeagent',
      secguard_bin: '/secguard-clang/secguard',
      ssh_work_dir: '/tmp/secguard-runs',
      max_concurrency: 2,
      daily_quota_limit: 120,
      status: 'ACTIVE',
      is_default: false,
      note: '',
    });
    setModalOpen(true);
  };

  const openEditModal = (acc: ComputeAccount) => {
    const isPresetProvider = KNOWN_PROVIDERS.has(acc.provider);
    const isPresetModel = isKnownModelForProvider(acc.provider, acc.model_name);
    setEditing(acc);
    setAdvancedOpen(false);
    setCustomProviderMode(!isPresetProvider);
    setCustomModelMode(!isPresetProvider || !isPresetModel);
    setFormState({
      name: acc.name,
      account_tier: acc.account_tier,
      provider: acc.provider,
      model_name: acc.model_name,
      api_base_url: acc.api_base_url,
      owner_name: acc.owner_name,
      team_name: acc.team_name,
      raw_api_key: '',
      ssh_host: acc.ssh_host || '',
      ssh_port: acc.ssh_port || 22,
      ssh_username: acc.ssh_username || 'secguard',
      raw_ssh_password: '',
      agent_cli: acc.agent_cli || 'codeagent',
      secguard_bin: acc.secguard_bin || '/secguard-clang/secguard',
      ssh_work_dir: acc.ssh_work_dir || '/tmp/secguard-runs',
      max_concurrency: acc.max_concurrency,
      daily_quota_limit: acc.daily_quota_limit,
      status: acc.status,
      is_default: acc.is_default,
      note: acc.note,
    });
    setModalOpen(true);
  };

  const handleSaveAccount = async () => {
    const errMsg = [
      validateNonEmpty(formState.name, '算力账号名称', 120),
      validateNonEmpty(formState.owner_name, '归属人', 64),
      validateNonEmpty(formState.provider, '模型厂商', 64),
      validateNonEmpty(formState.model_name, '模型名称', 120),
      validateSafeHttpUrl(formState.api_base_url, 'API Base URL', true),
      validateIntRange(formState.max_concurrency, 1, 20, '最大并发槽位'),
      validateIntRange(formState.daily_quota_limit, 1, 10000, '每日扫描配额上限'),
      validateSshHost(formState.ssh_host, false),
      validateIntRange(formState.ssh_port, 1, 65535, 'SSH 端口'),
      validateSshUsername(formState.ssh_username, Boolean(formState.ssh_host.trim())),
      validateAgentSlashCommand(
        formState.secguard_bin.trim() || '/secguard-clang/secguard',
        'Agent Slash 扫描指令',
        true,
      ),
      validatePosixPath(
        formState.ssh_work_dir.trim() || '/tmp/secguard-runs',
        '容器工作目录',
        true,
      ),
      editing && formState.status === 'DISABLED' && formState.is_default
        ? '已停用的算力账号不能设为全局默认账号，请先恢复启用。'
        : null,
    ].find(Boolean);
    if (errMsg) {
      onNotify(errMsg, true);
      return;
    }

    setSaving(true);
    try {
      if (editing) {
        await api.updateComputeAccount(editing.id, {
          name: formState.name.trim(),
          account_tier: formState.account_tier,
          provider: formState.provider.trim(),
          model_name: formState.model_name.trim(),
          api_base_url: formState.api_base_url.trim(),
          owner_name: formState.owner_name.trim(),
          team_name: formState.team_name.trim(),
          raw_api_key: formState.raw_api_key.trim() || undefined,
          ssh_host: formState.ssh_host.trim(),
          ssh_port: Number(formState.ssh_port),
          ssh_username: formState.ssh_username.trim() || 'secguard',
          raw_ssh_password: formState.raw_ssh_password.trim() || undefined,
          agent_cli: formState.agent_cli,
          secguard_bin: formState.secguard_bin.trim() || '/secguard-clang/secguard',
          ssh_work_dir: formState.ssh_work_dir.trim() || '/tmp/secguard-runs',
          max_concurrency: Number(formState.max_concurrency),
          daily_quota_limit: Number(formState.daily_quota_limit),
          status: formState.status,
          is_default: formState.is_default,
          note: formState.note.trim(),
        });
        onNotify(`已更新算力账号：${formState.name.trim()}`);
      } else {
        await api.createComputeAccount({
          name: formState.name.trim(),
          account_tier: formState.account_tier,
          provider: formState.provider.trim(),
          model_name: formState.model_name.trim(),
          api_base_url: formState.api_base_url.trim(),
          owner_name: formState.owner_name.trim(),
          team_name: formState.team_name.trim(),
          raw_api_key: formState.raw_api_key.trim(),
          ssh_host: formState.ssh_host.trim() || undefined,
          ssh_port: Number(formState.ssh_port),
          ssh_username: formState.ssh_username.trim() || undefined,
          raw_ssh_password: formState.raw_ssh_password.trim() || undefined,
          agent_cli: formState.agent_cli,
          secguard_bin: formState.secguard_bin.trim() || undefined,
          ssh_work_dir: formState.ssh_work_dir.trim() || undefined,
          max_concurrency: Number(formState.max_concurrency),
          daily_quota_limit: Number(formState.daily_quota_limit),
          is_default: formState.is_default,
          note: formState.note.trim(),
        });
        onNotify(
          formState.raw_api_key.trim() || formState.raw_ssh_password.trim()
            ? `已新增并加密存储算力账号：${formState.name.trim()}`
            : `已新增算力账号：${formState.name.trim()}`,
        );
      }
      setModalOpen(false);
      await loadPool();
      onDataChanged();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : '保存算力账号失败', true);
    } finally {
      setSaving(false);
    }
  };

  const handleProbeSsh = async (acc: ComputeAccount) => {
    setProbingId(acc.id);
    try {
      const res = await api.probeComputeAccountSsh(acc.id);
      onNotify(res.probe.message, !res.probe.reachable);
      await loadPool();
      onDataChanged();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'SSH 连通性探测失败', true);
    } finally {
      setProbingId(null);
    }
  };

  const handleSetDefault = async (acc: ComputeAccount) => {
    try {
      await api.setDefaultComputeAccount(acc.id);
      onNotify(`已将「${acc.name}」设为全局默认调试兜底账号`);
      await loadPool();
      onDataChanged();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : '设置默认账号失败', true);
    }
  };

  const handleResetQuota = async (acc: ComputeAccount) => {
    try {
      await api.resetComputeAccountQuota(acc.id);
      onNotify(`已清零「${acc.name}」今日配额计数`);
      await loadPool();
      onDataChanged();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : '重置配额失败', true);
    }
  };

  const handleToggleDisabled = async (acc: ComputeAccount) => {
    const nextStatus: ComputeAccountStatus = acc.status === 'DISABLED' ? 'ACTIVE' : 'DISABLED';
    try {
      await api.updateComputeAccount(acc.id, { status: nextStatus });
      onNotify(
        nextStatus === 'DISABLED' ? `已停用算力账号：${acc.name}` : `已恢复启用：${acc.name}`,
      );
      await loadPool();
      onDataChanged();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : '状态切换失败', true);
    }
  };

  const handleDelete = async (acc: ComputeAccount) => {
    try {
      const res = await api.deleteComputeAccount(acc.id);
      onNotify(
        `已删除算力账号「${acc.name}」${
          res.cleared_repo_count > 0
            ? `（已自动解绑 ${res.cleared_repo_count} 个仓库，调度时将自动回退团队池/默认账号）`
            : ''
        }`,
      );
      await loadPool();
      onDataChanged();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : '删除算力账号失败', true);
    }
  };

  const handleBatchAssign = async () => {
    if (batchForm.mode === 'BIND_SPECIFIC' && !batchForm.compute_account_id) {
      onNotify('请选择要绑定的目标算力账号。', true);
      return;
    }
    if (batchForm.scope === 'VERSION' && !batchForm.version_code.trim()) {
      onNotify('请选择目标版本线。', true);
      return;
    }
    setBatchSaving(true);
    try {
      const res = await api.batchAssignComputeAccounts({
        mode: batchForm.mode,
        scope: batchForm.scope,
        version_code: batchForm.scope === 'VERSION' ? batchForm.version_code : undefined,
        compute_account_id:
          batchForm.mode === 'BIND_SPECIFIC' ? batchForm.compute_account_id : undefined,
      });
      onNotify(`批量分配完成：已更新 ${res.updated_count} 个仓库分支的算力分配策略`);
      setBatchOpen(false);
      await loadPool();
      onDataChanged();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : '批量分配失败', true);
    } finally {
      setBatchSaving(false);
    }
  };

  return (
    <div className="space-y-5">
      {/* Rollout Strategy & Fallback Policy Banner */}
      <section className="bg-white border border-slate-200 rounded-lg p-5 flex flex-wrap items-center justify-between gap-4">
        <div className="space-y-1.5 max-w-3xl">
          <div className="flex flex-wrap items-center gap-2">
            <Cpu className="w-4 h-4 text-[#C9372C] shrink-0" />
            <h3 className="text-sm font-semibold text-slate-900">
              AI Agent 分级算力调度策略（仓库直绑 → 团队共享池 → 全局默认调试）
            </h3>
          </div>
          <p className="text-xs text-slate-600 leading-relaxed">
            支持「初期开发全量走默认调试账号」到「正常运转走团队共享资源池」再到「50+
            仓库一仓一员工独立账号」的平滑演进。当前全局默认兜底账号：
            <span className="font-semibold text-slate-900 ml-1">
              {summary?.default_account_name || '未指定（请设置默认账号）'}
            </span>
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5 shrink-0">
          <button
            type="button"
            disabled={!permissions.can_manage_system}
            title={permissions.can_manage_system ? undefined : '仅平台管理员可执行算力批量分配'}
            onClick={() => {
              setBatchForm((prev) => ({
                ...prev,
                scope: selectedVersion ? 'VERSION' : 'ALL',
                version_code: selectedVersion || versions[0]?.version_code || 'V4.0.0-RC2',
                compute_account_id:
                  prev.compute_account_id ||
                  accounts.find((a) => a.status === 'ACTIVE')?.id ||
                  '',
              }));
              setBatchOpen(true);
            }}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium border border-slate-200 bg-white text-slate-800 rounded-md hover:bg-slate-50 whitespace-nowrap disabled:opacity-50 disabled:cursor-not-allowed"
          >
            <Layers className="w-3.5 h-3.5 text-[#C9372C]" />
            <span>批量分配 / 一键回退默认</span>
          </button>
          <button
            type="button"
            disabled={!permissions.can_manage_system}
            title={permissions.can_manage_system ? undefined : '仅平台管理员可新增 AI Agent 算力账号'}
            onClick={openCreateModal}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium bg-slate-900 text-white rounded-md hover:bg-slate-800 whitespace-nowrap disabled:opacity-50 disabled:cursor-not-allowed"
          >
            <Plus className="w-3.5 h-3.5" />
            <span>新增算力账号</span>
          </button>
        </div>
      </section>

      {/* Summary KPI Row */}
      <section className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="bg-white border border-slate-200 rounded-lg p-4">
          <div className="text-xs text-slate-500">算力资源池总账号</div>
          <div className="mt-1.5 text-2xl font-semibold text-slate-900 font-mono tabular-nums">
            {summary?.total_accounts ?? '-'}
          </div>
          <div className="mt-1 text-[11px] text-slate-500 font-mono tabular-nums">
            可用 {summary?.active_accounts ?? 0} · 耗尽 {summary?.exhausted_count ?? 0} · 停用{' '}
            {summary?.disabled_count ?? 0}
          </div>
        </div>

        <div className="bg-white border border-slate-200 rounded-lg p-4">
          <div className="text-xs text-slate-500">全局默认调试 / 团队共享池</div>
          <div className="mt-1.5 text-2xl font-semibold text-slate-900 font-mono tabular-nums">
            {summary?.dev_default_count ?? 0} <span className="text-slate-300 text-base">/</span>{' '}
            {summary?.team_shared_count ?? 0}
          </div>
          <div className="mt-1 text-[11px] text-slate-500">
            1-2 个研发调试号 + 按子系统匹配团队共享池
          </div>
        </div>

        <div className="bg-white border border-slate-200 rounded-lg p-4">
          <div className="text-xs text-slate-500">员工独立账号 / 仓库直绑覆盖</div>
          <div className="mt-1.5 text-2xl font-semibold text-slate-900 font-mono tabular-nums">
            {summary?.dedicated_count ?? 0}
            <span className="text-xs font-normal text-slate-500 ml-2">
              直绑 {summary?.bound_repo_count ?? 0} 仓
            </span>
          </div>
          <div className="mt-1 text-[11px] text-slate-500 font-mono tabular-nums">
            自动路由(团队/默认) {summary?.unbound_repo_count ?? 0} 个仓库分支
          </div>
        </div>

        <div className="bg-white border border-slate-200 rounded-lg p-4">
          <div className="text-xs text-slate-500">今日算力配额 &amp; 并发槽位</div>
          <div className="mt-1.5 text-2xl font-semibold text-slate-900 font-mono tabular-nums">
            {summary?.used_today ?? 0}
            <span className="text-sm font-normal text-slate-400">
              {' '}
              / {summary?.total_daily_quota ?? 0}
            </span>
          </div>
          <div className="mt-1 text-[11px] text-slate-500 font-mono tabular-nums">
            运行中槽位 {summary?.active_slots ?? 0} / 总可用并发 {summary?.total_concurrency ?? 0}
          </div>
        </div>
      </section>

      {/* Main Resource Pool Table */}
      <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        <div className="px-4 py-3 border-b border-slate-200 bg-slate-50/50 flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-1 p-1 bg-slate-100 rounded-md">
            {(
              [
                { id: 'ALL', label: `全部 (${summary?.total_accounts ?? accounts.length})` },
                { id: 'DEV_DEFAULT', label: `全局默认调试 (${summary?.dev_default_count ?? 0})` },
                { id: 'TEAM_SHARED', label: `团队共享池 (${summary?.team_shared_count ?? 0})` },
                { id: 'DEDICATED', label: `员工独立 (${summary?.dedicated_count ?? 0})` },
              ] as const
            ).map((tab) => (
              <button
                key={tab.id}
                type="button"
                onClick={() => setTierFilter(tab.id)}
                className={`px-2.5 py-1 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 ${
                  tierFilter === tab.id
                    ? 'bg-white text-slate-900 shadow-xs'
                    : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                {tab.label}
              </button>
            ))}
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <select
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value as ComputeAccountStatus | 'ALL')}
              className="text-xs border border-slate-200 rounded-md px-2.5 py-1.5 bg-white text-slate-700"
            >
              <option value="ALL">全部状态</option>
              <option value="ACTIVE">可用 (ACTIVE)</option>
              <option value="QUOTA_EXHAUSTED">今日配额耗尽</option>
              <option value="DISABLED">已停用</option>
            </select>
            <div className="relative">
              <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="搜索账号名、员工、子系统、模型..."
                className="pl-8 pr-3 py-1.5 text-xs border border-slate-200 rounded-md w-60 bg-white focus:outline-none focus:border-blue-600"
              />
            </div>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-200 bg-slate-50/70 text-[11px] font-semibold text-slate-500">
                <th className="py-2.5 px-4">算力账号 / 模型与脱敏密钥</th>
                <th className="py-2.5 px-3">层级 / 归属人与覆盖团队</th>
                <th className="py-2.5 px-3">绑定仓库 / 并发</th>
                <th className="py-2.5 px-3">今日调用配额</th>
                <th className="py-2.5 px-3">状态 / 最近调度</th>
                <th className="py-2.5 px-4 text-right">操作</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 text-xs">
              {pagination.pagedItems.map((acc) => {
                const quotaPct =
                  acc.daily_quota_limit > 0
                    ? Math.min(100, Math.round((acc.used_today / acc.daily_quota_limit) * 100))
                    : 0;
                const tierMeta = TIER_META[acc.account_tier];
                const statusMeta = STATUS_META[acc.status];
                return (
                  <tr key={acc.id} className="hover:bg-slate-50/80 transition-colors">
                    <td className="py-2.5 px-4">
                      <div className="flex items-center gap-1.5 font-semibold text-slate-900">
                        <span>{acc.name}</span>
                        {acc.is_default && (
                          <span className="inline-flex items-center gap-0.5 text-[11px] font-semibold text-[#C9372C]">
                            <Star className="w-3 h-3 fill-[#C9372C]" />
                            <span>当前全局默认</span>
                          </span>
                        )}
                      </div>
                      <div className="font-mono text-[11px] text-slate-500 mt-0.5">
                        {acc.provider} · {acc.model_name} · {acc.masked_api_key}
                      </div>
                      <div className="font-mono text-[11px] mt-0.5">
                        {acc.ssh_host ? (
                          <span className="text-slate-600">
                            执行机 {acc.ssh_username || 'secguard'}@{acc.ssh_host}:{acc.ssh_port || 22} ·{' '}
                            {acc.agent_cli || 'codeagent'}
                            <span
                              className={`ml-1.5 ${
                                acc.ssh_verified_at ? 'text-emerald-700 font-medium' : 'text-amber-700'
                              }`}
                            >
                              {acc.ssh_verified_at ? '· SSH已连通' : '· 待探测'}
                            </span>
                          </span>
                        ) : (
                          <span className="text-slate-400">未配置 SSH 固定容器（走队列 Worker 模式）</span>
                        )}
                      </div>
                    </td>

                    <td className="py-2.5 px-3 max-w-xs">
                      <div className={tierMeta.cls}>
                        {tierMeta.label}
                        <span className="text-slate-400 font-normal mx-1.5">·</span>
                        <span className="text-slate-800 font-normal">{acc.owner_name}</span>
                      </div>
                      <div
                        className="text-[11px] text-slate-500 truncate mt-0.5"
                        title={acc.team_name}
                      >
                        {acc.team_name || '通用算力池'}
                      </div>
                    </td>

                    <td className="py-2.5 px-3 font-mono tabular-nums whitespace-nowrap">
                      <div className="text-slate-900">直绑 {acc.bound_repo_count} 仓</div>
                      <div className="text-[11px] text-slate-500 mt-0.5">
                        槽位 {acc.active_slots}/{acc.max_concurrency}
                      </div>
                    </td>

                    <td className="py-2.5 px-3 whitespace-nowrap">
                      <div className="flex items-center justify-between gap-2 font-mono text-[11px] tabular-nums">
                        <span className="text-slate-800">
                          {acc.used_today} / {acc.daily_quota_limit}
                        </span>
                        <span className="text-slate-400">{quotaPct}%</span>
                      </div>
                      <div className="w-28 h-1.5 bg-slate-100 rounded-full overflow-hidden mt-1">
                        <div
                          className={`h-full ${
                            quotaPct >= 100
                              ? 'bg-[#C9372C]'
                              : quotaPct >= 80
                                ? 'bg-amber-500'
                                : 'bg-slate-700'
                          }`}
                          style={{ width: `${quotaPct}%` }}
                        />
                      </div>
                    </td>

                    <td className="py-2.5 px-3 whitespace-nowrap">
                      <div className={statusMeta.cls}>{statusMeta.label}</div>
                      <div className="font-mono text-[11px] text-slate-400 mt-0.5">
                        {formatShortTime(acc.last_used_at)}
                      </div>
                    </td>

                    <td className="py-2.5 px-4 text-right whitespace-nowrap space-x-2.5">
                      {(permissions.can_manage_system || permissions.can_execute_any_scan) && acc.ssh_host && (
                        <button
                          type="button"
                          disabled={probingId === acc.id}
                          onClick={() => handleProbeSsh(acc)}
                          className="inline-flex items-center gap-0.5 text-emerald-700 hover:text-emerald-900 font-medium disabled:opacity-50"
                        >
                          <Server className="w-3 h-3" />
                          <span>{probingId === acc.id ? '探测中...' : '测试 SSH'}</span>
                        </button>
                      )}
                      {permissions.can_manage_system ? (
                        <>
                          {!acc.is_default && acc.status !== 'DISABLED' && (
                            <button
                              type="button"
                              onClick={() => handleSetDefault(acc)}
                              className="text-[#C9372C] hover:text-[#9E261E] font-medium"
                            >
                              设为默认
                            </button>
                          )}
                          {acc.used_today > 0 && (
                            <button
                              type="button"
                              onClick={() => handleResetQuota(acc)}
                              title="重置今日配额计数"
                              className="inline-flex items-center gap-0.5 text-slate-600 hover:text-slate-900 font-medium"
                            >
                              <RotateCcw className="w-3 h-3" />
                              <span>重置配额</span>
                            </button>
                          )}
                          <button
                            type="button"
                            onClick={() => handleToggleDisabled(acc)}
                            className="text-slate-600 hover:text-slate-900 font-medium"
                          >
                            {acc.status === 'DISABLED' ? '启用' : '停用'}
                          </button>
                          <button
                            type="button"
                            onClick={() => openEditModal(acc)}
                            className="inline-flex items-center gap-0.5 text-blue-600 hover:text-blue-800 font-medium"
                          >
                            <Edit3 className="w-3 h-3" />
                            <span>编辑</span>
                          </button>
                          {!acc.is_default && (
                            <button
                              type="button"
                              onClick={() => handleDelete(acc)}
                              aria-label={`删除 ${acc.name}`}
                              className="text-slate-400 hover:text-red-600 inline-flex items-center align-middle"
                            >
                              <Trash2 className="w-3.5 h-3.5" />
                            </button>
                          )}
                        </>
                      ) : !acc.ssh_host ? (
                        <span className="text-[11px] text-slate-400">只读查看</span>
                      ) : null}
                    </td>
                  </tr>
                );
              })}
              {!loading && accounts.length === 0 && (
                <tr>
                  <td colSpan={6} className="py-12 text-center text-sm text-slate-500">
                    当前筛选条件下暂无 AI Agent 算力账号。
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>

        <PaginationBar
          total={pagination.total}
          page={pagination.page}
          pageSize={pagination.pageSize}
          onPageChange={pagination.setPage}
          onPageSizeChange={pagination.setPageSize}
        />
      </section>

      {/* Add / Edit Account Modal */}
      {modalOpen && (
        <div className="fixed inset-0 z-50 bg-slate-900/45 flex items-center justify-center p-4">
          <div className="bg-white border border-slate-200 rounded-lg max-w-xl w-full p-6 space-y-4 max-h-[90vh] overflow-y-auto shadow-xl">
            <div className="flex items-center justify-between">
              <h3 className="text-base font-semibold text-slate-900">
                {editing ? `编辑算力账号：${editing.name}` : '新增 AI Agent 算力账号'}
              </h3>
              <button
                type="button"
                onClick={() => setModalOpen(false)}
                className="p-1 text-slate-400 hover:text-slate-700"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="grid grid-cols-2 gap-3 text-xs">
              <div className="col-span-2">
                <label className="block font-medium text-slate-700 mb-1">账号名称</label>
                <input
                  type="text"
                  value={formState.name}
                  onChange={(e) => setFormState({ ...formState, name: e.target.value })}
                  placeholder="例如：员工算力-张伟-kernel 或 内核安全组共享池"
                  className="w-full border border-slate-200 rounded-md px-3 py-1.5"
                />
              </div>

              <div>
                <label className="block font-medium text-slate-700 mb-1">账号层级分类</label>
                <select
                  value={formState.account_tier}
                  onChange={(e) =>
                    setFormState({
                      ...formState,
                      account_tier: e.target.value as ComputeAccountTier,
                    })
                  }
                  className="w-full border border-slate-200 rounded-md px-3 py-1.5 bg-white"
                >
                  <option value="DEDICATED">员工独立账号 (DEDICATED)</option>
                  <option value="TEAM_SHARED">团队共享资源池 (TEAM_SHARED)</option>
                  <option value="DEV_DEFAULT">全局默认调试账号 (DEV_DEFAULT)</option>
                </select>
              </div>

              <div>
                <label className="block font-medium text-slate-700 mb-1">归属员工 / 团队 TL</label>
                <input
                  type="text"
                  value={formState.owner_name}
                  onChange={(e) => setFormState({ ...formState, owner_name: e.target.value })}
                  placeholder="张伟 (zhangwei)"
                  className="w-full border border-slate-200 rounded-md px-3 py-1.5"
                />
              </div>

              <div className="col-span-2">
                <label className="block font-medium text-slate-700 mb-1">
                  匹配子系统 / 团队关键词
                  <span className="text-slate-400 font-normal ml-1">
                    （团队共享池支持逗号分隔多个子系统名称用于自动匹配仓库）
                  </span>
                </label>
                <input
                  type="text"
                  value={formState.team_name}
                  onChange={(e) => setFormState({ ...formState, team_name: e.target.value })}
                  placeholder="内核调度,内存管理,进程通信"
                  className="w-full border border-slate-200 rounded-md px-3 py-1.5"
                />
              </div>

              <div>
                <div className="flex items-center justify-between mb-1">
                  <label className="font-medium text-slate-700">模型厂商</label>
                  {customProviderMode && (
                    <button
                      type="button"
                      onClick={() => {
                        setCustomProviderMode(false);
                        setCustomModelMode(false);
                        setFormState({
                          ...formState,
                          provider: 'DeepSeek',
                          model_name: 'DeepSeek-Flash',
                        });
                      }}
                      className="text-[11px] text-blue-600 hover:underline"
                    >
                      选择预设厂商
                    </button>
                  )}
                </div>
                {customProviderMode ? (
                  <input
                    type="text"
                    value={formState.provider}
                    onChange={(e) => setFormState({ ...formState, provider: e.target.value })}
                    placeholder="输入模型厂商名称，如 Qwen / Anthropic"
                    className="w-full border border-slate-200 rounded-md px-3 py-1.5"
                  />
                ) : (
                  <select
                    value={formState.provider}
                    onChange={(e) => {
                      const val = e.target.value;
                      if (val === '__CUSTOM__') {
                        setCustomProviderMode(true);
                        setCustomModelMode(true);
                        setFormState({ ...formState, provider: '', model_name: '' });
                        return;
                      }
                      const preset = MODEL_PROVIDER_CATALOG.find((p) => p.provider === val);
                      const firstModel = preset?.models[0]?.value || '';
                      setCustomModelMode(false);
                      setFormState({
                        ...formState,
                        provider: val,
                        model_name: firstModel,
                      });
                    }}
                    className="w-full border border-slate-200 rounded-md px-3 py-1.5 bg-white"
                  >
                    {MODEL_PROVIDER_CATALOG.map((p) => (
                      <option key={p.provider} value={p.provider}>
                        {p.label}
                      </option>
                    ))}
                    <option value="__CUSTOM__">+ 自定义其他厂商...</option>
                  </select>
                )}
              </div>

              <div>
                <div className="flex items-center justify-between mb-1">
                  <label className="font-medium text-slate-700">模型名称</label>
                  {customModelMode && !customProviderMode && (
                    <button
                      type="button"
                      onClick={() => {
                        const preset = MODEL_PROVIDER_CATALOG.find(
                          (p) => p.provider === formState.provider,
                        );
                        setCustomModelMode(false);
                        setFormState({
                          ...formState,
                          model_name: preset?.models[0]?.value || 'DeepSeek-Flash',
                        });
                      }}
                      className="text-[11px] text-blue-600 hover:underline"
                    >
                      从列表选择
                    </button>
                  )}
                </div>
                {customModelMode || customProviderMode ? (
                  <input
                    type="text"
                    value={formState.model_name}
                    onChange={(e) => setFormState({ ...formState, model_name: e.target.value })}
                    placeholder="输入模型名称，如 DeepSeek-V5 / GLM-6"
                    className="w-full font-mono border border-slate-200 rounded-md px-3 py-1.5"
                  />
                ) : (
                  <select
                    value={formState.model_name}
                    onChange={(e) => {
                      const val = e.target.value;
                      if (val === '__CUSTOM_MODEL__') {
                        setCustomModelMode(true);
                        setFormState({ ...formState, model_name: '' });
                        return;
                      }
                      setFormState({ ...formState, model_name: val });
                    }}
                    className="w-full font-mono border border-slate-200 rounded-md px-3 py-1.5 bg-white"
                  >
                    {(
                      MODEL_PROVIDER_CATALOG.find((p) => p.provider === formState.provider)
                        ?.models || []
                    ).map((m) => (
                      <option key={m.value} value={m.value}>
                        {m.label}
                      </option>
                    ))}
                    <option value="__CUSTOM_MODEL__">+ 自定义 / 新增模型版本...</option>
                  </select>
                )}
              </div>

              <div className="col-span-2 text-[11px] text-slate-500 -mt-1">
                当前默认推荐 DeepSeek-Flash（高速代码扫描），支持单位现用 DeepSeek-V4-1017、GLM-5.3、GLM-5.3-Auto，后续新模型可通过“自定义”随时扩展。
              </div>

              <div>
                <label className="block font-medium text-slate-700 mb-1">每日扫描配额上限 (1-10000)</label>
                <input
                  type="number"
                  min={1}
                  max={10000}
                  value={formState.daily_quota_limit}
                  onChange={(e) =>
                    setFormState({
                      ...formState,
                      daily_quota_limit: e.target.value === '' ? 0 : Number(e.target.value),
                    })
                  }
                  className="w-full font-mono border border-slate-200 rounded-md px-3 py-1.5"
                />
              </div>

              {editing ? (
                <div>
                  <label className="block font-medium text-slate-700 mb-1">账号状态</label>
                  <select
                    value={formState.status}
                    onChange={(e) =>
                      setFormState({
                        ...formState,
                        status: e.target.value as ComputeAccountStatus,
                      })
                    }
                    className="w-full border border-slate-200 rounded-md px-3 py-1.5 bg-white"
                  >
                    <option value="ACTIVE">可用 (ACTIVE)</option>
                    <option value="QUOTA_EXHAUSTED">配额耗尽 (QUOTA_EXHAUSTED)</option>
                    <option value="DISABLED">已停用 (DISABLED)</option>
                  </select>
                </div>
              ) : (
                <div>
                  <label className="block font-medium text-slate-700 mb-1">备注说明</label>
                  <input
                    type="text"
                    value={formState.note}
                    onChange={(e) => setFormState({ ...formState, note: e.target.value })}
                    placeholder="可选，记录用途或使用团队"
                    className="w-full border border-slate-200 rounded-md px-3 py-1.5"
                  />
                </div>
              )}

              {editing && (
                <div className="col-span-2">
                  <label className="block font-medium text-slate-700 mb-1">备注说明</label>
                  <input
                    type="text"
                    value={formState.note}
                    onChange={(e) => setFormState({ ...formState, note: e.target.value })}
                    className="w-full border border-slate-200 rounded-md px-3 py-1.5"
                  />
                </div>
              )}

              {/* Scan Execution Machine (SSH Fixed Container - Phase 1) placed BEFORE Advanced Config */}
              <div className="col-span-2 border border-slate-200 rounded-md p-3.5 bg-slate-50/70 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="inline-flex items-center gap-1.5 font-semibold text-slate-900">
                    <Server className="w-3.5 h-3.5 text-[#C9372C]" />
                    <span>扫描执行机配置（SSH 固定容器 · 第一阶段直连执行）</span>
                  </div>
                  <span className="text-[11px] text-slate-500">
                    配置后支持「立即扫描」直连容器拉码、切换模型、由 Agent CLI 自动触发 /secguard-clang/secguard 并实时回传日志
                  </span>
                </div>

                <div className="grid grid-cols-12 gap-2.5">
                  <div className="col-span-6">
                    <label className="block font-medium text-slate-700 mb-1">
                      SSH 服务器地址（容器宿主 IP / 域名）
                    </label>
                    <input
                      type="text"
                      value={formState.ssh_host}
                      onChange={(e) => setFormState({ ...formState, ssh_host: e.target.value })}
                      placeholder="例如：10.12.34.56 或 runner-01.internal"
                      className="w-full font-mono border border-slate-200 rounded-md px-3 py-1.5 bg-white"
                    />
                  </div>
                  <div className="col-span-2">
                    <label className="block font-medium text-slate-700 mb-1">端口</label>
                    <input
                      type="number"
                      min={1}
                      max={65535}
                      value={formState.ssh_port}
                      onChange={(e) =>
                        setFormState({
                          ...formState,
                          ssh_port: e.target.value === '' ? 0 : Number(e.target.value),
                        })
                      }
                      className="w-full font-mono border border-slate-200 rounded-md px-2.5 py-1.5 bg-white"
                    />
                  </div>
                  <div className="col-span-4">
                    <label className="block font-medium text-slate-700 mb-1">SSH 用户名</label>
                    <input
                      type="text"
                      value={formState.ssh_username}
                      onChange={(e) => setFormState({ ...formState, ssh_username: e.target.value })}
                      placeholder="secguard"
                      className="w-full font-mono border border-slate-200 rounded-md px-3 py-1.5 bg-white"
                    />
                  </div>

                  <div className="col-span-6">
                    <label className="block font-medium text-slate-700 mb-1">
                      SSH 登录密码（AES-256-GCM 加密）
                      {editing?.masked_ssh_password && (
                        <span className="text-slate-400 font-normal ml-1">
                          · 当前：{editing.masked_ssh_password}，留空保持不变
                        </span>
                      )}
                    </label>
                    <input
                      type="password"
                      value={formState.raw_ssh_password}
                      onChange={(e) =>
                        setFormState({ ...formState, raw_ssh_password: e.target.value })
                      }
                      placeholder={
                        editing?.masked_ssh_password
                          ? '如需更换 SSH 密码请重新输入'
                          : '输入容器 SSH 登录密码'
                      }
                      className="w-full font-mono border border-slate-200 rounded-md px-3 py-1.5 bg-white"
                    />
                  </div>

                  <div className="col-span-6">
                    <label className="block font-medium text-slate-700 mb-1">
                      预装 AI Agent CLI
                    </label>
                    <select
                      value={formState.agent_cli}
                      onChange={(e) =>
                        setFormState({
                          ...formState,
                          agent_cli: e.target.value as AgentCliType,
                        })
                      }
                      className="w-full font-mono border border-slate-200 rounded-md px-3 py-1.5 bg-white"
                    >
                      <option value="codeagent">codeagent（默认 · Claude Code 开源封装）</option>
                      <option value="opencode">opencode（容器预装 OpenCode CLI）</option>
                      <option value="claude">claude（Claude Code 原生 CLI）</option>
                      <option value="secguard-only">secguard-only（仅调用 secguard 引擎）</option>
                    </select>
                  </div>

                  <div className="col-span-6">
                    <label className="block font-medium text-slate-700 mb-1">
                      Agent Slash 扫描指令
                      <span className="text-slate-400 font-normal ml-1">
                        （由 CLI 内自动输入触发，非宿主机二进制）
                      </span>
                    </label>
                    <input
                      type="text"
                      value={formState.secguard_bin}
                      onChange={(e) => setFormState({ ...formState, secguard_bin: e.target.value })}
                      placeholder="/secguard-clang/secguard"
                      className="w-full font-mono border border-slate-200 rounded-md px-3 py-1.5 bg-white"
                    />
                  </div>

                  <div className="col-span-6">
                    <label className="block font-medium text-slate-700 mb-1">
                      容器工作目录（克隆源码与日志）
                    </label>
                    <input
                      type="text"
                      value={formState.ssh_work_dir}
                      onChange={(e) => setFormState({ ...formState, ssh_work_dir: e.target.value })}
                      placeholder="/tmp/secguard-runs"
                      className="w-full font-mono border border-slate-200 rounded-md px-3 py-1.5 bg-white"
                    />
                  </div>
                </div>
              </div>

              {/* Collapsible Advanced Configuration */}
              <div className="col-span-2 border border-slate-200 rounded-md overflow-hidden">
                <button
                  type="button"
                  onClick={() => setAdvancedOpen((prev) => !prev)}
                  className="w-full flex items-center justify-between px-3 py-2 bg-slate-50 hover:bg-slate-100/80 transition-colors text-left"
                >
                  <span className="inline-flex items-center gap-1.5 font-medium text-slate-700">
                    {advancedOpen ? (
                      <ChevronDown className="w-3.5 h-3.5 text-slate-500" />
                    ) : (
                      <ChevronRight className="w-3.5 h-3.5 text-slate-500" />
                    )}
                    <span>高级配置（直连 AI Agent 扫描时可保持默认折叠）</span>
                  </span>
                  <span className="text-[11px] text-slate-400 font-mono">
                    并发 {formState.max_concurrency} ·{' '}
                    {formState.raw_api_key.trim()
                      ? '自定义密钥'
                      : editing
                        ? editing.masked_api_key
                        : 'Agent 托管'}
                  </span>
                </button>

                {advancedOpen && (
                  <div className="p-3 bg-white border-t border-slate-200 grid grid-cols-2 gap-3">
                    <div className="col-span-2">
                      <label className="block font-medium text-slate-700 mb-1">
                        API Base URL
                      </label>
                      <input
                        type="text"
                        value={formState.api_base_url}
                        onChange={(e) =>
                          setFormState({ ...formState, api_base_url: e.target.value })
                        }
                        className="w-full font-mono border border-slate-200 rounded-md px-3 py-1.5"
                      />
                    </div>

                    <div className="col-span-2">
                      <label className="block font-medium text-slate-700 mb-1">
                        API Key（可选，服务端 AES-256-GCM 加密存储）
                        {editing && (
                          <span className="text-slate-400 font-normal ml-1">
                            · 当前：{editing.masked_api_key}，留空保持不变
                          </span>
                        )}
                      </label>
                      <input
                        type="password"
                        value={formState.raw_api_key}
                        onChange={(e) =>
                          setFormState({ ...formState, raw_api_key: e.target.value })
                        }
                        placeholder={
                          editing
                            ? '如需轮换密钥请填写新 API Key'
                            : '直连 AI Agent 可留空；如需独立鉴权请填写 sk-...'
                        }
                        className="w-full font-mono border border-slate-200 rounded-md px-3 py-1.5"
                      />
                    </div>

                    <div>
                      <label className="block font-medium text-slate-700 mb-1">最大并发槽位 (1-20)</label>
                      <input
                        type="number"
                        min={1}
                        max={20}
                        value={formState.max_concurrency}
                        onChange={(e) =>
                          setFormState({
                            ...formState,
                            max_concurrency: e.target.value === '' ? 0 : Number(e.target.value),
                          })
                        }
                        className="w-full font-mono border border-slate-200 rounded-md px-3 py-1.5"
                      />
                    </div>
                  </div>
                )}
              </div>

              <div className="col-span-2 pt-1">
                <label className="inline-flex items-center gap-2 text-slate-700">
                  <input
                    type="checkbox"
                    checked={formState.is_default}
                    onChange={(e) =>
                      setFormState({ ...formState, is_default: e.target.checked })
                    }
                  />
                  <span>设为全局默认兜底调试账号（将自动取消其他账号的全局默认标记）</span>
                </label>
              </div>
            </div>

            <div className="flex justify-end gap-2 pt-2 border-t border-slate-100">
              <button
                type="button"
                onClick={() => setModalOpen(false)}
                className="px-4 py-2 text-xs font-medium text-slate-700 border border-slate-200 rounded-md hover:bg-slate-50"
              >
                取消
              </button>
              <button
                type="button"
                disabled={saving}
                onClick={handleSaveAccount}
                className="px-4 py-2 text-xs font-medium bg-slate-900 text-white rounded-md hover:bg-slate-800 disabled:opacity-50"
              >
                {saving
                  ? '正在保存...'
                  : editing
                    ? '保存修改'
                    : formState.raw_api_key.trim()
                      ? '加密保存账号'
                      : '保存账号'}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Batch Assignment & Rollback Modal */}
      {batchOpen && (
        <div className="fixed inset-0 z-50 bg-slate-900/45 flex items-center justify-center p-4">
          <div className="bg-white border border-slate-200 rounded-lg max-w-xl w-full p-6 space-y-4 shadow-xl">
            <div className="flex items-center justify-between">
              <div>
                <h3 className="text-base font-semibold text-slate-900">
                  批量分配仓库算力策略 / 一键切换全局默认
                </h3>
                <p className="text-xs text-slate-500 mt-0.5">
                  在「初期全量调试」「团队共享池」「一仓一员工独立账号」三种运营模式之间快速切换
                </p>
              </div>
              <button
                type="button"
                onClick={() => setBatchOpen(false)}
                className="p-1 text-slate-400 hover:text-slate-700"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="space-y-2.5 text-xs">
              {(
                [
                  {
                    id: 'USE_GLOBAL_DEFAULT',
                    title: '1. 统一切换为全局默认调试账号（流程未打通/快速调试阶段）',
                    desc: `将目标范围内全部仓库显式指向「${summary?.default_account_name || '当前默认账号'}」，无需等待各团队算力开通。`,
                  },
                  {
                    id: 'USE_TEAM_POOL',
                    title: '2. 按所在团队共享资源池自动路由（正常运转推荐）',
                    desc: '清除仓库直绑账号，系统根据仓库所属子系统自动匹配对应的团队共享算力池（无匹配时自动兜底默认账号）。',
                  },
                  {
                    id: 'AUTO_DEDICATED_1V1',
                    title: '3. 自动一仓一账号分发（50 个员工独立账号均衡绑定）',
                    desc: '按仓库责任人/仓库名称为每个仓库自动分配独立员工算力账号，实现多仓库高并发扫描隔离。',
                  },
                  {
                    id: 'BIND_SPECIFIC',
                    title: '4. 批量绑定到指定的单一算力账号',
                    desc: '将所选范围仓库统一绑定至指定的任意可用算力账号。',
                  },
                ] as const
              ).map((opt) => (
                <label
                  key={opt.id}
                  className={`block border rounded-lg p-3 cursor-pointer transition-colors ${
                    batchForm.mode === opt.id
                      ? 'border-[#C9372C] bg-red-50/30'
                      : 'border-slate-200 hover:bg-slate-50'
                  }`}
                >
                  <div className="flex items-start gap-2.5">
                    <input
                      type="radio"
                      name="batch_mode"
                      checked={batchForm.mode === opt.id}
                      onChange={() => setBatchForm({ ...batchForm, mode: opt.id })}
                      className="mt-0.5"
                    />
                    <div>
                      <div className="font-semibold text-slate-900">{opt.title}</div>
                      <div className="text-[11px] text-slate-500 mt-0.5">{opt.desc}</div>
                    </div>
                  </div>
                </label>
              ))}
            </div>

            {batchForm.mode === 'BIND_SPECIFIC' && (
              <div className="text-xs">
                <label className="block font-medium text-slate-700 mb-1">选择目标算力账号</label>
                <select
                  value={batchForm.compute_account_id}
                  onChange={(e) =>
                    setBatchForm({ ...batchForm, compute_account_id: e.target.value })
                  }
                  className="w-full border border-slate-200 rounded-md px-3 py-1.5 bg-white"
                >
                  {accounts
                    .filter((a) => a.status === 'ACTIVE')
                    .map((a) => (
                      <option key={a.id} value={a.id}>
                        [{TIER_META[a.account_tier].label}] {a.name} ({a.owner_name})
                      </option>
                    ))}
                </select>
              </div>
            )}

            <div className="grid grid-cols-2 gap-3 text-xs pt-2 border-t border-slate-100">
              <div>
                <label className="block font-medium text-slate-700 mb-1">作用范围</label>
                <select
                  value={batchForm.scope}
                  onChange={(e) =>
                    setBatchForm({ ...batchForm, scope: e.target.value as 'ALL' | 'VERSION' })
                  }
                  className="w-full border border-slate-200 rounded-md px-3 py-1.5 bg-white"
                >
                  <option value="VERSION">仅指定版本基线</option>
                  <option value="ALL">全平台所有版本仓库</option>
                </select>
              </div>
              {batchForm.scope === 'VERSION' && (
                <div>
                  <label className="block font-medium text-slate-700 mb-1">目标版本基线</label>
                  <select
                    value={batchForm.version_code}
                    onChange={(e) =>
                      setBatchForm({ ...batchForm, version_code: e.target.value })
                    }
                    className="w-full font-mono border border-slate-200 rounded-md px-3 py-1.5 bg-white"
                  >
                    {versions.map((v) => (
                      <option key={v.version_code} value={v.version_code}>
                        {v.version_code} ({v.repo_count} 仓)
                      </option>
                    ))}
                  </select>
                </div>
              )}
            </div>

            <div className="flex justify-end gap-2 pt-2">
              <button
                type="button"
                onClick={() => setBatchOpen(false)}
                className="px-4 py-2 text-xs font-medium text-slate-700 border border-slate-200 rounded-md hover:bg-slate-50"
              >
                取消
              </button>
              <button
                type="button"
                disabled={batchSaving}
                onClick={handleBatchAssign}
                className="px-4 py-2 text-xs font-medium bg-[#C9372C] text-white rounded-md hover:bg-[#B22D23] disabled:opacity-50"
              >
                {batchSaving ? '正在执行...' : '确认执行批量策略'}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
