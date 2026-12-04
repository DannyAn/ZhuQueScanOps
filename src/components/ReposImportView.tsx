import { Edit3, FileCode2, FileUp, GitFork, Info, Layers, Play, Plus, RefreshCw, Search } from 'lucide-react';
import { useCallback, useEffect, useMemo, useState } from 'react';
import { api } from '../lib/api';
import { useAuth } from '../lib/auth';
import {
  validateFiveFieldCron,
  validateGitBranch,
  validateNonEmpty,
  validateRepoGitUrl,
  validateVersionCode,
} from '../lib/validation';
import {
  GIT_PROVIDER_META,
  type ComputeAccount,
  type ComputeResolveMode,
  type GitTokenPublic,
  type RepoMatrixRow,
  type Severity,
  type VersionSummary,
} from '../shared/types';
import { BatchScanModal } from './BatchScanModal';
import { PaginationBar, usePagination } from './PaginationBar';
import { SecguardTomlEditorModal } from './SecguardTomlEditorModal';
import { VersionInheritWizard } from './VersionInheritWizard';

const RESOLVE_MODE_LABEL: Record<ComputeResolveMode, string> = {
  REPO_BOUND: '仓库独立绑定',
  TEAM_POOL: '团队共享池匹配',
  GLOBAL_DEFAULT: '全局默认调试兜底',
  UNCONFIGURED: '未配置可用算力',
};

interface Props {
  matrix: RepoMatrixRow[];
  tokens: GitTokenPublic[];
  computeAccounts?: ComputeAccount[];
  versions?: VersionSummary[];
  selectedVersion?: string;
  mode?: 'assets' | 'onboarding';
  onDataChanged: () => void;
  onNotify: (msg: string, isError?: boolean) => void;
  onOpenInherit?: () => void;
  onJumpScanTasks?: (taskId?: string) => void;
  onVersionCreated?: (newVersion: string) => void;
}

const SAMPLE_YAML_TEMPLATE = `repositories:
  - repo_name: hal-pcie-switch-c
    subsystem: 硬件驱动
    git_url: https://codehub-y.test.com/embedded-c/hal-pcie-switch-c.git
    branch: release/v4.0-rc2
    version_code: V4.0.0-RC2
    dev_owner: 张伟 (zhangwei)
    security_owner: 安俊 (sec-anjun)
    dts_project_key: DTS-BSP-DRV
    dts_default_assignee: 张伟 (zhangwei)
  - repo_name: netstack-wireguard-c
    subsystem: 隧道加密
    git_url: https://codehub-g.test.com/embedded-c/netstack-wireguard-c.git
    branch: release/v4.0-rc2
    version_code: V4.0.0-RC2
    dev_owner: 李敏 (limin)
    security_owner: 林溪 (sec-linxi)
    dts_project_key: DTS-NET-STACK
    dts_default_assignee: 李敏 (limin)`;

const SAMPLE_CSV_TEMPLATE = `repo_name,subsystem,git_url,branch,version_code,dev_owner,security_owner,dts_project_key,dts_default_assignee
hal-pcie-switch-c,硬件驱动,https://codehub-y.test.com/embedded-c/hal-pcie-switch-c.git,release/v4.0-rc2,V4.0.0-RC2,张伟 (zhangwei),安俊 (sec-anjun),DTS-BSP-DRV,张伟 (zhangwei)
netstack-wireguard-c,隧道加密,https://codehub-g.test.com/embedded-c/netstack-wireguard-c.git,release/v4.0-rc2,V4.0.0-RC2,李敏 (limin),林溪 (sec-linxi),DTS-NET-STACK,李敏 (limin)`;

export function ReposImportView({
  matrix,
  tokens,
  computeAccounts = [],
  versions = [],
  selectedVersion = '',
  mode = 'assets',
  onDataChanged,
  onNotify,
  onOpenInherit,
  onJumpScanTasks,
  onVersionCreated,
}: Props) {
  const { permissions, canExecuteRepo } = useAuth();
  const [search, setSearch] = useState('');
  const [importOpen, setImportOpen] = useState(false);
  const [importFormat, setImportFormat] = useState<'yaml' | 'csv'>('yaml');
  const [importContent, setImportContent] = useState(SAMPLE_YAML_TEMPLATE);
  const [importing, setImporting] = useState(false);
  const [probingId, setProbingId] = useState<string | null>(null);
  const [tomlRepoId, setTomlRepoId] = useState<string | null>(null);
  const [customizedTomlRepoIds, setCustomizedTomlRepoIds] = useState<Set<string>>(new Set());

  const loadTomlOverview = useCallback(() => {
    api
      .getRepoTomlOverview(selectedVersion || undefined)
      .then((res) => {
        setCustomizedTomlRepoIds(
          new Set(res.repos.filter((r) => r.customized).map((r) => r.repo_branch_id)),
        );
      })
      .catch(() => {
        // ignore background indicator error
      });
  }, [selectedVersion]);

  useEffect(() => {
    loadTomlOverview();
  }, [loadTomlOverview, matrix.length]);

  const [inheritOpen, setInheritOpen] = useState(false);
  const [checkedIds, setCheckedIds] = useState<Set<string>>(new Set());
  const [scanModalState, setScanModalState] = useState<{
    open: boolean;
    mode: 'SINGLE' | 'SELECTED' | 'VERSION';
    repoIds: string[];
  }>({
    open: false,
    mode: 'SINGLE',
    repoIds: [],
  });

  const [createOpen, setCreateOpen] = useState(false);
  const [editingRepo, setEditingRepo] = useState<RepoMatrixRow | null>(null);
  const [formState, setFormState] = useState({
    repo_name: '',
    subsystem: '内核调度',
    git_url: '',
    branch: 'release/v4.0-rc2',
    version_code: 'V4.0.0-RC2',
    dev_owner: '',
    security_owner: '安俊 (sec-anjun)',
    dts_project_key: 'DTS-PLAT-OS',
    dts_default_assignee: '',
    token_id: '',
    compute_account_id: '',
    auto_dts_enabled: false,
    auto_dts_min_severity: 'CRITICAL' as Severity,
    scan_cron: '0 2 * * *',
  });

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return matrix;
    return matrix.filter(
      (r) =>
        r.repo_name.toLowerCase().includes(q) ||
        r.subsystem.toLowerCase().includes(q) ||
        r.dev_owner.toLowerCase().includes(q) ||
        r.version_code.toLowerCase().includes(q) ||
        r.dts_project_key.toLowerCase().includes(q),
    );
  }, [matrix, search]);

  const pagination = usePagination(filtered, 15);
  useEffect(() => {
    pagination.resetPage();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [search]);

  useEffect(() => {
    // Prune checked IDs that no longer exist in matrix
    const valid = new Set(matrix.map((m) => m.id));
    setCheckedIds((prev) => {
      let changed = false;
      const next = new Set<string>();
      prev.forEach((id) => {
        if (valid.has(id)) next.add(id);
        else changed = true;
      });
      return changed ? next : prev;
    });
  }, [matrix]);

  const pageAllChecked =
    pagination.pagedItems.length > 0 &&
    pagination.pagedItems.every((r) => checkedIds.has(r.id));
  const allFilteredChecked =
    filtered.length > 0 && filtered.every((r) => checkedIds.has(r.id));

  const toggleRowChecked = (id: string) => {
    setCheckedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const togglePageAll = () => {
    setCheckedIds((prev) => {
      const next = new Set(prev);
      if (pageAllChecked) {
        pagination.pagedItems.forEach((r) => next.delete(r.id));
      } else {
        pagination.pagedItems.forEach((r) => next.add(r.id));
      }
      return next;
    });
  };

  const selectAllFiltered = () => {
    setCheckedIds(new Set(filtered.map((r) => r.id)));
  };

  const selectedToken = useMemo(
    () => tokens.find((t) => t.id === formState.token_id) || null,
    [tokens, formState.token_id],
  );

  const validateRepoForm = (requireVersionAndBranch: boolean): string | null => {
    const checks = [
      validateNonEmpty(formState.repo_name, '仓库名称'),
      validateNonEmpty(formState.subsystem, '所属子系统 / 团队'),
      validateRepoGitUrl(formState.git_url),
      validateGitBranch(formState.branch, '目标分支', requireVersionAndBranch),
      validateVersionCode(formState.version_code, '版本线标识', requireVersionAndBranch),
      validateNonEmpty(formState.dev_owner, '研发责任人'),
      validateNonEmpty(formState.security_owner, '安全责任人'),
      validateNonEmpty(formState.dts_project_key, 'DTS 项目标识'),
      validateFiveFieldCron(formState.scan_cron, '定时 Cron 表达式', false),
    ];
    return checks.find(Boolean) || null;
  };

  const handleImportSubmit = async () => {
    const contentErr = validateNonEmpty(importContent, '批量导入清单元数据', 1000000);
    if (contentErr) {
      onNotify(contentErr, true);
      return;
    }
    setImporting(true);
    try {
      const res = await api.importRepos(importFormat, importContent);
      onNotify(
        `批量导入完成：新增 ${res.created} 个，更新 ${res.updated} 个${
          res.errors.length > 0 ? `，${res.errors.length} 条存在错误` : ''
        }`,
        res.errors.length > 0 && res.created + res.updated === 0,
      );
      setImportOpen(false);
      onDataChanged();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : '导入失败', true);
    } finally {
      setImporting(false);
    }
  };

  const openEdit = (row: RepoMatrixRow) => {
    setEditingRepo(row);
    setFormState({
      repo_name: row.repo_name,
      subsystem: row.subsystem,
      git_url: row.git_url,
      branch: row.branch,
      version_code: row.version_code,
      dev_owner: row.dev_owner,
      security_owner: row.security_owner,
      dts_project_key: row.dts_project_key,
      dts_default_assignee: row.dts_default_assignee,
      token_id: row.token_id || '',
      compute_account_id: row.compute_account_id || '',
      auto_dts_enabled: row.auto_dts_enabled,
      auto_dts_min_severity: row.auto_dts_min_severity,
      scan_cron: row.scan_cron,
    });
  };

  const handleSaveEdit = async () => {
    if (!editingRepo) return;
    const errMsg = validateRepoForm(false);
    if (errMsg) {
      onNotify(errMsg, true);
      return;
    }
    try {
      await api.updateRepo(editingRepo.id, {
        ...formState,
        repo_name: formState.repo_name.trim(),
        subsystem: formState.subsystem.trim(),
        git_url: formState.git_url.trim(),
        branch: formState.branch.trim(),
        version_code: formState.version_code.trim(),
        dev_owner: formState.dev_owner.trim(),
        security_owner: formState.security_owner.trim(),
        dts_project_key: formState.dts_project_key.trim(),
        dts_default_assignee: formState.dts_default_assignee.trim(),
        scan_cron: formState.scan_cron.trim(),
        token_id: formState.token_id || null,
        compute_account_id: formState.compute_account_id || null,
      });
      onNotify(`已更新 ${editingRepo.repo_name} (${editingRepo.version_code}) 配置`);
      setEditingRepo(null);
      onDataChanged();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : '更新失败', true);
    }
  };

  const handleCreateRepo = async () => {
    const errMsg = validateRepoForm(true);
    if (errMsg) {
      onNotify(errMsg, true);
      return;
    }
    try {
      await api.createRepo({
        ...formState,
        repo_name: formState.repo_name.trim(),
        subsystem: formState.subsystem.trim(),
        git_url: formState.git_url.trim(),
        branch: formState.branch.trim(),
        version_code: formState.version_code.trim(),
        dev_owner: formState.dev_owner.trim(),
        security_owner: formState.security_owner.trim(),
        dts_project_key: formState.dts_project_key.trim(),
        dts_default_assignee: formState.dts_default_assignee.trim(),
        scan_cron: formState.scan_cron.trim(),
        token_id: formState.token_id || null,
        compute_account_id: formState.compute_account_id || null,
      });
      onNotify(`已新增仓库分支 ${formState.repo_name.trim()} (${formState.version_code.trim()})`);
      setCreateOpen(false);
      onDataChanged();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : '新增失败', true);
    }
  };

  const handleProbeGit = async (row: RepoMatrixRow) => {
    setProbingId(row.id);
    try {
      const res = await api.probeRepoGit(row.id, { update_baseline: true });
      if (res.reachable) {
        onNotify(
          `Git 探测成功 [${row.repo_name}]: ${res.branch} -> ${res.remote_commit_sha?.slice(0, 12) || '已连通'}${
            res.changed_vs_recorded ? '（检测到新提交，已刷新基线）' : '（与当前基线一致）'
          }`,
        );
        onDataChanged();
      } else {
        onNotify(`Git 探测未连通 [${row.repo_name}]: ${res.message}`, true);
      }
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Git 连通性探测失败', true);
    } finally {
      setProbingId(null);
    }
  };

  const handleFileImport = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const isCsv = file.name.toLowerCase().endsWith('.csv');
    setImportFormat(isCsv ? 'csv' : 'yaml');
    const reader = new FileReader();
    reader.onload = () => {
      if (typeof reader.result === 'string') {
        setImportContent(reader.result);
      }
    };
    reader.readAsText(file, 'utf8');
  };

  if (mode === 'onboarding') {
    return (
      <div className="space-y-5">
        <div className="bg-white border border-slate-200 rounded-lg p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h3 className="text-base font-semibold text-slate-900">
                批量导入代码仓库 (YAML / CSV)
              </h3>
              <p className="text-xs text-slate-500 mt-0.5">
                平台支持通用代码仓库台账接入（当前默认支持 C 语言仓库扫描） · 支持字段: repo_name,
                subsystem, git_url, branch, version_code, dev_owner, security_owner,
                dts_project_key, dts_default_assignee
              </p>
            </div>

            <div className="flex items-center gap-2">
              <div className="flex items-center gap-1 p-1 bg-slate-100 rounded-md">
                <button
                  type="button"
                  onClick={() => {
                    setImportFormat('yaml');
                    setImportContent(SAMPLE_YAML_TEMPLATE);
                  }}
                  className={`px-2.5 py-1 text-xs font-medium rounded ${
                    importFormat === 'yaml'
                      ? 'bg-white text-slate-900 shadow-xs'
                      : 'text-slate-600'
                  }`}
                >
                  YAML
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setImportFormat('csv');
                    setImportContent(SAMPLE_CSV_TEMPLATE);
                  }}
                  className={`px-2.5 py-1 text-xs font-medium rounded ${
                    importFormat === 'csv'
                      ? 'bg-white text-slate-900 shadow-xs'
                      : 'text-slate-600'
                  }`}
                >
                  CSV
                </button>
              </div>
              <label className="cursor-pointer px-3 py-1.5 text-xs font-medium border border-slate-200 rounded-md text-slate-700 hover:bg-slate-50">
                选择本地文件
                <input
                  type="file"
                  accept=".yaml,.yml,.csv"
                  onChange={handleFileImport}
                  className="hidden"
                />
              </label>
            </div>
          </div>

          <textarea
            rows={16}
            value={importContent}
            onChange={(e) => setImportContent(e.target.value)}
            className="w-full text-xs font-mono border border-slate-200 rounded-md p-3 bg-slate-50 focus:outline-none focus:border-blue-600"
          />

          <div className="flex flex-wrap items-center justify-between gap-3 pt-2 border-t border-slate-100">
            <span className="text-xs text-slate-500">
              {permissions.can_manage_assets
                ? '已存在相同 (repo_name, branch, version_code) 的记录将自动更新责任人与 DTS 映射'
                : '当前身份仅具备只读查看权限，仅平台管理员（ADMIN）可执行批量仓库导入'}
            </span>
            <button
              type="button"
              disabled={importing || !permissions.can_manage_assets}
              onClick={handleImportSubmit}
              className="px-4 py-2 text-xs font-medium bg-slate-900 text-white rounded-md hover:bg-slate-800 disabled:opacity-50 disabled:cursor-not-allowed"
            >
              {importing ? '正在导入...' : '执行批量导入 / 更新'}
            </button>
          </div>
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-5">
      <div className="bg-white border border-slate-200 rounded-lg p-4 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-3">
          <div className="relative">
            <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="搜索代码仓库、责任人、版本..."
              className="pl-8 pr-3 py-1.5 text-xs border border-slate-200 rounded-md w-64 focus:outline-none focus:border-blue-600"
            />
          </div>
          <span className="text-xs text-slate-500 font-mono tabular-nums">
            共 {filtered.length} 个仓库分支目标
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            disabled={!permissions.can_execute_any_scan}
            title={
              permissions.can_execute_any_scan
                ? undefined
                : '按版本全仓扫描需平台管理员或安全工程师权限'
            }
            onClick={() =>
              setScanModalState({
                open: true,
                mode: 'VERSION',
                repoIds: [],
              })
            }
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium border border-slate-200 bg-white text-slate-800 rounded-md hover:bg-slate-50 whitespace-nowrap disabled:opacity-50 disabled:cursor-not-allowed"
          >
            <Layers className="w-3.5 h-3.5 text-[#C9372C]" />
            <span>按版本批量扫描</span>
          </button>
          <button
            type="button"
            disabled={!permissions.can_manage_assets}
            title={permissions.can_manage_assets ? undefined : '仅平台管理员可批量导入仓库'}
            onClick={() => {
              setImportFormat('yaml');
              setImportContent(SAMPLE_YAML_TEMPLATE);
              setImportOpen(true);
            }}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium border border-slate-200 bg-white text-slate-800 rounded-md hover:bg-slate-50 whitespace-nowrap disabled:opacity-50 disabled:cursor-not-allowed"
          >
            <FileUp className="w-3.5 h-3.5" />
            <span>YAML / CSV 批量导入</span>
          </button>
          <button
            type="button"
            disabled={!permissions.can_manage_assets}
            title={permissions.can_manage_assets ? undefined : '仅平台管理员可执行版本资产继承'}
            onClick={() => (onOpenInherit ? onOpenInherit() : setInheritOpen(true))}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium border border-slate-200 bg-white text-slate-800 rounded-md hover:bg-slate-50 whitespace-nowrap disabled:opacity-50 disabled:cursor-not-allowed"
          >
            <GitFork className="w-3.5 h-3.5 text-slate-700" />
            <span>继承版本</span>
          </button>
          <button
            type="button"
            disabled={!permissions.can_manage_assets}
            title={permissions.can_manage_assets ? undefined : '仅平台管理员可新增仓库分支'}
            onClick={() => {
              const defaultToken = tokens[0];
              const defaultHost = defaultToken?.host_domain || 'codehub-y.test.com';
              setFormState({
                repo_name: '',
                subsystem: '核心模块',
                git_url: `https://${defaultHost}/embedded/`,
                branch: 'release/v4.0-rc2',
                version_code: selectedVersion || 'V4.0.0-RC2',
                dev_owner: '张伟 (zhangwei)',
                security_owner: '安俊 (sec-anjun)',
                dts_project_key: 'DTS-PLAT-OS',
                dts_default_assignee: '张伟 (zhangwei)',
                token_id: defaultToken?.id || '',
                compute_account_id: '',
                auto_dts_enabled: false,
                auto_dts_min_severity: 'CRITICAL',
                scan_cron: '0 2 * * *',
              });
              setCreateOpen(true);
            }}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium bg-slate-900 text-white rounded-md hover:bg-slate-800 whitespace-nowrap disabled:opacity-50 disabled:cursor-not-allowed"
          >
            <Plus className="w-3.5 h-3.5" />
            <span>新增仓库分支</span>
          </button>
        </div>
      </div>

      {/* Multi-Select Batch Action Bar */}
      {checkedIds.size > 0 && (
        <div className="bg-slate-900 text-slate-100 rounded-lg px-4 py-2.5 flex flex-wrap items-center justify-between gap-3 text-xs">
          <div className="flex flex-wrap items-center gap-3">
            <span className="font-mono tabular-nums">
              已选择 <strong className="text-white">{checkedIds.size}</strong> 个仓库分支资产
            </span>
            {pageAllChecked && !allFilteredChecked && filtered.length > pagination.pagedItems.length && (
              <button
                type="button"
                onClick={selectAllFiltered}
                className="text-amber-300 hover:text-amber-200 underline"
              >
                选中当前筛选全部 {filtered.length} 个仓库
              </button>
            )}
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => setCheckedIds(new Set())}
              className="px-2.5 py-1 text-xs text-slate-300 hover:text-white"
            >
              清空选择
            </button>
            {(() => {
              const allCheckedAuthorized = Array.from(checkedIds).every((id) =>
                canExecuteRepo(id),
              );
              return (
                <button
                  type="button"
                  disabled={!allCheckedAuthorized}
                  title={
                    allCheckedAuthorized
                      ? undefined
                      : '所选包含您非责任人的仓库，仅可批量扫描名下责任仓库'
                  }
                  onClick={() =>
                    setScanModalState({
                      open: true,
                      mode: 'SELECTED',
                      repoIds: Array.from(checkedIds),
                    })
                  }
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium bg-[#C9372C] hover:bg-[#B22D23] text-white rounded-md whitespace-nowrap disabled:opacity-50 disabled:cursor-not-allowed"
                >
                  <Play className="w-3.5 h-3.5" />
                  <span>批量扫描 ({checkedIds.size})</span>
                </button>
              );
            })()}
          </div>
        </div>
      )}

      <div className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-200 bg-slate-50/70 text-[11px] font-semibold text-slate-500">
                <th className="py-2.5 pl-4 pr-2 w-9">
                  <input
                    type="checkbox"
                    checked={pageAllChecked}
                    onChange={togglePageAll}
                    aria-label="全选当前页仓库"
                  />
                </th>
                <th className="py-2.5 px-3">仓库名 / Git 地址</th>
                <th className="py-2.5 px-3">版本 / 分支</th>
                <th className="py-2.5 px-3">研发责任人 / 安全责任人</th>
                <th className="py-2.5 px-3">DTS 项目 & 默认指派人</th>
                <th className="py-2.5 px-3">访问凭证 / AI 算力账号</th>
                <th className="py-2.5 px-4 text-right">操作</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 text-xs">
              {pagination.pagedItems.map((row) => (
                <tr
                  key={row.id}
                  className={`hover:bg-slate-50/80 transition-colors ${
                    checkedIds.has(row.id) ? 'bg-slate-50' : ''
                  }`}
                >
                  <td className="py-2.5 pl-4 pr-2">
                    <input
                      type="checkbox"
                      checked={checkedIds.has(row.id)}
                      onChange={() => toggleRowChecked(row.id)}
                      aria-label={`选择 ${row.repo_name}`}
                    />
                  </td>
                  <td className="py-2.5 px-3">
                    <div className="font-mono font-semibold text-slate-900">{row.repo_name}</div>
                    <div className="font-mono text-[11px] text-slate-400 truncate max-w-xs mt-0.5">
                      {row.git_url}
                    </div>
                  </td>
                  <td className="py-2.5 px-3 whitespace-nowrap">
                    <div className="font-mono text-slate-900">{row.version_code}</div>
                    <div className="font-mono text-[11px] text-slate-500 mt-0.5">{row.branch}</div>
                    {row.inherited_from_version && (
                      <div className="text-[11px] text-slate-400 mt-0.5">
                        继承自 {row.inherited_from_version}
                      </div>
                    )}
                  </td>
                  <td className="py-2.5 px-3 whitespace-nowrap">
                    <div className="text-slate-900">研发: {row.dev_owner}</div>
                    <div className="text-[11px] text-slate-500 mt-0.5">
                      安全: {row.security_owner}
                    </div>
                  </td>
                  <td className="py-2.5 px-3 whitespace-nowrap">
                    <div className="font-mono text-slate-900">{row.dts_project_key}</div>
                    <div className="text-[11px] text-slate-500 mt-0.5">
                      指派: {row.dts_default_assignee}
                      {row.auto_dts_enabled && ` · 自动(${row.auto_dts_min_severity})`}
                    </div>
                  </td>
                  <td className="py-2.5 px-3 whitespace-nowrap">
                    <div className="text-slate-700">
                      {row.token_name || '未绑定 Token'} ·{' '}
                      <span className="font-mono text-[11px] text-slate-400">{row.scan_cron}</span>
                    </div>
                    <div className="text-[11px] mt-0.5">
                      <span
                        className={
                          row.compute_resolve_mode === 'UNCONFIGURED'
                            ? 'text-red-600 font-medium'
                            : row.compute_resolve_mode === 'REPO_BOUND'
                              ? 'text-slate-800 font-medium'
                              : row.compute_resolve_mode === 'TEAM_POOL'
                                ? 'text-blue-700 font-medium'
                                : 'text-[#C9372C] font-medium'
                        }
                      >
                        {row.effective_compute_account_name || '未配置算力'}
                      </span>
                      {row.compute_resolve_mode && (
                        <span className="text-slate-400 ml-1">
                          ({RESOLVE_MODE_LABEL[row.compute_resolve_mode]})
                        </span>
                      )}
                    </div>
                  </td>
                  <td className="py-2.5 px-4 text-right whitespace-nowrap space-x-2.5">
                    {row.active_task_status && row.active_task_id && (
                      <button
                        type="button"
                        onClick={() => onJumpScanTasks?.(row.active_task_id || undefined)}
                        className="text-[11px] font-medium text-amber-700 hover:text-amber-900 underline"
                      >
                        {row.active_task_status === 'RUNNING' ? '扫描中' : '排队中'}
                      </button>
                    )}
                    <button
                      type="button"
                      disabled={!canExecuteRepo(row.id) || probingId === row.id}
                      title={
                        canExecuteRepo(row.id)
                          ? '执行真实 git ls-remote 探测远端分支 HEAD'
                          : '仅仓库责任人或管理员可触发探测'
                      }
                      onClick={() => void handleProbeGit(row)}
                      className="inline-flex items-center gap-1 text-xs font-medium text-slate-700 hover:text-slate-900 disabled:opacity-40 disabled:cursor-not-allowed"
                    >
                      <RefreshCw
                        className={`w-3.5 h-3.5 ${probingId === row.id ? 'animate-spin' : ''}`}
                      />
                      <span>{probingId === row.id ? '探测中' : '探测 Git'}</span>
                    </button>
                    <button
                      type="button"
                      disabled={!canExecuteRepo(row.id)}
                      title={
                        canExecuteRepo(row.id)
                          ? undefined
                          : '仅该仓库研发/安全责任人或安全管理员可触发扫描'
                      }
                      onClick={() =>
                        setScanModalState({
                          open: true,
                          mode: 'SINGLE',
                          repoIds: [row.id],
                        })
                      }
                      className="inline-flex items-center gap-1 text-xs font-medium text-[#C9372C] hover:text-[#9E261E] disabled:opacity-40 disabled:cursor-not-allowed"
                    >
                      <Play className="w-3.5 h-3.5" />
                      <span>立即扫描</span>
                    </button>
                    <button
                      type="button"
                      onClick={() => setTomlRepoId(row.id)}
                      title="配置仓库级 .codeagent/secguard-clang/secguard.toml"
                      className="inline-flex items-center gap-1 text-xs font-medium text-slate-700 hover:text-slate-900"
                    >
                      <FileCode2
                        className={`w-3.5 h-3.5 ${
                          customizedTomlRepoIds.has(row.id) ? 'text-emerald-700' : 'text-slate-500'
                        }`}
                      />
                      <span>{customizedTomlRepoIds.has(row.id) ? 'TOML(已定制)' : 'TOML配置'}</span>
                    </button>
                    {permissions.can_manage_assets && (
                      <button
                        type="button"
                        onClick={() => openEdit(row)}
                        className="inline-flex items-center gap-1 text-xs font-medium text-blue-600 hover:text-blue-800"
                      >
                        <Edit3 className="w-3.5 h-3.5" />
                        <span>编辑</span>
                      </button>
                    )}
                  </td>
                </tr>
              ))}
              {filtered.length === 0 && (
                <tr>
                  <td colSpan={7} className="py-12 text-center text-sm text-slate-500">
                    暂无匹配的代码仓库分支记录。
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
      </div>

      {/* Batch Import Modal */}
      {importOpen && (
        <div className="fixed inset-0 z-50 bg-slate-900/40 flex items-center justify-center p-4">
          <div className="bg-white border border-slate-200 rounded-lg max-w-2xl w-full p-6 space-y-4">
            <div className="flex items-center justify-between">
              <h3 className="text-base font-semibold text-slate-900">
                批量导入代码仓库 (YAML / CSV)
              </h3>
              <div className="flex items-center gap-1 p-1 bg-slate-100 rounded-md">
                <button
                  type="button"
                  onClick={() => {
                    setImportFormat('yaml');
                    setImportContent(SAMPLE_YAML_TEMPLATE);
                  }}
                  className={`px-2.5 py-1 text-xs font-medium rounded ${
                    importFormat === 'yaml' ? 'bg-white text-slate-900 shadow-xs' : 'text-slate-600'
                  }`}
                >
                  YAML
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setImportFormat('csv');
                    setImportContent(SAMPLE_CSV_TEMPLATE);
                  }}
                  className={`px-2.5 py-1 text-xs font-medium rounded ${
                    importFormat === 'csv' ? 'bg-white text-slate-900 shadow-xs' : 'text-slate-600'
                  }`}
                >
                  CSV
                </button>
              </div>
            </div>

            <div className="flex items-center justify-between text-xs text-slate-500">
              <span>
                支持字段: repo_name, git_url, branch, version_code, dev_owner, security_owner,
                dts_project_key, dts_default_assignee
              </span>
              <label className="cursor-pointer text-blue-600 hover:text-blue-800 font-medium">
                选择本地文件
                <input
                  type="file"
                  accept=".yaml,.yml,.csv"
                  onChange={handleFileImport}
                  className="hidden"
                />
              </label>
            </div>

            <textarea
              rows={12}
              value={importContent}
              onChange={(e) => setImportContent(e.target.value)}
              className="w-full text-xs font-mono border border-slate-200 rounded-md p-3 bg-slate-50 focus:outline-none focus:border-blue-600"
            />

            <div className="flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setImportOpen(false)}
                className="px-4 py-2 text-xs font-medium text-slate-700 border border-slate-200 rounded-md hover:bg-slate-50"
              >
                取消
              </button>
              <button
                type="button"
                disabled={importing}
                onClick={handleImportSubmit}
                className="px-4 py-2 text-xs font-medium bg-slate-900 text-white rounded-md hover:bg-slate-800 disabled:opacity-50"
              >
                {importing ? '正在导入...' : '执行批量导入 / 更新'}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Edit / Create Repo Modal */}
      {(editingRepo || createOpen) && (
        <div className="fixed inset-0 z-50 bg-slate-900/40 flex items-center justify-center p-4">
          <div className="bg-white border border-slate-200 rounded-lg max-w-xl w-full p-6 space-y-4 max-h-[90vh] overflow-y-auto">
            <h3 className="text-base font-semibold text-slate-900">
              {editingRepo
                ? `配置仓库责任人与提单策略：${editingRepo.repo_name}`
                : '新增代码仓库分支'}
            </h3>

            <div className="flex items-start gap-2 rounded-md border border-slate-200 bg-slate-50 px-3 py-2 text-xs text-slate-600">
              <Info className="w-4 h-4 text-slate-500 shrink-0 mt-0.5" />
              <div>
                <span className="font-medium text-slate-800">语言支持提示：</span>
                平台采用通用多语言仓库治理架构设计，当前仅支持{' '}
                <span className="font-mono font-semibold text-slate-900">C 语言</span>{' '}
                仓库扫描与 SARIF 接入，后续版本将逐步扩展其他语言分析引擎。
              </div>
            </div>

            <div className="grid grid-cols-2 gap-3 text-xs">
              <div>
                <label className="block font-medium text-slate-700 mb-1">仓库名称</label>
                <input
                  type="text"
                  disabled={Boolean(editingRepo)}
                  value={formState.repo_name}
                  onChange={(e) => setFormState({ ...formState, repo_name: e.target.value })}
                  className="w-full font-mono border border-slate-200 rounded-md px-3 py-1.5 disabled:bg-slate-100"
                />
              </div>
              <div>
                <label className="block font-medium text-slate-700 mb-1">所属子系统</label>
                <input
                  type="text"
                  value={formState.subsystem}
                  onChange={(e) => setFormState({ ...formState, subsystem: e.target.value })}
                  className="w-full border border-slate-200 rounded-md px-3 py-1.5"
                />
              </div>
              <div className="col-span-2">
                <label className="block font-medium text-slate-700 mb-1">Git 仓库地址</label>
                <input
                  type="text"
                  value={formState.git_url}
                  onChange={(e) => setFormState({ ...formState, git_url: e.target.value })}
                  className="w-full font-mono border border-slate-200 rounded-md px-3 py-1.5"
                />
              </div>
              <div>
                <label className="block font-medium text-slate-700 mb-1">代码分支</label>
                <input
                  type="text"
                  disabled={Boolean(editingRepo)}
                  value={formState.branch}
                  onChange={(e) => setFormState({ ...formState, branch: e.target.value })}
                  className="w-full font-mono border border-slate-200 rounded-md px-3 py-1.5 disabled:bg-slate-100"
                />
              </div>
              <div>
                <label className="block font-medium text-slate-700 mb-1">对应发布版本</label>
                <input
                  type="text"
                  disabled={Boolean(editingRepo)}
                  value={formState.version_code}
                  onChange={(e) => setFormState({ ...formState, version_code: e.target.value })}
                  className="w-full font-mono border border-slate-200 rounded-md px-3 py-1.5 disabled:bg-slate-100"
                />
              </div>
              <div>
                <label className="block font-medium text-slate-700 mb-1">研发责任人</label>
                <input
                  type="text"
                  value={formState.dev_owner}
                  onChange={(e) => setFormState({ ...formState, dev_owner: e.target.value })}
                  className="w-full border border-slate-200 rounded-md px-3 py-1.5"
                />
              </div>
              <div>
                <label className="block font-medium text-slate-700 mb-1">安全责任人</label>
                <input
                  type="text"
                  value={formState.security_owner}
                  onChange={(e) => setFormState({ ...formState, security_owner: e.target.value })}
                  className="w-full border border-slate-200 rounded-md px-3 py-1.5"
                />
              </div>
              <div>
                <label className="block font-medium text-slate-700 mb-1">DTS 项目 Key</label>
                <input
                  type="text"
                  value={formState.dts_project_key}
                  onChange={(e) => setFormState({ ...formState, dts_project_key: e.target.value })}
                  className="w-full font-mono border border-slate-200 rounded-md px-3 py-1.5"
                />
              </div>
              <div>
                <label className="block font-medium text-slate-700 mb-1">DTS 提单默认指派人</label>
                <input
                  type="text"
                  value={formState.dts_default_assignee}
                  onChange={(e) =>
                    setFormState({ ...formState, dts_default_assignee: e.target.value })
                  }
                  className="w-full border border-slate-200 rounded-md px-3 py-1.5"
                />
              </div>
              <div>
                <label className="block font-medium text-slate-700 mb-1">
                  Git 访问凭证 Token（含企业代码区分类）
                </label>
                <select
                  value={formState.token_id}
                  onChange={(e) => setFormState({ ...formState, token_id: e.target.value })}
                  className="w-full border border-slate-200 rounded-md px-3 py-1.5 bg-white"
                >
                  <option value="">未绑定</option>
                  {tokens.map((t) => (
                    <option key={t.id} value={t.id}>
                      [{GIT_PROVIDER_META[t.provider]?.label || t.provider}] {t.name} ({t.host_domain})
                    </option>
                  ))}
                </select>
                <div className="text-[11px] text-slate-500 mt-1">
                  {selectedToken
                    ? `所属区域：${GIT_PROVIDER_META[selectedToken.provider]?.label || selectedToken.provider} · 域名 ${selectedToken.host_domain}`
                    : '支持 Open (开放区) · CodeHub (黄区) · CodeHub (绿区) 等凭证'}
                </div>
              </div>
              <div>
                <label className="block font-medium text-slate-700 mb-1">定时扫描 Cron</label>
                <input
                  type="text"
                  value={formState.scan_cron}
                  onChange={(e) => setFormState({ ...formState, scan_cron: e.target.value })}
                  className="w-full font-mono border border-slate-200 rounded-md px-3 py-1.5"
                />
                <div className="text-[11px] text-slate-500 mt-1">
                  默认分析语言：C 语言 (secguard-clang)
                </div>
              </div>
              <div className="col-span-2">
                <label className="block font-medium text-slate-700 mb-1">
                  AI Agent 算力账号（算力资源池调度）
                </label>
                <select
                  value={formState.compute_account_id}
                  onChange={(e) =>
                    setFormState({ ...formState, compute_account_id: e.target.value })
                  }
                  className="w-full border border-slate-200 rounded-md px-3 py-1.5 bg-white"
                >
                  <option value="">
                    自动解析（优先团队共享资源池，未匹配则兜底全局默认调试账号）
                  </option>
                  <optgroup label="全局默认调试账号">
                    {computeAccounts
                      .filter((a) => a.account_tier === 'DEV_DEFAULT')
                      .map((a) => (
                        <option key={a.id} value={a.id}>
                          {a.name} · {a.model_name}
                          {a.is_default ? ' [当前默认]' : ''}
                        </option>
                      ))}
                  </optgroup>
                  <optgroup label="团队共享资源池">
                    {computeAccounts
                      .filter((a) => a.account_tier === 'TEAM_SHARED')
                      .map((a) => (
                        <option key={a.id} value={a.id}>
                          {a.name} · {a.owner_name} ({a.status})
                        </option>
                      ))}
                  </optgroup>
                  <optgroup label="员工独立账号">
                    {computeAccounts
                      .filter((a) => a.account_tier === 'DEDICATED')
                      .map((a) => (
                        <option key={a.id} value={a.id}>
                          {a.name} · {a.owner_name} ({a.used_today}/{a.daily_quota_limit})
                        </option>
                      ))}
                  </optgroup>
                </select>
                {editingRepo && editingRepo.effective_compute_account_name && (
                  <div className="text-[11px] text-slate-500 mt-1">
                    当前生效算力：{editingRepo.effective_compute_account_name} · 解析方式：
                    {editingRepo.compute_resolve_mode
                      ? RESOLVE_MODE_LABEL[editingRepo.compute_resolve_mode]
                      : '-'}
                  </div>
                )}
              </div>
            </div>

            <div className="flex items-center justify-between pt-2 border-t border-slate-200 text-xs">
              <label className="flex items-center gap-2 text-slate-700">
                <input
                  type="checkbox"
                  checked={formState.auto_dts_enabled}
                  onChange={(e) =>
                    setFormState({ ...formState, auto_dts_enabled: e.target.checked })
                  }
                />
                <span>高危新增漏洞自动提交 DTS 问题单 (最低级别：</span>
              </label>
              <select
                value={formState.auto_dts_min_severity}
                onChange={(e) =>
                  setFormState({ ...formState, auto_dts_min_severity: e.target.value as Severity })
                }
                className="border border-slate-200 rounded px-2 py-1 bg-white"
              >
                <option value="CRITICAL">CRITICAL</option>
                <option value="HIGH">HIGH</option>
                <option value="MEDIUM">MEDIUM</option>
              </select>
            </div>

            <div className="flex justify-end gap-2 pt-2">
              <button
                type="button"
                onClick={() => {
                  setEditingRepo(null);
                  setCreateOpen(false);
                }}
                className="px-4 py-2 text-xs font-medium text-slate-700 border border-slate-200 rounded-md hover:bg-slate-50"
              >
                取消
              </button>
              <button
                type="button"
                onClick={editingRepo ? handleSaveEdit : handleCreateRepo}
                className="px-4 py-2 text-xs font-medium bg-slate-900 text-white rounded-md hover:bg-slate-800"
              >
                保存配置
              </button>
            </div>
          </div>
        </div>
      )}
      {/* Version Inheritance Wizard Modal */}
      <VersionInheritWizard
        open={inheritOpen}
        onClose={() => setInheritOpen(false)}
        versions={versions}
        matrix={matrix}
        defaultSourceVersion={selectedVersion}
        onInherited={(newVer) => {
          onDataChanged();
          onVersionCreated?.(newVer);
        }}
        onNotify={onNotify}
      />

      {/* Single / Batch / Version Scan Modal */}
      <BatchScanModal
        open={scanModalState.open}
        onClose={() => setScanModalState((s) => ({ ...s, open: false }))}
        initialMode={scanModalState.mode}
        initialRepoIds={scanModalState.repoIds}
        versions={versions}
        matrix={matrix}
        defaultVersion={selectedVersion}
        onSubmitted={(taskId) => {
          setCheckedIds(new Set());
          onDataChanged();
          if (taskId) {
            onJumpScanTasks?.(taskId);
          }
        }}
        onNotify={onNotify}
      />

      {/* Repository secguard.toml Modal */}
      <SecguardTomlEditorModal
        open={Boolean(tomlRepoId)}
        repoBranchId={tomlRepoId}
        onClose={() => setTomlRepoId(null)}
        onSaved={() => loadTomlOverview()}
        onNotify={onNotify}
      />
    </div>
  );
}
