import {
  AlertCircle,
  CheckCircle2,
  ChevronLeft,
  ChevronRight,
  GitFork,
  History,
  Info,
  X,
} from 'lucide-react';
import { Fragment, useEffect, useMemo, useRef, useState } from 'react';
import { api } from '../lib/api';
import {
  validateFiveFieldCron,
  validateGitBranch,
  validateNonEmpty,
  validateVersionCode,
} from '../lib/validation';
import type {
  InheritDraftItem,
  InheritPrecheckResult,
  RepoMatrixRow,
  VersionInheritanceRecord,
  VersionSummary,
} from '../shared/types';
import { PaginationBar, usePagination } from './PaginationBar';
import { formatShortTime } from './StatusText';

interface Props {
  open?: boolean;
  variant?: 'modal' | 'page';
  onClose?: () => void;
  versions: VersionSummary[];
  matrix: RepoMatrixRow[];
  defaultSourceVersion?: string;
  onInherited: (newVersion: string) => void;
  onDataChanged?: () => void;
  onNotify: (msg: string, isError?: boolean) => void;
}

const STEPS = [
  { num: 1, label: '选择来源版本' },
  { num: 2, label: '设置目标版本' },
  { num: 3, label: '继承预览' },
  { num: 4, label: '预检和确认' },
  { num: 5, label: '创建结果' },
] as const;

export function VersionInheritWizard({
  open = true,
  variant = 'modal',
  onClose,
  versions,
  matrix,
  defaultSourceVersion,
  onInherited,
  onDataChanged,
  onNotify,
}: Props) {
  const [activeTab, setActiveTab] = useState<'wizard' | 'logs'>('wizard');
  const [step, setStep] = useState<1 | 2 | 3 | 4 | 5>(1);
  const [sourceVersion, setSourceVersion] = useState<string>('');
  const [targetVersion, setTargetVersion] = useState<string>('');
  const [draftSearch, setDraftSearch] = useState<string>('');
  const [draftItems, setDraftItems] = useState<InheritDraftItem[]>([]);

  // Bulk branch editor state in Step 2
  const [bulkMode, setBulkMode] = useState<'SET' | 'REPLACE'>('SET');
  const [bulkBranchValue, setBulkBranchValue] = useState('');
  const [bulkFind, setBulkFind] = useState('');
  const [bulkReplace, setBulkReplace] = useState('');

  // Step 4 Precheck
  const [precheckLoading, setPrecheckLoading] = useState(false);
  const [precheck, setPrecheck] = useState<InheritPrecheckResult | null>(null);

  // Step 5 Execution Result
  const [submitting, setSubmitting] = useState(false);
  const [executionRecord, setExecutionRecord] = useState<VersionInheritanceRecord | null>(null);

  // Logs Tab
  const [logs, setLogs] = useState<VersionInheritanceRecord[]>([]);
  const [logsLoading, setLogsLoading] = useState(false);
  const [expandedLogId, setExpandedLogId] = useState<string | null>(null);

  const wasOpenRef = useRef(false);

  // Initialize wizard state only on open transition (never wipe progress when versions refresh mid-flow)
  useEffect(() => {
    const isVisible = variant === 'page' ? true : open;
    if (!isVisible) {
      wasOpenRef.current = false;
      return;
    }
    if (!wasOpenRef.current) {
      wasOpenRef.current = true;
      setActiveTab('wizard');
      setStep(1);
      const initialSource =
        defaultSourceVersion && versions.some((v) => v.version_code === defaultSourceVersion)
          ? defaultSourceVersion
          : versions[0]?.version_code || '';
      setSourceVersion(initialSource);
      setTargetVersion('');
      setDraftSearch('');
      setPrecheck(null);
      setExecutionRecord(null);
    } else if (!sourceVersion && versions.length > 0) {
      const initialSource =
        defaultSourceVersion && versions.some((v) => v.version_code === defaultSourceVersion)
          ? defaultSourceVersion
          : versions[0]?.version_code || '';
      setSourceVersion(initialSource);
    }
  }, [open, variant, defaultSourceVersion, versions, sourceVersion]);

  const [sourceRepos, setSourceRepos] = useState<RepoMatrixRow[]>([]);
  const [sourceLoading, setSourceLoading] = useState(false);

  // Load drafts whenever sourceVersion changes in Step 1
  useEffect(() => {
    const isVisible = variant === 'page' ? true : open;
    if (!isVisible || !sourceVersion) {
      setSourceRepos([]);
      setDraftItems([]);
      return;
    }
    let cancelled = false;
    setSourceLoading(true);
    api
      .getRepos(sourceVersion)
      .then((res) => {
        if (cancelled) return;
        setSourceRepos(res.repos);
        setDraftItems(
          res.repos.map((r) => ({
            source_repo_branch_id: r.id,
            repo_name: r.repo_name,
            subsystem: r.subsystem,
            git_url: r.git_url,
            source_branch: r.branch,
            target_branch: r.branch,
            dev_owner: r.dev_owner,
            security_owner: r.security_owner,
            dts_project_key: r.dts_project_key,
            dts_default_assignee: r.dts_default_assignee,
            token_id: r.token_id,
            token_name: r.token_name,
            compute_account_id: r.compute_account_id ?? null,
            scan_cron: r.scan_cron,
            auto_dts_enabled: r.auto_dts_enabled,
            auto_dts_min_severity: r.auto_dts_min_severity,
            ci_push_enabled: r.ci_push_enabled,
          })),
        );
        setBulkFind(res.repos[0]?.branch || '');
        setBulkBranchValue('');
        setBulkReplace('');
      })
      .catch((err) => {
        if (!cancelled) {
          onNotify(err instanceof Error ? err.message : '读取来源版本仓库资产失败', true);
        }
      })
      .finally(() => {
        if (!cancelled) setSourceLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [open, variant, sourceVersion, onNotify]);

  const filteredDraftItems = useMemo(() => {
    const q = draftSearch.trim().toLowerCase();
    if (!q) return draftItems;
    return draftItems.filter(
      (d) =>
        d.repo_name.toLowerCase().includes(q) ||
        d.target_branch.toLowerCase().includes(q) ||
        d.dev_owner.toLowerCase().includes(q) ||
        d.dts_project_key.toLowerCase().includes(q),
    );
  }, [draftItems, draftSearch]);

  const loadLogs = async () => {
    setLogsLoading(true);
    try {
      const res = await api.getInheritanceLogs();
      setLogs(res.logs);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : '加载继承追溯记录失败', true);
    } finally {
      setLogsLoading(false);
    }
  };

  useEffect(() => {
    const isVisible = variant === 'page' ? true : open;
    if (isVisible && activeTab === 'logs') {
      void loadLogs();
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, variant, activeTab]);

  const draftPagination = usePagination(filteredDraftItems, 10);
  useEffect(() => {
    draftPagination.resetPage();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [draftSearch]);
  const previewPagination = usePagination(draftItems, 10);
  const precheckPagination = usePagination(precheck?.items || [], 10);
  const resultPagination = usePagination(executionRecord?.results || [], 10);
  const logsPagination = usePagination(logs, 8);

  const runPrecheck = async () => {
    setPrecheckLoading(true);
    try {
      const res = await api.precheckVersionInheritance({
        source_version: sourceVersion,
        target_version: targetVersion.trim(),
        items: draftItems.map((d) => ({
          source_repo_branch_id: d.source_repo_branch_id,
          target_branch: d.target_branch,
          dev_owner: d.dev_owner,
          dts_project_key: d.dts_project_key,
        })),
      });
      setPrecheck(res);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : '预检请求失败', true);
    } finally {
      setPrecheckLoading(false);
    }
  };

  useEffect(() => {
    const isVisible = variant === 'page' ? true : open;
    if (isVisible && activeTab === 'wizard' && step === 4) {
      void runPrecheck();
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, variant, activeTab, step]);

  if (variant === 'modal' && !open) return null;

  const applyBulkBranch = () => {
    if (bulkMode === 'SET') {
      const next = bulkBranchValue.trim();
      const branchErr = validateGitBranch(next, '批量设置的分支名称', true);
      if (branchErr) {
        onNotify(branchErr, true);
        return;
      }
      setDraftItems((prev) => prev.map((d) => ({ ...d, target_branch: next })));
      onNotify(`已将全部 ${draftItems.length} 个仓库的目标分支统一修改为 ${next}`);
    } else {
      const find = bulkFind.trim();
      if (!find) {
        onNotify('请输入待替换的原分支片段或前缀', true);
        return;
      }
      setDraftItems((prev) =>
        prev.map((d) => ({
          ...d,
          target_branch: d.target_branch.includes(find)
            ? d.target_branch.split(find).join(bulkReplace.trim())
            : d.target_branch,
        })),
      );
      onNotify(`已完成分支名称批量替换 (${find} -> ${bulkReplace.trim()})`);
    }
  };

  const resetBranchesToSource = () => {
    setDraftItems((prev) => prev.map((d) => ({ ...d, target_branch: d.source_branch })));
  };

  const handleConfirmInherit = async () => {
    setSubmitting(true);
    try {
      const res = await api.executeVersionInheritance({
        source_version: sourceVersion,
        target_version: targetVersion.trim(),
        items: draftItems.map((d) => ({
          source_repo_branch_id: d.source_repo_branch_id,
          target_branch: d.target_branch.trim(),
          subsystem: d.subsystem,
          dev_owner: d.dev_owner,
          security_owner: d.security_owner,
          dts_project_key: d.dts_project_key,
          dts_default_assignee: d.dts_default_assignee,
          scan_cron: d.scan_cron,
        })),
      });
      setExecutionRecord(res.record);
      setStep(5);
      onDataChanged?.();
      onNotify(
        `版本继承完成：成功创建 ${res.record.created_count} 个仓库资产${
          res.record.failed_count > 0 ? `，失败 ${res.record.failed_count} 个` : ''
        }`,
        res.record.created_count === 0,
      );
    } catch (err) {
      onNotify(err instanceof Error ? err.message : '执行版本继承失败', true);
    } finally {
      setSubmitting(false);
    }
  };

  const goNextFromStep1 = () => {
    if (sourceLoading) {
      onNotify('正在读取来源版本仓库资产，请稍候');
      return;
    }
    if (!sourceVersion || draftItems.length === 0) {
      onNotify('请选择包含仓库资产的来源版本', true);
      return;
    }
    setStep(2);
  };

  const targetVersionConflict = useMemo(() => {
    const tv = targetVersion.trim();
    if (!tv) return false;
    return versions.some((v) => v.version_code === tv);
  }, [targetVersion, versions]);

  const goNextFromStep2 = () => {
    const versionErr = validateVersionCode(targetVersion, '目标版本名称', true);
    if (versionErr) {
      onNotify(versionErr, true);
      return;
    }
    if (targetVersion.trim() === sourceVersion) {
      onNotify('目标版本名称不能与来源版本相同', true);
      return;
    }
    if (targetVersionConflict) {
      onNotify(`目标版本 ${targetVersion.trim()} 已存在，请使用新的版本名称`, true);
      return;
    }
    setStep(3);
  };

  const goNextFromStep3 = () => {
    if (anomalyCountInPreview > 0) {
      onNotify(`当前存在 ${anomalyCountInPreview} 项缺失或重复的仓库分支异常，请返回上一步修正后再执行预检。`, true);
      return;
    }
    for (const item of draftItems) {
      const err =
        validateGitBranch(item.target_branch, `${item.repo_name} 目标分支`, true) ||
        validateNonEmpty(item.dev_owner, `${item.repo_name} 研发责任人`) ||
        validateNonEmpty(item.dts_project_key, `${item.repo_name} DTS 项目标识`) ||
        validateFiveFieldCron(item.scan_cron, `${item.repo_name} 定时 Cron`, false);
      if (err) {
        onNotify(err, true);
        return;
      }
    }
    setStep(4);
  };

  const anomalyCountInPreview = useMemo(() => {
    const seen = new Set<string>();
    let count = 0;
    for (const d of draftItems) {
      const key = `${d.repo_name}::${d.target_branch.trim()}`;
      if (!d.target_branch.trim() || !d.git_url.trim() || seen.has(key)) {
        count++;
      }
      if (d.target_branch.trim()) seen.add(key);
    }
    return count;
  }, [draftItems]);

  const container = (
    <div
      className={
        variant === 'page'
          ? 'bg-white border border-slate-200 rounded-lg w-full flex flex-col overflow-hidden'
          : 'bg-white border border-slate-200 rounded-lg max-w-5xl w-full max-h-[92vh] flex flex-col shadow-xl overflow-hidden'
      }
    >
      {/* Header */}
      <div className="px-6 py-4 border-b border-slate-200 flex flex-wrap items-center justify-between gap-4 bg-white">
        <div className="flex items-center gap-3">
          <GitFork className="w-5 h-5 text-[#C9372C]" />
          <div>
            <h2 className="text-base font-semibold text-slate-900">版本资产继承向导</h2>
            <p className="text-xs text-slate-500 mt-0.5">
              基于已有版本快速复制仓库资产配置与凭证引用，新旧版本完全隔离且不继承历史扫描结果
            </p>
          </div>
        </div>

        <div className="flex items-center gap-2">
          <div className="flex items-center border border-slate-200 rounded-md p-0.5 bg-slate-50 text-xs">
            <button
              type="button"
              onClick={() => setActiveTab('wizard')}
              className={`px-3 py-1 rounded transition-colors ${
                activeTab === 'wizard'
                  ? 'bg-white text-slate-900 font-semibold shadow-xs'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              继承向导
            </button>
            <button
              type="button"
              onClick={() => setActiveTab('logs')}
              className={`inline-flex items-center gap-1 px-3 py-1 rounded transition-colors ${
                activeTab === 'logs'
                  ? 'bg-white text-slate-900 font-semibold shadow-xs'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              <History className="w-3.5 h-3.5" />
              <span>继承追溯记录</span>
            </button>
          </div>
          {variant === 'modal' && onClose && (
            <button
              type="button"
              onClick={onClose}
              aria-label="关闭窗口"
              className="p-1.5 text-slate-400 hover:text-slate-700 rounded-md hover:bg-slate-100"
            >
              <X className="w-4 h-4" />
            </button>
          )}
        </div>
      </div>

        {/* Stepper Bar */}
        {activeTab === 'wizard' && (
          <div className="px-6 py-3 bg-slate-50 border-b border-slate-200 flex items-center gap-2 overflow-x-auto">
            {STEPS.map((s, idx) => {
              const isCurrent = step === s.num;
              const isDone = step > s.num;
              return (
                <div key={s.num} className="flex items-center gap-2 shrink-0">
                  <div className="flex items-center gap-2 text-xs">
                    <span
                      className={`w-5 h-5 rounded-full flex items-center justify-center font-mono text-[11px] font-semibold ${
                        isCurrent
                          ? 'bg-[#0F172A] text-white'
                          : isDone
                            ? 'bg-emerald-600 text-white'
                            : 'bg-slate-200 text-slate-600'
                      }`}
                    >
                      {s.num}
                    </span>
                    <span
                      className={
                        isCurrent
                          ? 'font-semibold text-slate-900'
                          : isDone
                            ? 'font-medium text-emerald-700'
                            : 'text-slate-500'
                      }
                    >
                      {s.label}
                    </span>
                  </div>
                  {idx < STEPS.length - 1 && (
                    <ChevronRight className="w-3.5 h-3.5 text-slate-300 mx-1" />
                  )}
                </div>
              );
            })}
          </div>
        )}

        {/* Body */}
        <div className="flex-1 overflow-y-auto p-6 space-y-5">
          {activeTab === 'logs' ? (
            <div className="space-y-4">
              <div className="flex items-center justify-between">
                <p className="text-xs text-slate-600">
                  记录每次版本资产继承操作的来源版本、目标版本、创建统计与逐仓库结果明细。
                </p>
                <button
                  type="button"
                  onClick={loadLogs}
                  className="px-3 py-1.5 text-xs font-medium border border-slate-200 rounded-md hover:bg-slate-50"
                >
                  刷新记录
                </button>
              </div>

              <div className="border border-slate-200 rounded-lg overflow-hidden">
                <table className="w-full text-left border-collapse text-xs">
                  <thead>
                    <tr className="border-b border-slate-200 bg-slate-50 text-[11px] font-semibold text-slate-500">
                      <th className="py-2.5 px-4">记录 ID / 时间</th>
                      <th className="py-2.5 px-3">来源版本 → 目标版本</th>
                      <th className="py-2.5 px-3">操作人</th>
                      <th className="py-2.5 px-3 text-right">成功 / 失败 / 总数</th>
                      <th className="py-2.5 px-3">状态</th>
                      <th className="py-2.5 px-4 text-right">明细</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100">
                    {logsLoading && (
                      <tr>
                        <td colSpan={6} className="py-10 text-center text-slate-500">
                          正在读取继承追溯记录...
                        </td>
                      </tr>
                    )}
                    {!logsLoading &&
                      logsPagination.pagedItems.map((log) => (
                        <Fragment key={log.id}>
                          <tr className="hover:bg-slate-50/70">
                            <td className="py-2.5 px-4">
                              <div className="font-mono text-slate-900">{log.id}</div>
                              <div className="text-[11px] text-slate-400">
                                {formatShortTime(log.created_at)}
                              </div>
                            </td>
                            <td className="py-2.5 px-3 font-mono">
                              <span className="text-slate-600">{log.source_version}</span>
                              <span className="mx-1.5 text-slate-400">→</span>
                              <span className="font-semibold text-slate-900">
                                {log.target_version}
                              </span>
                            </td>
                            <td className="py-2.5 px-3 text-slate-700">{log.created_by}</td>
                            <td className="py-2.5 px-3 text-right font-mono tabular-nums">
                              <span className="text-emerald-700 font-semibold">
                                {log.created_count}
                              </span>
                              <span className="mx-1 text-slate-300">/</span>
                              <span className={log.failed_count > 0 ? 'text-red-700 font-semibold' : 'text-slate-500'}>
                                {log.failed_count}
                              </span>
                              <span className="mx-1 text-slate-300">/</span>
                              <span className="text-slate-700">{log.total_requested}</span>
                            </td>
                            <td className="py-2.5 px-3">
                              <span
                                className={
                                  log.status === 'COMPLETED'
                                    ? 'text-emerald-700 font-medium'
                                    : log.status === 'PARTIAL_FAILED'
                                      ? 'text-amber-700 font-medium'
                                      : 'text-red-700 font-medium'
                                }
                              >
                                {log.status === 'COMPLETED'
                                  ? '全部成功'
                                  : log.status === 'PARTIAL_FAILED'
                                    ? '部分成功'
                                    : '失败'}
                              </span>
                            </td>
                            <td className="py-2.5 px-4 text-right">
                              <button
                                type="button"
                                onClick={() =>
                                  setExpandedLogId(expandedLogId === log.id ? null : log.id)
                                }
                                className="text-blue-600 hover:text-blue-800 font-medium"
                              >
                                {expandedLogId === log.id ? '收起' : '查看清单'}
                              </button>
                            </td>
                          </tr>
                          {expandedLogId === log.id && (
                            <tr key={`${log.id}-detail`} className="bg-slate-50/70">
                              <td colSpan={6} className="p-3">
                                <div className="max-h-48 overflow-y-auto border border-slate-200 rounded bg-white">
                                  <table className="w-full text-left text-[11px]">
                                    <thead>
                                      <tr className="border-b border-slate-200 bg-slate-50 text-slate-500">
                                        <th className="py-1.5 px-3">仓库名称</th>
                                        <th className="py-1.5 px-3">原分支 → 目标分支</th>
                                        <th className="py-1.5 px-3">状态</th>
                                        <th className="py-1.5 px-3">备注 / 失败原因</th>
                                      </tr>
                                    </thead>
                                    <tbody className="divide-y divide-slate-100">
                                      {log.results.map((item, idx) => (
                                        <tr key={`${item.source_repo_branch_id}-${idx}`}>
                                          <td className="py-1.5 px-3 font-mono text-slate-900">
                                            {item.repo_name}
                                          </td>
                                          <td className="py-1.5 px-3 font-mono text-slate-600">
                                            {item.source_branch} → {item.target_branch}
                                          </td>
                                          <td className="py-1.5 px-3">
                                            <span
                                              className={
                                                item.status === 'CREATED'
                                                  ? 'text-emerald-700 font-medium'
                                                  : 'text-red-700 font-medium'
                                              }
                                            >
                                              {item.status === 'CREATED' ? '已创建' : '失败'}
                                            </span>
                                          </td>
                                          <td className="py-1.5 px-3 text-slate-500">
                                            {item.reason || `新资产 ID: ${item.new_repo_branch_id}`}
                                          </td>
                                        </tr>
                                      ))}
                                    </tbody>
                                  </table>
                                </div>
                              </td>
                            </tr>
                          )}
                        </Fragment>
                      ))}
                    {!logsLoading && logs.length === 0 && (
                      <tr>
                        <td colSpan={6} className="py-10 text-center text-slate-400">
                          暂无版本继承操作记录。
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
                <PaginationBar
                  total={logsPagination.total}
                  page={logsPagination.page}
                  pageSize={logsPagination.pageSize}
                  onPageChange={logsPagination.setPage}
                  onPageSizeChange={logsPagination.setPageSize}
                />
              </div>
            </div>
          ) : (
            <>
              {/* STEP 1: Select Source Version */}
              {step === 1 && (
                <div className="space-y-4">
                  <div className="flex items-start gap-2.5 rounded-md border border-slate-200 bg-slate-50 px-4 py-3 text-xs text-slate-700">
                    <Info className="w-4 h-4 text-slate-500 shrink-0 mt-0.5" />
                    <div>
                      请选择一个已有版本作为资产继承来源。系统将自动读取该版本下的全部代码仓库、分支模板、责任人、DTS 映射及凭证引用（不复制凭证密钥明文与历史扫描缺陷）。
                    </div>
                  </div>

                  <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                    {versions.map((v) => {
                      const active = sourceVersion === v.version_code;
                      return (
                        <button
                          key={v.version_code}
                          type="button"
                          onClick={() => setSourceVersion(v.version_code)}
                          className={`text-left border rounded-lg p-4 transition-colors ${
                            active
                              ? 'border-[#0F172A] bg-slate-50 ring-1 ring-[#0F172A]'
                              : 'border-slate-200 bg-white hover:border-slate-300'
                          }`}
                        >
                          <div className="flex items-center justify-between">
                            <span className="font-mono text-sm font-semibold text-slate-900">
                              {v.version_code}
                            </span>
                            <span className="font-mono text-xs text-slate-600 tabular-nums">
                              共 {v.repo_count} 个仓库资产
                            </span>
                          </div>
                          <div className="mt-2 text-xs text-slate-500 flex items-center gap-3 font-mono tabular-nums">
                            <span>待确认 {v.open_count}</span>
                            <span>·</span>
                            <span>真实漏洞 {v.confirmed_tp_count}</span>
                            <span>·</span>
                            <span>研判收敛 {v.triage_completion_rate}%</span>
                          </div>
                        </button>
                      );
                    })}
                  </div>

                  {sourceVersion && (
                    <div className="border border-slate-200 rounded-lg p-4 bg-white">
                      <div className="flex items-center justify-between text-xs mb-2">
                        <span className="font-semibold text-slate-900">
                          已选来源版本：{sourceVersion}
                        </span>
                        <span className="font-mono text-slate-600 tabular-nums">
                          {sourceLoading
                            ? '正在读取仓库清单...'
                            : `读取到 ${sourceRepos.length || draftItems.length} 个仓库分支资产`}
                        </span>
                      </div>
                      <div className="max-h-48 overflow-y-auto divide-y divide-slate-100 border border-slate-100 rounded text-xs">
                        {sourceLoading ? (
                          <div className="px-3 py-6 text-center text-slate-400">
                            正在加载 {sourceVersion} 下的仓库资产...
                          </div>
                        ) : (
                          draftItems.slice(0, 20).map((d) => (
                            <div
                              key={d.source_repo_branch_id}
                              className="px-3 py-2 flex items-center justify-between gap-2"
                            >
                              <div className="font-mono text-slate-900 truncate">{d.repo_name}</div>
                              <div className="font-mono text-slate-500 text-[11px] shrink-0">
                                {d.source_branch} · {d.dev_owner}
                              </div>
                            </div>
                          ))
                        )}
                        {!sourceLoading && draftItems.length > 20 && (
                          <div className="px-3 py-2 text-[11px] text-slate-400 text-center">
                            以及其余 {draftItems.length - 20} 个仓库资产...
                          </div>
                        )}
                      </div>
                    </div>
                  )}
                </div>
              )}

              {/* STEP 2: Set Target Version & Branches */}
              {step === 2 && (
                <div className="space-y-4">
                  <div className="grid grid-cols-1 md:grid-cols-3 gap-4 bg-slate-50 border border-slate-200 rounded-lg p-4">
                    <div>
                      <label className="block text-xs font-semibold text-slate-800 mb-1">
                        目标新版本名称 *
                      </label>
                      <input
                        type="text"
                        value={targetVersion}
                        onChange={(e) => setTargetVersion(e.target.value)}
                        placeholder="例如 V4.1.0-RC1"
                        className="w-full font-mono text-xs border border-slate-300 rounded-md px-3 py-2 bg-white focus:outline-none focus:border-slate-900"
                      />
                      <p
                        className={`text-[11px] mt-1 ${
                          targetVersionConflict ? 'text-red-700 font-medium' : 'text-slate-500'
                        }`}
                      >
                        {targetVersionConflict
                          ? `目标版本 ${targetVersion.trim()} 已存在，请更换新版本名称`
                          : `来源版本 ${sourceVersion} 保持只读，不受任何修改影响`}
                      </p>
                    </div>

                    <div className="md:col-span-2">
                      <div className="flex items-center justify-between mb-1">
                        <label className="text-xs font-semibold text-slate-800">
                          批量修改目标分支
                        </label>
                        <div className="flex items-center gap-3 text-[11px]">
                          <button
                            type="button"
                            onClick={() => setBulkMode('SET')}
                            className={
                              bulkMode === 'SET'
                                ? 'font-semibold text-slate-900 underline'
                                : 'text-slate-500'
                            }
                          >
                            统一指定分支
                          </button>
                          <button
                            type="button"
                            onClick={() => setBulkMode('REPLACE')}
                            className={
                              bulkMode === 'REPLACE'
                                ? 'font-semibold text-slate-900 underline'
                                : 'text-slate-500'
                            }
                          >
                            分支名称替换
                          </button>
                          <button
                            type="button"
                            onClick={resetBranchesToSource}
                            className="text-blue-600 hover:text-blue-800"
                          >
                            重置为原分支
                          </button>
                        </div>
                      </div>

                      {bulkMode === 'SET' ? (
                        <div className="flex items-center gap-2">
                          <input
                            type="text"
                            value={bulkBranchValue}
                            onChange={(e) => setBulkBranchValue(e.target.value)}
                            placeholder="例如 release/v4.1-rc1"
                            className="flex-1 font-mono text-xs border border-slate-300 rounded-md px-3 py-2 bg-white focus:outline-none focus:border-slate-900"
                          />
                          <button
                            type="button"
                            onClick={applyBulkBranch}
                            className="px-3 py-2 text-xs font-medium bg-slate-900 text-white rounded-md hover:bg-slate-800 whitespace-nowrap"
                          >
                            应用到全部仓库
                          </button>
                        </div>
                      ) : (
                        <div className="flex flex-wrap items-center gap-2">
                          <input
                            type="text"
                            value={bulkFind}
                            onChange={(e) => setBulkFind(e.target.value)}
                            placeholder="原字符，如 v4.0-rc2"
                            className="flex-1 min-w-[140px] font-mono text-xs border border-slate-300 rounded-md px-3 py-2 bg-white"
                          />
                          <span className="text-xs text-slate-400">→</span>
                          <input
                            type="text"
                            value={bulkReplace}
                            onChange={(e) => setBulkReplace(e.target.value)}
                            placeholder="替换为，如 v4.1-rc1"
                            className="flex-1 min-w-[140px] font-mono text-xs border border-slate-300 rounded-md px-3 py-2 bg-white"
                          />
                          <button
                            type="button"
                            onClick={applyBulkBranch}
                            className="px-3 py-2 text-xs font-medium bg-slate-900 text-white rounded-md hover:bg-slate-800 whitespace-nowrap"
                          >
                            批量替换
                          </button>
                        </div>
                      )}
                    </div>
                  </div>

                  <div className="border border-slate-200 rounded-lg overflow-hidden">
                    <div className="px-4 py-2.5 bg-slate-50/70 border-b border-slate-200 flex flex-wrap items-center justify-between gap-2 text-xs">
                      <span className="font-semibold text-slate-800">
                        逐仓库目标分支与责任人微调（共 {draftItems.length} 个）
                      </span>
                      <div className="flex items-center gap-2">
                        <input
                          type="text"
                          value={draftSearch}
                          onChange={(e) => setDraftSearch(e.target.value)}
                          placeholder="筛选仓库或责任人..."
                          className="border border-slate-200 rounded px-2.5 py-1 text-xs bg-white w-48"
                        />
                        <span className="text-slate-500">支持针对单个仓库独立修改分支</span>
                      </div>
                    </div>
                    <div className="overflow-x-auto">
                      <table className="w-full text-left border-collapse text-xs">
                        <thead>
                          <tr className="border-b border-slate-200 bg-slate-50 text-[11px] font-semibold text-slate-500">
                            <th className="py-2 px-4">仓库名称</th>
                            <th className="py-2 px-3">原分支 ({sourceVersion})</th>
                            <th className="py-2 px-3">新目标分支 ({targetVersion || '未命名'})</th>
                            <th className="py-2 px-3">研发责任人</th>
                            <th className="py-2 px-4">DTS 项目 Key</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-slate-100">
                          {draftPagination.pagedItems.map((item) => (
                            <tr key={item.source_repo_branch_id} className="hover:bg-slate-50/60">
                              <td className="py-2 px-4 font-mono font-medium text-slate-900">
                                {item.repo_name}
                              </td>
                              <td className="py-2 px-3 font-mono text-slate-500">
                                {item.source_branch}
                              </td>
                              <td className="py-2 px-3">
                                <input
                                  type="text"
                                  value={item.target_branch}
                                  onChange={(e) => {
                                    const val = e.target.value;
                                    setDraftItems((prev) =>
                                      prev.map((d) =>
                                        d.source_repo_branch_id === item.source_repo_branch_id
                                          ? { ...d, target_branch: val }
                                          : d,
                                      ),
                                    );
                                  }}
                                  className={`w-full min-w-[160px] font-mono text-xs border rounded px-2.5 py-1 ${
                                    !item.target_branch.trim()
                                      ? 'border-red-400 bg-red-50'
                                      : 'border-slate-200 bg-white'
                                  }`}
                                />
                              </td>
                              <td className="py-2 px-3">
                                <input
                                  type="text"
                                  value={item.dev_owner}
                                  onChange={(e) => {
                                    const val = e.target.value;
                                    setDraftItems((prev) =>
                                      prev.map((d) =>
                                        d.source_repo_branch_id === item.source_repo_branch_id
                                          ? { ...d, dev_owner: val }
                                          : d,
                                      ),
                                    );
                                  }}
                                  className="w-full min-w-[120px] text-xs border border-slate-200 rounded px-2 py-1"
                                />
                              </td>
                              <td className="py-2 px-4">
                                <input
                                  type="text"
                                  value={item.dts_project_key}
                                  onChange={(e) => {
                                    const val = e.target.value;
                                    setDraftItems((prev) =>
                                      prev.map((d) =>
                                        d.source_repo_branch_id === item.source_repo_branch_id
                                          ? { ...d, dts_project_key: val }
                                          : d,
                                      ),
                                    );
                                  }}
                                  className="w-full min-w-[110px] font-mono text-xs border border-slate-200 rounded px-2 py-1"
                                />
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                    <PaginationBar
                      total={draftPagination.total}
                      page={draftPagination.page}
                      pageSize={draftPagination.pageSize}
                      onPageChange={draftPagination.setPage}
                      onPageSizeChange={draftPagination.setPageSize}
                    />
                  </div>
                </div>
              )}

              {/* STEP 3: Inheritance Preview */}
              {step === 3 && (
                <div className="space-y-4">
                  <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs">
                    <div className="border border-slate-200 rounded-md p-3 bg-white">
                      <div className="text-slate-500">来源版本</div>
                      <div className="font-mono font-semibold text-slate-900 mt-1">
                        {sourceVersion}
                      </div>
                    </div>
                    <div className="border border-slate-200 rounded-md p-3 bg-white">
                      <div className="text-slate-500">目标新版本</div>
                      <div className="font-mono font-semibold text-[#C9372C] mt-1">
                        {targetVersion}
                      </div>
                    </div>
                    <div className="border border-slate-200 rounded-md p-3 bg-white">
                      <div className="text-slate-500">预计新增资产数量</div>
                      <div className="font-mono font-semibold text-slate-900 tabular-nums mt-1">
                        {draftItems.length} 个
                      </div>
                    </div>
                    <div className="border border-slate-200 rounded-md p-3 bg-white">
                      <div className="text-slate-500">异常配置标记</div>
                      <div
                        className={`font-mono font-semibold tabular-nums mt-1 ${
                          anomalyCountInPreview > 0 ? 'text-red-700' : 'text-emerald-700'
                        }`}
                      >
                        {anomalyCountInPreview} 项
                      </div>
                    </div>
                  </div>

                  <div className="border border-slate-200 rounded-lg overflow-hidden">
                    <div className="overflow-x-auto">
                      <table className="w-full text-left border-collapse text-xs">
                        <thead>
                          <tr className="border-b border-slate-200 bg-slate-50 text-[11px] font-semibold text-slate-500">
                            <th className="py-2.5 px-4">仓库名称 / Git 地址</th>
                            <th className="py-2.5 px-3">原始分支</th>
                            <th className="py-2.5 px-3">目标分支</th>
                            <th className="py-2.5 px-3">责任人与 DTS 配置</th>
                            <th className="py-2.5 px-4">凭证引用与状态</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-slate-100">
                          {previewPagination.pagedItems.map((item) => {
                            const hasBranchErr = !item.target_branch.trim();
                            const hasUrlErr = !item.git_url.trim();
                            const isAnomaly = hasBranchErr || hasUrlErr;
                            return (
                              <tr
                                key={item.source_repo_branch_id}
                                className={isAnomaly ? 'bg-red-50/60' : 'hover:bg-slate-50/70'}
                              >
                                <td className="py-2.5 px-4">
                                  <div className="font-mono font-semibold text-slate-900">
                                    {item.repo_name}
                                  </div>
                                  <div className="font-mono text-[11px] text-slate-400 truncate max-w-xs">
                                    {item.git_url}
                                  </div>
                                </td>
                                <td className="py-2.5 px-3 font-mono text-slate-500">
                                  {item.source_branch}
                                </td>
                                <td className="py-2.5 px-3 font-mono">
                                  {hasBranchErr ? (
                                    <span className="text-red-700 font-semibold">缺失目标分支</span>
                                  ) : (
                                    <span className="text-slate-900 font-semibold">
                                      {item.target_branch}
                                    </span>
                                  )}
                                </td>
                                <td className="py-2.5 px-3 text-slate-700">
                                  <div>{item.dev_owner}</div>
                                  <div className="text-[11px] text-slate-500 font-mono">
                                    {item.dts_project_key}
                                  </div>
                                </td>
                                <td className="py-2.5 px-4">
                                  <div className="text-slate-700">
                                    {item.token_name ? `复用凭证: ${item.token_name}` : '未绑定凭证'}
                                  </div>
                                  <div className="text-[11px] mt-0.5">
                                    {isAnomaly ? (
                                      <span className="text-red-700 font-medium">配置存在异常</span>
                                    ) : (
                                      <span className="text-emerald-700">待预检校验</span>
                                    )}
                                  </div>
                                </td>
                              </tr>
                            );
                          })}
                        </tbody>
                      </table>
                    </div>
                    <PaginationBar
                      total={previewPagination.total}
                      page={previewPagination.page}
                      pageSize={previewPagination.pageSize}
                      onPageChange={previewPagination.setPage}
                      onPageSizeChange={previewPagination.setPageSize}
                    />
                  </div>
                </div>
              )}

              {/* STEP 4: Precheck & Confirmation */}
              {step === 4 && (
                <div className="space-y-4">
                  <div className="flex items-start gap-2.5 rounded-md border border-slate-200 bg-slate-50 px-4 py-3 text-xs text-slate-700">
                    <Info className="w-4 h-4 text-slate-500 shrink-0 mt-0.5" />
                    <div>
                      安全隔离声明：本次继承仅创建目标版本 <span className="font-mono font-semibold">{targetVersion}</span> 的新仓库资产配置并复用已有 Token 引用，不会拷贝敏感凭证密钥，也不会继承来源版本的扫描结果、问题研判或 DTS 工单。
                    </div>
                  </div>

                  {precheckLoading ? (
                    <div className="py-12 text-center text-xs text-slate-500">
                      正在执行服务端资产预检（校验仓库地址、分支非空、版本唯一性与重复资产冲突）...
                    </div>
                  ) : precheck ? (
                    <>
                      <div className="flex flex-wrap items-center justify-between gap-3 border border-slate-200 rounded-lg p-4 bg-white">
                        <div className="flex items-center gap-3">
                          {precheck.ready ? (
                            <CheckCircle2 className="w-5 h-5 text-emerald-600 shrink-0" />
                          ) : (
                            <AlertCircle className="w-5 h-5 text-red-600 shrink-0" />
                          )}
                          <div>
                            <div className="text-sm font-semibold text-slate-900">
                              {precheck.ready
                                ? `预检通过：全部 ${precheck.valid_count} 个仓库资产满足创建条件`
                                : `预检未通过：存在全局冲突或 ${precheck.error_count} 项资产校验失败`}
                            </div>
                            <div className="text-xs text-slate-500 mt-0.5 font-mono tabular-nums">
                              目标版本 {precheck.target_version} · 校验通过 {precheck.valid_count} / {precheck.total_count}
                            </div>
                          </div>
                        </div>

                        <button
                          type="button"
                          onClick={runPrecheck}
                          className="px-3 py-1.5 text-xs font-medium border border-slate-200 rounded-md hover:bg-slate-50"
                        >
                          重新预检
                        </button>
                      </div>

                      {precheck.global_errors.length > 0 && (
                        <div className="border border-red-200 bg-red-50 rounded-lg p-3.5 space-y-1 text-xs text-red-800">
                          {precheck.global_errors.map((err, i) => (
                            <div key={i}>• {err}</div>
                          ))}
                        </div>
                      )}

                      <div className="border border-slate-200 rounded-lg overflow-hidden">
                        <table className="w-full text-left border-collapse text-xs">
                          <thead>
                            <tr className="border-b border-slate-200 bg-slate-50 text-[11px] font-semibold text-slate-500">
                              <th className="py-2.5 px-4">仓库名称</th>
                              <th className="py-2.5 px-3">原分支 → 目标分支</th>
                              <th className="py-2.5 px-3">预检结论</th>
                              <th className="py-2.5 px-4">问题说明</th>
                            </tr>
                          </thead>
                          <tbody className="divide-y divide-slate-100">
                            {precheckPagination.pagedItems.map((item) => (
                              <tr
                                key={item.source_repo_branch_id}
                                className={!item.valid ? 'bg-red-50/50' : ''}
                              >
                                <td className="py-2 px-4 font-mono font-medium text-slate-900">
                                  {item.repo_name}
                                </td>
                                <td className="py-2 px-3 font-mono text-slate-600">
                                  {item.source_branch} → {item.target_branch || '(空)'}
                                </td>
                                <td className="py-2 px-3">
                                  {item.valid ? (
                                    <span className="text-emerald-700 font-medium">通过</span>
                                  ) : (
                                    <span className="text-red-700 font-semibold">阻断</span>
                                  )}
                                </td>
                                <td className="py-2 px-4 text-slate-600">
                                  {item.valid ? '配置完整，可继承创建' : item.issues.join('；')}
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                        <PaginationBar
                          total={precheckPagination.total}
                          page={precheckPagination.page}
                          pageSize={precheckPagination.pageSize}
                          onPageChange={precheckPagination.setPage}
                          onPageSizeChange={precheckPagination.setPageSize}
                        />
                      </div>
                    </>
                  ) : null}
                </div>
              )}

              {/* STEP 5: Creation Result */}
              {step === 5 && executionRecord && (
                <div className="space-y-4">
                  <div className="border border-slate-200 rounded-lg p-5 bg-white flex flex-wrap items-center justify-between gap-4">
                    <div className="flex items-center gap-3">
                      <CheckCircle2 className="w-6 h-6 text-emerald-600 shrink-0" />
                      <div>
                        <h3 className="text-sm font-semibold text-slate-900">
                          版本 {executionRecord.target_version} 资产继承执行完成
                        </h3>
                        <p className="text-xs text-slate-500 mt-0.5 font-mono">
                          追溯日志 ID: {executionRecord.id} · 来源版本:{' '}
                          {executionRecord.source_version}
                        </p>
                      </div>
                    </div>

                    <div className="flex items-center gap-6 font-mono text-xs tabular-nums">
                      <div>
                        <span className="text-slate-500">成功创建: </span>
                        <span className="text-emerald-700 font-semibold text-sm">
                          {executionRecord.created_count}
                        </span>
                      </div>
                      <div>
                        <span className="text-slate-500">失败: </span>
                        <span
                          className={`font-semibold text-sm ${
                            executionRecord.failed_count > 0 ? 'text-red-700' : 'text-slate-700'
                          }`}
                        >
                          {executionRecord.failed_count}
                        </span>
                      </div>
                    </div>
                  </div>

                  <div className="border border-slate-200 rounded-lg overflow-hidden">
                    <table className="w-full text-left border-collapse text-xs">
                      <thead>
                        <tr className="border-b border-slate-200 bg-slate-50 text-[11px] font-semibold text-slate-500">
                          <th className="py-2.5 px-4">仓库名称</th>
                          <th className="py-2.5 px-3">原分支 → 目标分支</th>
                          <th className="py-2.5 px-3">创建结果</th>
                          <th className="py-2.5 px-4">资产 ID / 失败原因</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-100">
                        {resultPagination.pagedItems.map((res, idx) => (
                          <tr key={`${res.source_repo_branch_id}-${idx}`}>
                            <td className="py-2 px-4 font-mono font-medium text-slate-900">
                              {res.repo_name}
                            </td>
                            <td className="py-2 px-3 font-mono text-slate-600">
                              {res.source_branch} → {res.target_branch}
                            </td>
                            <td className="py-2 px-3">
                              {res.status === 'CREATED' ? (
                                <span className="text-emerald-700 font-semibold">创建成功</span>
                              ) : (
                                <span className="text-red-700 font-semibold">创建失败</span>
                              )}
                            </td>
                            <td className="py-2 px-4 font-mono text-slate-600">
                              {res.status === 'CREATED'
                                ? `已生成独立资产 ${res.new_repo_branch_id}`
                                : res.reason}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                    <PaginationBar
                      total={resultPagination.total}
                      page={resultPagination.page}
                      pageSize={resultPagination.pageSize}
                      onPageChange={resultPagination.setPage}
                      onPageSizeChange={resultPagination.setPageSize}
                    />
                  </div>
                </div>
              )}
            </>
          )}
        </div>

        {/* Footer */}
        <div className="px-6 py-3.5 border-t border-slate-200 bg-slate-50 flex items-center justify-between gap-3">
          {activeTab === 'logs' ? (
            <>
              <span className="text-xs text-slate-500">
                共 {logs.length} 条版本资产继承追溯记录
              </span>
              {variant === 'modal' && onClose ? (
                <button
                  type="button"
                  onClick={onClose}
                  className="px-4 py-2 text-xs font-medium bg-slate-900 text-white rounded-md hover:bg-slate-800"
                >
                  关闭
                </button>
              ) : (
                <button
                  type="button"
                  onClick={() => setActiveTab('wizard')}
                  className="px-4 py-2 text-xs font-medium bg-slate-900 text-white rounded-md hover:bg-slate-800"
                >
                  返回继承向导
                </button>
              )}
            </>
          ) : (
            <>
              <div className="text-xs text-slate-500 font-mono">
                步骤 {step} / 5
              </div>

              <div className="flex items-center gap-2">
                {step > 1 && step < 5 && (
                  <button
                    type="button"
                    onClick={() => setStep((s) => (s - 1) as 1 | 2 | 3 | 4)}
                    className="inline-flex items-center gap-1 px-3 py-2 text-xs font-medium border border-slate-200 bg-white text-slate-700 rounded-md hover:bg-slate-50"
                  >
                    <ChevronLeft className="w-3.5 h-3.5" />
                    <span>上一步</span>
                  </button>
                )}

                {step === 1 && (
                  <button
                    type="button"
                    disabled={sourceLoading || draftItems.length === 0}
                    onClick={goNextFromStep1}
                    className="inline-flex items-center gap-1 px-4 py-2 text-xs font-medium bg-slate-900 text-white rounded-md hover:bg-slate-800 disabled:opacity-45"
                  >
                    <span>下一步：设置目标版本</span>
                    <ChevronRight className="w-3.5 h-3.5" />
                  </button>
                )}

                {step === 2 && (
                  <button
                    type="button"
                    onClick={goNextFromStep2}
                    className="inline-flex items-center gap-1 px-4 py-2 text-xs font-medium bg-slate-900 text-white rounded-md hover:bg-slate-800"
                  >
                    <span>下一步：继承预览</span>
                    <ChevronRight className="w-3.5 h-3.5" />
                  </button>
                )}

                {step === 3 && (
                  <button
                    type="button"
                    onClick={goNextFromStep3}
                    className="inline-flex items-center gap-1 px-4 py-2 text-xs font-medium bg-slate-900 text-white rounded-md hover:bg-slate-800"
                  >
                    <span>下一步：预检和确认</span>
                    <ChevronRight className="w-3.5 h-3.5" />
                  </button>
                )}

                {step === 4 && (
                  <button
                    type="button"
                    disabled={submitting || precheckLoading || !precheck?.ready}
                    onClick={handleConfirmInherit}
                    className="px-4 py-2 text-xs font-medium bg-[#C9372C] hover:bg-[#B22D23] text-white rounded-md disabled:opacity-45 disabled:cursor-not-allowed"
                  >
                    {submitting
                      ? '正在批量创建...'
                      : `确认创建 ${precheck?.valid_count || 0} 个目标版本资产`}
                  </button>
                )}

                {step === 5 && (
                  <button
                    type="button"
                    onClick={() => {
                      onInherited(executionRecord?.target_version || targetVersion);
                      onClose?.();
                    }}
                    className="px-4 py-2 text-xs font-medium bg-slate-900 text-white rounded-md hover:bg-slate-800"
                  >
                    完成并查看新版本资产
                  </button>
                )}
              </div>
            </>
          )}
        </div>
      </div>
  );

  if (variant === 'page') {
    return container;
  }

  return (
    <div className="fixed inset-0 z-50 bg-slate-900/50 flex items-center justify-center p-4">
      {container}
    </div>
  );
}
