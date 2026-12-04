import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  Info,
  Play,
  X,
} from 'lucide-react';
import { useEffect, useMemo, useState } from 'react';
import { api } from '../lib/api';
import type {
  RepoMatrixRow,
  ScanExecutionMode,
  ScanTask,
  ScanTaskPrecheckResult,
  VersionSummary,
} from '../shared/types';
import { PaginationBar, usePagination } from './PaginationBar';

interface Props {
  open: boolean;
  onClose: () => void;
  initialMode: 'SINGLE' | 'SELECTED' | 'VERSION';
  initialRepoIds: string[];
  versions: VersionSummary[];
  matrix: RepoMatrixRow[];
  defaultVersion?: string;
  onSubmitted: (taskId?: string) => void;
  onNotify: (msg: string, isError?: boolean) => void;
}

export function BatchScanModal({
  open,
  onClose,
  initialMode,
  initialRepoIds,
  versions,
  matrix,
  defaultVersion,
  onSubmitted,
  onNotify,
}: Props) {
  const [scopeMode, setScopeMode] = useState<'SINGLE' | 'SELECTED' | 'VERSION'>(initialMode);
  const [chosenVersion, setChosenVersion] = useState<string>(defaultVersion || '');
  const [taskName, setTaskName] = useState('');
  const [forceFullScan, setForceFullScan] = useState(false);
  const [precheckLoading, setPrecheckLoading] = useState(false);
  const [precheck, setPrecheck] = useState<ScanTaskPrecheckResult | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const [submitResult, setSubmitResult] = useState<{
    parent_task: ScanTask | null;
    created_tasks: ScanTask[];
    skipped: Array<{ repo_branch_id: string; repo_name: string; branch: string; reason: string }>;
    failed: Array<{ repo_branch_id: string; repo_name: string; branch: string; reason: string }>;
  } | null>(null);

  useEffect(() => {
    if (!open) return;
    setScopeMode(initialMode);
    setChosenVersion(defaultVersion || versions[0]?.version_code || '');
    setTaskName('');
    setForceFullScan(false);
    setSubmitResult(null);
  }, [open, initialMode, defaultVersion, versions]);

  useEffect(() => {
    if (!open || submitResult) return;
    if (scopeMode !== 'VERSION' && initialRepoIds.length === 0) {
      setPrecheck({
        total_selected: 0,
        submittable_count: 0,
        running_conflict_count: 0,
        invalid_count: 0,
        items: [],
      });
      return;
    }

    let cancelled = false;
    setPrecheckLoading(true);
    api
      .precheckScanTasks(
        scopeMode === 'VERSION'
          ? { version_code: chosenVersion }
          : { repo_branch_ids: initialRepoIds },
      )
      .then((res) => {
        if (!cancelled) setPrecheck(res);
      })
      .catch((err) => {
        if (!cancelled) {
          onNotify(err instanceof Error ? err.message : '扫描预检失败', true);
        }
      })
      .finally(() => {
        if (!cancelled) setPrecheckLoading(false);
      });

    return () => {
      cancelled = true;
    };
  }, [open, scopeMode, chosenVersion, initialRepoIds, submitResult, onNotify]);

  const precheckPagination = usePagination(precheck?.items || [], 8);

  if (!open) return null;

  const isSingle = scopeMode === 'SINGLE' && initialRepoIds.length === 1;
  const executionMode: ScanExecutionMode = isSingle ? 'MANUAL' : 'BATCH';

  const handleConfirmSubmit = async () => {
    if (scopeMode === 'VERSION' && !chosenVersion.trim()) {
      onNotify('请选择按版本扫描的目标版本线。', true);
      return;
    }
    if (taskName.trim().length > 120) {
      onNotify('扫描任务名称长度不能超过 120 个字符。', true);
      return;
    }
    if (!precheck || precheck.submittable_count === 0) {
      onNotify('当前没有可提交的仓库分支资产', true);
      return;
    }
    setSubmitting(true);
    try {
      const res = await api.createScanTasks({
        mode: executionMode,
        repo_branch_ids: scopeMode === 'VERSION' ? undefined : initialRepoIds,
        version_code: scopeMode === 'VERSION' ? chosenVersion.trim() : undefined,
        task_name: taskName.trim() || undefined,
        force_full_scan: forceFullScan,
      });
      setSubmitResult(res);
      onNotify(
        `已提交 ${res.created_tasks.length} 个 AI Agent 扫描任务${
          res.skipped.length > 0 ? `，防重跳过 ${res.skipped.length} 个` : ''
        }`,
      );
    } catch (err) {
      onNotify(err instanceof Error ? err.message : '提交扫描任务失败', true);
    } finally {
      setSubmitting(false);
    }
  };

  const primaryTaskId = submitResult?.parent_task?.id || submitResult?.created_tasks[0]?.id;

  return (
    <div className="fixed inset-0 z-50 bg-slate-900/50 flex items-center justify-center p-4">
      <div className="bg-white border border-slate-200 rounded-lg max-w-4xl w-full max-h-[90vh] flex flex-col shadow-xl overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-200 flex items-center justify-between gap-4">
          <div className="flex items-center gap-2.5">
            <Play className="w-4 h-4 text-[#C9372C]" />
            <div>
              <h3 className="text-base font-semibold text-slate-900">
                {submitResult
                  ? 'AI Agent 扫描任务提交结果'
                  : isSingle
                    ? '发起单仓库 AI Agent 立即扫描'
                    : '批量发起 AI Agent 扫描任务确认'}
              </h3>
              <p className="text-xs text-slate-500 mt-0.5">
                任务严格绑定资产配置的 Git 地址与目标分支，经队列与并发槽位控制（上限 3 并发）调度执行
              </p>
            </div>
          </div>

          <button
            type="button"
            onClick={onClose}
            aria-label="关闭弹窗"
            className="p-1.5 text-slate-400 hover:text-slate-700 rounded-md hover:bg-slate-100"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="flex-1 overflow-y-auto p-6 space-y-4">
          {submitResult ? (
            <div className="space-y-4">
              <div className="border border-slate-200 rounded-lg p-4 bg-slate-50 flex flex-wrap items-center justify-between gap-3">
                <div className="flex items-center gap-3">
                  <CheckCircle2 className="w-5 h-5 text-emerald-600 shrink-0" />
                  <div>
                    <div className="text-sm font-semibold text-slate-900">
                      成功创建 {submitResult.created_tasks.length} 个扫描任务
                      {submitResult.parent_task && (
                        <span className="ml-2 font-mono text-xs text-slate-600">
                          (父任务 ID: {submitResult.parent_task.id})
                        </span>
                      )}
                    </div>
                    <div className="text-xs text-slate-600 mt-0.5">
                      任务已持久化至调度队列并分配可用槽位，等待外部 secguard-clang Agent Worker 拉取执行并回传 SARIF。
                    </div>
                  </div>
                </div>
              </div>

              <div className="grid grid-cols-3 gap-3 text-xs font-mono tabular-nums">
                <div className="border border-slate-200 rounded-md p-3">
                  <div className="text-slate-500 font-sans">已提交入队/执行</div>
                  <div className="text-lg font-semibold text-emerald-700 mt-1">
                    {submitResult.created_tasks.length}
                  </div>
                </div>
                <div className="border border-slate-200 rounded-md p-3">
                  <div className="text-slate-500 font-sans">活动任务防重跳过</div>
                  <div className="text-lg font-semibold text-amber-700 mt-1">
                    {submitResult.skipped.length}
                  </div>
                </div>
                <div className="border border-slate-200 rounded-md p-3">
                  <div className="text-slate-500 font-sans">失败 / 无效资产</div>
                  <div className="text-lg font-semibold text-red-700 mt-1">
                    {submitResult.failed.length}
                  </div>
                </div>
              </div>

              {submitResult.created_tasks.length > 0 && (
                <div className="border border-slate-200 rounded-lg overflow-hidden">
                  <div className="px-4 py-2 bg-slate-50 border-b border-slate-200 text-xs font-semibold text-slate-800">
                    已创建的执行任务明细
                  </div>
                  <div className="max-h-52 overflow-y-auto divide-y divide-slate-100 text-xs">
                    {submitResult.created_tasks.map((t) => (
                      <div key={t.id} className="px-4 py-2.5 flex items-center justify-between gap-3">
                        <div>
                          <div className="font-mono font-semibold text-slate-900">
                            {t.repo_name} <span className="text-slate-400">({t.target_branch})</span>
                          </div>
                          <div className="text-[11px] text-slate-500 mt-0.5">{t.status_message}</div>
                        </div>
                        <div className="text-right font-mono shrink-0">
                          <div
                            className={
                              t.status === 'RUNNING'
                                ? 'text-blue-700 font-semibold'
                                : 'text-amber-700 font-medium'
                            }
                          >
                            {t.status === 'RUNNING' ? '已分配槽位 (执行中)' : '排队中'}
                          </div>
                          <div className="text-[11px] text-slate-400">{t.id}</div>
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {(submitResult.skipped.length > 0 || submitResult.failed.length > 0) && (
                <div className="border border-amber-200 bg-amber-50/70 rounded-lg p-3.5 space-y-1.5 text-xs">
                  <div className="font-semibold text-amber-900">跳过与异常明细</div>
                  {submitResult.skipped.map((s) => (
                    <div key={s.repo_branch_id} className="text-amber-800 font-mono">
                      [跳过] {s.repo_name} ({s.branch}) — {s.reason}
                    </div>
                  ))}
                  {submitResult.failed.map((f) => (
                    <div key={f.repo_branch_id} className="text-red-800 font-mono">
                      [失败] {f.repo_name} ({f.branch}) — {f.reason}
                    </div>
                  ))}
                </div>
              )}
            </div>
          ) : (
            <>
              {scopeMode === 'VERSION' && (
                <div className="bg-slate-50 border border-slate-200 rounded-lg p-4 flex flex-wrap items-center justify-between gap-3">
                  <div>
                    <div className="text-xs font-semibold text-slate-900">按版本选择扫描范围</div>
                    <div className="text-[11px] text-slate-500 mt-0.5">
                      将自动选中指定发布版本下的全部代码仓库分支资产
                    </div>
                  </div>
                  <select
                    value={chosenVersion}
                    onChange={(e) => setChosenVersion(e.target.value)}
                    className="font-mono text-xs border border-slate-300 rounded-md px-3 py-1.5 bg-white"
                  >
                    {versions.map((v) => (
                      <option key={v.version_code} value={v.version_code}>
                        {v.version_code} ({v.repo_count} 个仓库)
                      </option>
                    ))}
                  </select>
                </div>
              )}

              <div className="flex items-start gap-2.5 rounded-md border border-slate-200 bg-slate-50 px-4 py-3 text-xs text-slate-600">
                <Info className="w-4 h-4 text-slate-500 shrink-0 mt-0.5" />
                <div className="space-y-1.5">
                  <div>
                    调度策略：若仓库匹配到的算力账号已配置{' '}
                    <span className="font-mono text-slate-800">扫描执行机 (SSH 固定容器)</span>
                    ，后端编排器将自动 SSH 登录容器拉取代码、切换{' '}
                    <span className="font-mono text-slate-800">codeagent</span> 模型并以非交互模式向 CLI 发送{' '}
                    <span className="font-mono text-slate-800">/secguard-clang/secguard</span> Slash 指令
                    ，持续通过 SFTP 增量回传 30~60 分钟实时日志；未配置执行机的账号则入队等待外部 CI/Jenkins 回调上报 SARIF。
                  </div>
                  <label className="inline-flex items-center gap-2 text-slate-700 font-medium cursor-pointer pt-0.5">
                    <input
                      type="checkbox"
                      checked={forceFullScan}
                      onChange={(e) => setForceFullScan(e.target.checked)}
                    />
                    <span>
                      强制全量重扫（忽略 Commit SHA 增量缓存与 SKIPPED_UNCHANGED 检查，适合规则/模型升级后复扫）
                    </span>
                  </label>
                </div>
              </div>

              {!isSingle && (
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">
                    任务名称（可选，留空将按版本和仓库数自动命名）
                  </label>
                  <input
                    type="text"
                    value={taskName}
                    onChange={(e) => setTaskName(e.target.value)}
                    placeholder={`例如：${chosenVersion || '选中资产'} 发布前全量安全巡检`}
                    className="w-full text-xs border border-slate-200 rounded-md px-3 py-2 focus:outline-none focus:border-slate-900"
                  />
                </div>
              )}

              {precheckLoading ? (
                <div className="py-10 text-center text-xs text-slate-500">
                  正在预检目标资产状态与并发防重冲突...
                </div>
              ) : precheck ? (
                <>
                  <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs font-mono tabular-nums">
                    <div className="border border-slate-200 rounded-md p-3">
                      <div className="text-slate-500 font-sans">待扫描总仓库数</div>
                      <div className="text-base font-semibold text-slate-900 mt-1">
                        {precheck.total_selected}
                      </div>
                    </div>
                    <div className="border border-slate-200 rounded-md p-3">
                      <div className="text-slate-500 font-sans">预计可提交执行</div>
                      <div className="text-base font-semibold text-emerald-700 mt-1">
                        {precheck.submittable_count}
                      </div>
                    </div>
                    <div className="border border-slate-200 rounded-md p-3">
                      <div className="text-slate-500 font-sans">活动任务防重跳过</div>
                      <div className="text-base font-semibold text-amber-700 mt-1">
                        {precheck.running_conflict_count}
                      </div>
                    </div>
                    <div className="border border-slate-200 rounded-md p-3">
                      <div className="text-slate-500 font-sans">异常无效资产</div>
                      <div className="text-base font-semibold text-red-700 mt-1">
                        {precheck.invalid_count}
                      </div>
                    </div>
                  </div>

                  <div className="border border-slate-200 rounded-lg overflow-hidden">
                    <table className="w-full text-left border-collapse text-xs">
                      <thead>
                        <tr className="border-b border-slate-200 bg-slate-50 text-[11px] font-semibold text-slate-500">
                          <th className="py-2 px-4">仓库名称 / Git 地址</th>
                          <th className="py-2 px-3">版本 / 绑定目标分支</th>
                          <th className="py-2 px-4">预检状态与防重说明</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-100">
                        {precheckPagination.pagedItems.map((item) => (
                          <tr
                            key={item.repo_branch_id}
                            className={!item.eligible ? 'bg-amber-50/40' : ''}
                          >
                            <td className="py-2 px-4">
                              <div className="font-mono font-semibold text-slate-900">
                                {item.repo_name}
                              </div>
                              <div className="font-mono text-[11px] text-slate-400 truncate max-w-xs">
                                {item.git_url}
                              </div>
                            </td>
                            <td className="py-2 px-3 font-mono whitespace-nowrap">
                              <div className="text-slate-800">{item.version_code}</div>
                              <div className="text-[11px] text-slate-500">
                                仅扫描分支: {item.branch}
                              </div>
                            </td>
                            <td className="py-2 px-4">
                              {item.status === 'READY' ? (
                                <span className="text-emerald-700 font-medium">
                                  就绪 · 将按配置分支入队
                                </span>
                              ) : item.status === 'RUNNING_CONFLICT' ? (
                                <span className="inline-flex items-center gap-1 text-amber-700 font-medium">
                                  <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
                                  <span>{item.reason}</span>
                                </span>
                              ) : (
                                <span className="text-red-700 font-medium">{item.reason}</span>
                              )}
                            </td>
                          </tr>
                        ))}
                        {precheck.items.length === 0 && (
                          <tr>
                            <td colSpan={3} className="py-8 text-center text-slate-400">
                              暂无待扫描仓库资产。
                            </td>
                          </tr>
                        )}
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
            </>
          )}
        </div>

        <div className="px-6 py-3.5 border-t border-slate-200 bg-slate-50 flex items-center justify-between gap-3">
          {submitResult ? (
            <>
              <button
                type="button"
                onClick={() => {
                  onSubmitted();
                  onClose();
                }}
                className="px-4 py-2 text-xs font-medium border border-slate-200 bg-white text-slate-700 rounded-md hover:bg-slate-50"
              >
                留在仓库资产页
              </button>
              <button
                type="button"
                onClick={() => {
                  onSubmitted(primaryTaskId);
                  onClose();
                }}
                className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium bg-[#0F172A] text-white rounded-md hover:bg-slate-800"
              >
                <span>查看扫描任务详情</span>
                <ArrowRight className="w-3.5 h-3.5" />
              </button>
            </>
          ) : (
            <>
              <span className="text-xs text-slate-500">
                可提交 {precheck?.submittable_count || 0} 个任务 · 跳过{' '}
                {(precheck?.running_conflict_count || 0) + (precheck?.invalid_count || 0)} 个
              </span>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={onClose}
                  className="px-4 py-2 text-xs font-medium border border-slate-200 bg-white text-slate-700 rounded-md hover:bg-slate-50"
                >
                  取消
                </button>
                <button
                  type="button"
                  disabled={submitting || precheckLoading || !precheck || precheck.submittable_count === 0}
                  onClick={handleConfirmSubmit}
                  className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium bg-[#C9372C] hover:bg-[#B22D23] text-white rounded-md disabled:opacity-45 disabled:cursor-not-allowed"
                >
                  <Play className="w-3.5 h-3.5" />
                  <span>
                    {submitting
                      ? '正在提交...'
                      : `确认提交扫描 (${precheck?.submittable_count || 0})`}
                  </span>
                </button>
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  );
}
