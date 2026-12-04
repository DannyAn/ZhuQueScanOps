import {
  Ban,
  ExternalLink,
  Info,
  RefreshCw,
  RotateCcw,
  Search,
  Terminal,
  X,
} from 'lucide-react';
import { useCallback, useEffect, useRef, useState } from 'react';
import { api } from '../lib/api';
import { useAuth } from '../lib/auth';
import type {
  ScanExecutionPhase,
  ScanTask,
  ScanTaskLogsResponse,
  SchedulerStatusInfo,
} from '../shared/types';
import { PaginationBar, usePagination } from './PaginationBar';
import {
  ExecutionModeLabel,
  formatDurationMs,
  formatShortTime,
  ScanTaskStatusLabel,
} from './StatusText';

const SSH_PIPELINE_STEPS: Array<{ key: ScanExecutionPhase; label: string }> = [
  { key: 'QUEUED', label: '1. 队列调度' },
  { key: 'GIT_CLONE', label: '2. 拉取代码' },
  { key: 'AGENT_MODEL_SWITCH', label: '3. 切换模型' },
  { key: 'SECGUARD_SCAN', label: '4. secguard 分析' },
  { key: 'SARIF_COLLECT', label: '5. SARIF 入库' },
];

const PHASE_LABEL_MAP: Record<ScanExecutionPhase, string> = {
  QUEUED: '排队等待执行机槽位',
  GIT_CLONE: '正在克隆源码仓库',
  AGENT_MODEL_SWITCH: '切换 AI Agent 模型配置',
  SECGUARD_SCAN: 'Agent CLI 执行 /secguard-clang/secguard',
  SARIF_COLLECT: '回收 SARIF 并入库分析',
  COMPLETED: '执行完成',
  FAILED: '执行失败',
  CANCELLED: '已手动取消',
};

interface Props {
  selectedVersion: string;
  focusedTaskId?: string;
  onClearFocus?: () => void;
  onJumpResults: () => void;
  onJumpTriage: (repoBranchId?: string) => void;
  onDataChanged: () => void;
  onNotify: (msg: string, isError?: boolean) => void;
}

export function ScanTasksView({
  selectedVersion,
  focusedTaskId,
  onClearFocus,
  onJumpResults,
  onJumpTriage,
  onDataChanged,
  onNotify,
}: Props) {
  const { permissions, canExecuteRepo } = useAuth();
  const [tasks, setTasks] = useState<ScanTask[]>([]);
  const [stats, setStats] = useState({
    total: 0,
    pending_or_queued: 0,
    running: 0,
    succeeded: 0,
    partial_failed: 0,
    failed: 0,
    cancelled: 0,
  });
  const [adapterInfo, setAdapterInfo] = useState<{
    connected: boolean;
    max_concurrency: number;
    active_running_slots: number;
    queued_waiting_count: number;
    pending_endpoints: string[];
  } | null>(null);
  const [schedulerStatus, setSchedulerStatus] = useState<SchedulerStatusInfo | null>(null);

  const [viewKind, setViewKind] = useState<'all' | 'batches' | 'tasks'>('all');
  const [modeFilter, setModeFilter] = useState<string>('');
  const [statusFilter, setStatusFilter] = useState<string>('');
  const [search, setSearch] = useState<string>('');
  const [loading, setLoading] = useState(true);

  // Detail modal & live log viewer state
  const [detailTask, setDetailTask] = useState<ScanTask | null>(null);
  const [detailSubtasks, setDetailSubtasks] = useState<ScanTask[]>([]);
  const [detailLoading, setDetailLoading] = useState(false);
  const [taskLogs, setTaskLogs] = useState<ScanTaskLogsResponse | null>(null);
  const [logsLoading, setLogsLoading] = useState(false);
  const [logsError, setLogsError] = useState<string | null>(null);
  const [autoScrollLogs, setAutoScrollLogs] = useState(true);
  const logContainerRef = useRef<HTMLPreElement | null>(null);

  const loadTasks = useCallback(async () => {
    setLoading(true);
    try {
      const res = await api.getScanTasks({
        version: selectedVersion || undefined,
        execution_mode: modeFilter || undefined,
        status: statusFilter || undefined,
        kind: viewKind,
        search: search.trim() || undefined,
        top_level_only: viewKind === 'all',
      });
      setTasks(res.tasks);
      setStats(res.stats);
      setAdapterInfo(res.adapter_info);
      setSchedulerStatus(res.scheduler_status);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : '加载扫描任务失败', true);
    } finally {
      setLoading(false);
    }
  }, [selectedVersion, modeFilter, statusFilter, viewKind, search, onNotify]);

  useEffect(() => {
    void loadTasks();
  }, [loadTasks]);

  const fetchTaskLogs = useCallback(async (taskId: string) => {
    setLogsLoading(true);
    try {
      const logRes = await api.getScanTaskLogs(taskId);
      setTaskLogs(logRes);
      setLogsError(null);
    } catch (err) {
      setLogsError(err instanceof Error ? err.message : '拉取任务实时日志失败');
    } finally {
      setLogsLoading(false);
    }
  }, []);

  const openTaskDetail = useCallback(
    async (taskId: string) => {
      setDetailLoading(true);
      setTaskLogs(null);
      setLogsError(null);
      try {
        const res = await api.getScanTaskDetail(taskId);
        setDetailTask(res.task);
        setDetailSubtasks(res.subtasks);
        if (!res.task.is_batch_parent) {
          void fetchTaskLogs(res.task.id);
        }
      } catch (err) {
        onNotify(err instanceof Error ? err.message : '获取任务详情失败', true);
      } finally {
        setDetailLoading(false);
      }
    },
    [onNotify, fetchTaskLogs],
  );

  useEffect(() => {
    if (focusedTaskId) {
      void openTaskDetail(focusedTaskId);
    }
  }, [focusedTaskId, openTaskDetail]);

  useEffect(() => {
    if (!detailTask || detailTask.is_batch_parent) return;
    const active =
      detailTask.status === 'RUNNING' ||
      detailTask.status === 'QUEUED' ||
      detailTask.status === 'PENDING';
    if (!active) return;

    const timer = window.setInterval(async () => {
      try {
        const [detailRes, logRes] = await Promise.all([
          api.getScanTaskDetail(detailTask.id),
          api.getScanTaskLogs(detailTask.id),
        ]);
        setDetailTask(detailRes.task);
        setDetailSubtasks(detailRes.subtasks);
        setTaskLogs(logRes);
        setLogsError(null);
      } catch {
        // Ignore transient polling errors
      }
    }, 3000);

    return () => window.clearInterval(timer);
  }, [detailTask?.id, detailTask?.status, detailTask?.is_batch_parent]);

  useEffect(() => {
    if (autoScrollLogs && logContainerRef.current) {
      logContainerRef.current.scrollTop = logContainerRef.current.scrollHeight;
    }
  }, [taskLogs?.log_content, autoScrollLogs]);

  const pagination = usePagination(tasks, 15);
  const subtaskPagination = usePagination(detailSubtasks, 8);

  useEffect(() => {
    pagination.resetPage();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [selectedVersion, modeFilter, statusFilter, viewKind, search]);

  const handleCancel = async (taskId: string) => {
    try {
      await api.cancelScanTask(taskId);
      onNotify(`任务 ${taskId} 已取消，并发槽位已自动重新调度`);
      await loadTasks();
      if (detailTask) {
        await openTaskDetail(detailTask.id);
      }
      onDataChanged();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : '取消任务失败', true);
    }
  };

  const handleRetry = async (taskId: string) => {
    try {
      await api.retryScanTask(taskId);
      onNotify(`任务 ${taskId} 已重新加入调度队列`);
      await loadTasks();
      if (detailTask) {
        await openTaskDetail(detailTask.id);
      }
      onDataChanged();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : '重试任务失败', true);
    }
  };

  const canControlTask = (t: ScanTask) =>
    t.is_batch_parent ? permissions.can_execute_any_scan : canExecuteRepo(t.repo_branch_id);

  const canCancel = (t: ScanTask) =>
    canControlTask(t) &&
    (t.status === 'PENDING' || t.status === 'QUEUED' || t.status === 'RUNNING');

  const canRetry = (t: ScanTask) =>
    canControlTask(t) &&
    (t.status === 'FAILED' || t.status === 'PARTIAL_FAILED' || t.status === 'CANCELLED') &&
    (t.is_batch_parent ? true : t.retry_count < t.max_retries);

  return (
    <div className="space-y-5">
      {/* Dual-Stage Execution Orchestrator & Concurrency Notice */}
      {adapterInfo && (
        <div className="bg-white border border-slate-200 rounded-lg px-4 py-3 flex flex-wrap items-start justify-between gap-4 text-xs">
          <div className="flex items-start gap-2.5 max-w-3xl">
            <Info className="w-4 h-4 text-slate-500 shrink-0 mt-0.5" />
            <div className="space-y-1">
              <div className="font-medium text-slate-900">
                双阶段 AI Agent 扫描编排器：
                <span
                  className={`ml-1.5 font-mono ${
                    (schedulerStatus?.ssh_ready_accounts_count ?? 0) > 0
                      ? 'text-emerald-700'
                      : 'text-amber-700'
                  }`}
                >
                  {(schedulerStatus?.ssh_ready_accounts_count ?? 0) > 0
                    ? `Phase 1 SSH 容器直连就绪 (${schedulerStatus?.ssh_ready_accounts_count} 台执行机) · 实时 SFTP 日志`
                    : '请在「算力资源池」配置 SSH 执行机，或使用 Phase 2 外部 Worker 回调'}
                </span>
              </div>
              <p className="text-slate-500">
                第一阶段自动 SSH 登录固定容器拉取代码、切换 <span className="font-mono text-slate-700">codeagent</span> 模型并以非交互参数向 CLI 发送{' '}
                <span className="font-mono text-slate-700">/secguard-clang/secguard</span> Slash 指令
                （支持 30~60 分钟任务断线续传与增量日志采集）；第二阶段支持企业 Jenkins CodeCheck 流水线回调上报 SARIF。
              </p>
              <div className="text-[11px] font-mono text-slate-500 flex flex-wrap gap-x-4 gap-y-0.5 pt-0.5">
                <span>• SSH 活跃任务: {schedulerStatus?.ssh_active_tasks_count ?? 0}</span>
                {adapterInfo.pending_endpoints.map((ep) => (
                  <span key={ep}>• {ep}</span>
                ))}
              </div>
            </div>
          </div>

          <div className="font-mono tabular-nums text-right shrink-0">
            <div className="text-slate-500 text-[11px]">并发执行槽位占用</div>
            <div className="text-sm font-semibold text-slate-900 mt-0.5">
              {adapterInfo.active_running_slots} / {adapterInfo.max_concurrency}
              <span className="ml-2 text-xs font-normal text-slate-500">
                (排队 {adapterInfo.queued_waiting_count})
              </span>
            </div>
          </div>
        </div>
      )}

      {/* Summary Metrics Strip */}
      <div className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-7 gap-3">
        <div className="bg-white border border-slate-200 rounded-lg p-3.5">
          <div className="text-xs text-slate-500">总顶层任务/批次</div>
          <div className="text-xl font-semibold font-mono tabular-nums text-slate-900 mt-1">
            {stats.total}
          </div>
        </div>
        <div className="bg-white border border-slate-200 rounded-lg p-3.5">
          <div className="text-xs text-slate-500">待执行 / 排队中</div>
          <div className="text-xl font-semibold font-mono tabular-nums text-amber-700 mt-1">
            {stats.pending_or_queued}
          </div>
        </div>
        <div className="bg-white border border-slate-200 rounded-lg p-3.5">
          <div className="text-xs text-slate-500">执行中</div>
          <div className="text-xl font-semibold font-mono tabular-nums text-blue-700 mt-1">
            {stats.running}
          </div>
        </div>
        <div className="bg-white border border-slate-200 rounded-lg p-3.5">
          <div className="text-xs text-slate-500">执行成功</div>
          <div className="text-xl font-semibold font-mono tabular-nums text-emerald-700 mt-1">
            {stats.succeeded}
          </div>
        </div>
        <div className="bg-white border border-slate-200 rounded-lg p-3.5">
          <div className="text-xs text-slate-500">部分失败</div>
          <div className="text-xl font-semibold font-mono tabular-nums text-amber-700 mt-1">
            {stats.partial_failed}
          </div>
        </div>
        <div className="bg-white border border-slate-200 rounded-lg p-3.5">
          <div className="text-xs text-slate-500">全部失败</div>
          <div className="text-xl font-semibold font-mono tabular-nums text-red-700 mt-1">
            {stats.failed}
          </div>
        </div>
        <div className="bg-white border border-slate-200 rounded-lg p-3.5">
          <div className="text-xs text-slate-500">已取消</div>
          <div className="text-xl font-semibold font-mono tabular-nums text-slate-500 mt-1">
            {stats.cancelled}
          </div>
        </div>
      </div>

      {/* Filter Toolbar with Batch/Task Layer Switcher */}
      <div className="bg-white border border-slate-200 rounded-lg p-4 flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2.5">
          <div
            role="group"
            aria-label="调度视图层级切换"
            className="inline-flex border border-slate-200 rounded-md overflow-hidden text-xs"
          >
            {(
              [
                { id: 'all', label: '顶层汇总' },
                { id: 'batches', label: '扫描批次 (Batch)' },
                { id: 'tasks', label: '单仓任务 (Task)' },
              ] as const
            ).map((tab) => (
              <button
                key={tab.id}
                type="button"
                onClick={() => setViewKind(tab.id)}
                className={`px-3 py-1.5 font-medium transition-colors whitespace-nowrap ${
                  viewKind === tab.id
                    ? 'bg-[#0F172A] text-white'
                    : 'bg-white text-slate-600 hover:bg-slate-50'
                }`}
              >
                {tab.label}
              </button>
            ))}
          </div>

          <div className="relative">
            <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="搜索任务 ID、名称、仓库、分支..."
              className="pl-8 pr-3 py-1.5 text-xs border border-slate-200 rounded-md w-56 focus:outline-none focus:border-slate-900"
            />
          </div>

          <select
            value={modeFilter}
            onChange={(e) => setModeFilter(e.target.value)}
            aria-label="执行方式筛选"
            className="text-xs border border-slate-200 rounded-md px-2.5 py-1.5 bg-white"
          >
            <option value="">全部执行方式</option>
            <option value="MANUAL">手工执行</option>
            <option value="BATCH">批量执行</option>
            <option value="SCHEDULED">定期执行</option>
          </select>

          <select
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
            aria-label="任务状态筛选"
            className="text-xs border border-slate-200 rounded-md px-2.5 py-1.5 bg-white"
          >
            <option value="">全部任务状态</option>
            <option value="PENDING">待执行</option>
            <option value="QUEUED">排队中</option>
            <option value="RUNNING">执行中</option>
            <option value="SUCCEEDED">执行成功</option>
            <option value="PARTIAL_FAILED">部分失败</option>
            <option value="FAILED">执行失败</option>
            <option value="CANCELLED">已取消</option>
          </select>
        </div>

        <button
          type="button"
          onClick={loadTasks}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium border border-slate-200 bg-white text-slate-700 rounded-md hover:bg-slate-50 whitespace-nowrap"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
          <span>刷新队列</span>
        </button>
      </div>

      {/* Tasks Table */}
      <div className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-slate-200 bg-slate-50/70 text-[11px] font-semibold text-slate-500">
                <th className="py-2.5 px-4">批次 / 任务名称</th>
                <th className="py-2.5 px-3">目标版本 · 仓库与快照分支</th>
                <th className="py-2.5 px-3">执行方式</th>
                <th className="py-2.5 px-3">任务状态</th>
                <th className="py-2.5 px-3">进度 / 检出问题</th>
                <th className="py-2.5 px-3">时间 / 耗时</th>
                <th className="py-2.5 px-4 text-right">操作</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {pagination.pagedItems.map((task) => (
                <tr key={task.id} className="hover:bg-slate-50/80 transition-colors">
                  <td className="py-2.5 px-4">
                    <button
                      type="button"
                      onClick={() => openTaskDetail(task.id)}
                      className="font-medium text-slate-900 hover:text-blue-700 text-left"
                    >
                      {task.task_name}
                    </button>
                    <div className="font-mono text-[11px] text-slate-400 mt-0.5">
                      {task.id}
                      {task.parent_task_id ? ` · 所属批次 ${task.parent_task_id}` : ''}
                    </div>
                  </td>
                  <td className="py-2.5 px-3">
                    <div className="font-mono text-slate-900">
                      {task.version_code} · {task.repo_name}
                    </div>
                    <div className="font-mono text-[11px] text-slate-500 mt-0.5">
                      {task.target_snapshot?.branch || task.target_branch}
                      {task.concurrency_limit ? ` · 并发≤${task.concurrency_limit}` : ''}
                      {task.compute_account_name ? ` · 算力: ${task.compute_account_name}` : ''}
                      {task.ssh_host ? ` · SSH:${task.ssh_host}` : ''}
                    </div>
                  </td>
                  <td className="py-2.5 px-3 whitespace-nowrap">
                    <ExecutionModeLabel mode={task.execution_mode} />
                    <div className="text-[11px] text-slate-400 mt-0.5">
                      {task.created_by}
                      {task.agent_cli && !task.is_batch_parent ? ` · ${task.agent_cli}` : ''}
                    </div>
                  </td>
                  <td className="py-2.5 px-3">
                    <ScanTaskStatusLabel status={task.status} />
                    <div className="text-[11px] text-slate-500 mt-0.5 max-w-xs truncate">
                      {task.execution_phase && !task.is_batch_parent
                        ? `[${PHASE_LABEL_MAP[task.execution_phase] || task.execution_phase}] `
                        : ''}
                      {task.error_message || task.status_message}
                    </div>
                  </td>
                  <td className="py-2.5 px-3 font-mono tabular-nums whitespace-nowrap">
                    {task.is_batch_parent ? (
                      <div>
                        <span className="text-slate-900 font-medium">
                          {task.completed_subtasks}/{task.total_subtasks} 成功
                        </span>
                        {task.failed_subtasks > 0 && (
                          <span className="ml-1.5 text-red-700">· {task.failed_subtasks} 失败</span>
                        )}
                      </div>
                    ) : (
                      <div className="text-slate-600">
                        重试 {task.retry_count}/{task.max_retries}
                      </div>
                    )}
                    <div className="text-[11px] text-slate-500 mt-0.5">
                      检出 {task.findings_total_reported ?? 0} · 新增{' '}
                      <span className="text-[#C9372C]">+{task.findings_new_open ?? 0}</span>
                    </div>
                  </td>
                  <td className="py-2.5 px-3 font-mono text-[11px] text-slate-500 whitespace-nowrap tabular-nums">
                    <div>起: {formatShortTime(task.created_at)}</div>
                    <div>
                      止: {task.completed_at ? formatShortTime(task.completed_at) : '-'} ·{' '}
                      {formatDurationMs(task.duration_ms)}
                    </div>
                  </td>
                  <td className="py-2.5 px-4 text-right whitespace-nowrap space-x-2.5">
                    {!task.is_batch_parent && (
                      <button
                        type="button"
                        onClick={() => openTaskDetail(task.id)}
                        className="inline-flex items-center gap-0.5 text-blue-600 hover:text-blue-800 font-medium"
                      >
                        <Terminal className="w-3 h-3" />
                        <span>实时日志</span>
                      </button>
                    )}
                    <button
                      type="button"
                      onClick={() => openTaskDetail(task.id)}
                      className="text-slate-700 hover:text-slate-900 font-medium"
                    >
                      详情
                    </button>
                    {canCancel(task) && (
                      <button
                        type="button"
                        onClick={() => handleCancel(task.id)}
                        className="inline-flex items-center gap-0.5 text-amber-700 hover:text-amber-900 font-medium"
                      >
                        <Ban className="w-3 h-3" />
                        <span>取消</span>
                      </button>
                    )}
                    {canRetry(task) && (
                      <button
                        type="button"
                        onClick={() => handleRetry(task.id)}
                        className="inline-flex items-center gap-0.5 text-blue-600 hover:text-blue-800 font-medium"
                      >
                        <RotateCcw className="w-3 h-3" />
                        <span>重试</span>
                      </button>
                    )}
                    {task.scan_run_id && (
                      <button
                        type="button"
                        onClick={() =>
                          task.repo_branch_id ? onJumpTriage(task.repo_branch_id) : onJumpResults()
                        }
                        className="inline-flex items-center gap-0.5 text-[#C9372C] hover:text-[#9E261E] font-medium"
                      >
                        <span>结果</span>
                        <ExternalLink className="w-3 h-3" />
                      </button>
                    )}
                  </td>
                </tr>
              ))}
              {!loading && tasks.length === 0 && (
                <tr>
                  <td colSpan={7} className="py-12 text-center text-sm text-slate-500">
                    暂无匹配的扫描任务记录。可在「仓库资产」中发起立即扫描或批量扫描。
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

      {/* Task Detail Modal */}
      {(detailTask || detailLoading) && (
        <div className="fixed inset-0 z-50 bg-slate-900/50 flex items-center justify-center p-4">
          <div className="bg-white border border-slate-200 rounded-lg max-w-4xl w-full max-h-[90vh] flex flex-col shadow-xl overflow-hidden">
            <div className="px-6 py-4 border-b border-slate-200 flex items-center justify-between gap-4">
              <div>
                <h3 className="text-base font-semibold text-slate-900">
                  {detailTask ? detailTask.task_name : '正在加载任务详情...'}
                </h3>
                {detailTask && (
                  <p className="font-mono text-xs text-slate-500 mt-0.5">
                    {detailTask.id} · {detailTask.version_code} · 调度器:{' '}
                    {detailTask.execution_backend}
                  </p>
                )}
              </div>
              <button
                type="button"
                onClick={() => {
                  setDetailTask(null);
                  setDetailSubtasks([]);
                  onClearFocus?.();
                }}
                aria-label="关闭详情"
                className="p-1.5 text-slate-400 hover:text-slate-700 rounded-md hover:bg-slate-100"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            {detailLoading && !detailTask ? (
              <div className="py-16 text-center text-xs text-slate-500">正在加载任务明细...</div>
            ) : (
              detailTask && (
                <div className="flex-1 overflow-y-auto p-6 space-y-5 text-xs">
                  <div className="grid grid-cols-2 sm:grid-cols-5 gap-3">
                    <div className="border border-slate-200 rounded-md p-3">
                      <div className="text-slate-500">当前状态</div>
                      <div className="mt-1">
                        <ScanTaskStatusLabel status={detailTask.status} />
                      </div>
                    </div>
                    <div className="border border-slate-200 rounded-md p-3">
                      <div className="text-slate-500">执行方式</div>
                      <div className="mt-1 font-medium">
                        <ExecutionModeLabel mode={detailTask.execution_mode} />
                      </div>
                    </div>
                    <div className="border border-slate-200 rounded-md p-3">
                      <div className="text-slate-500">目标分支</div>
                      <div className="mt-1 font-mono font-semibold text-slate-900">
                        {detailTask.target_branch}
                      </div>
                    </div>
                    <div className="border border-slate-200 rounded-md p-3">
                      <div className="text-slate-500">超时 / 重试</div>
                      <div className="mt-1 font-mono tabular-nums text-slate-900">
                        {detailTask.timeout_minutes ?? 60}m · {detailTask.retry_count}/
                        {detailTask.max_retries}
                      </div>
                    </div>
                    <div className="border border-slate-200 rounded-md p-3">
                      <div className="text-slate-500">执行耗时</div>
                      <div className="mt-1 font-mono tabular-nums font-semibold text-slate-900">
                        {formatDurationMs(detailTask.duration_ms)}
                      </div>
                    </div>
                  </div>

                  {/* Phase 1 5-Step Pipeline Stepper + Live SFTP Console for single/leaf tasks */}
                  {!detailTask.is_batch_parent && (
                    <>
                      <div className="border border-slate-200 rounded-lg p-3.5 bg-white space-y-2.5">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <span className="font-semibold text-slate-900">
                            SSH 容器流水线阶段进度
                          </span>
                          <span className="font-mono text-[11px] text-slate-500">
                            {detailTask.ssh_host
                              ? `${detailTask.ssh_host} · CLI: ${detailTask.agent_cli || 'codeagent'}${
                                  detailTask.remote_pid ? ` · PID ${detailTask.remote_pid}` : ''
                                }`
                              : `调度后端: ${detailTask.execution_backend}`}
                          </span>
                        </div>
                        <div className="grid grid-cols-5 gap-2">
                          {SSH_PIPELINE_STEPS.map((step, idx) => {
                            const currentPhase = detailTask.execution_phase || 'QUEUED';
                            const phaseOrder: Record<string, number> = {
                              QUEUED: 0,
                              GIT_CLONE: 1,
                              AGENT_MODEL_SWITCH: 2,
                              SECGUARD_SCAN: 3,
                              SARIF_COLLECT: 4,
                              COMPLETED: 5,
                            };
                            const currentIdx = phaseOrder[currentPhase] ?? 0;
                            const isFailedOrCancelled =
                              detailTask.status === 'FAILED' || detailTask.status === 'CANCELLED';
                            const isCompleted =
                              detailTask.status === 'SUCCEEDED' ||
                              currentIdx > idx;
                            const isActive =
                              !isCompleted &&
                              !isFailedOrCancelled &&
                              currentIdx === idx;
                            return (
                              <div
                                key={step.key}
                                className={`border rounded px-2.5 py-2 text-[11px] font-mono transition-colors ${
                                  isCompleted
                                    ? 'border-emerald-200 bg-emerald-50/70 text-emerald-800 font-semibold'
                                    : isActive
                                      ? 'border-blue-400 bg-blue-50 text-blue-800 font-semibold'
                                      : isFailedOrCancelled && currentIdx === idx
                                        ? 'border-red-300 bg-red-50 text-red-800 font-semibold'
                                        : 'border-slate-200 bg-slate-50/60 text-slate-400'
                                }`}
                              >
                                {step.label}
                              </div>
                            );
                          })}
                        </div>
                      </div>

                      <div className="border border-slate-800 rounded-lg overflow-hidden bg-slate-950 text-slate-100">
                        <div className="px-3.5 py-2 bg-slate-900 border-b border-slate-800 flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono">
                          <div className="flex items-center gap-2">
                            <Terminal className="w-3.5 h-3.5 text-emerald-400" />
                            <span className="font-semibold text-slate-200">
                              容器执行实时控制台 (SFTP 增量日志)
                            </span>
                            {taskLogs && (
                              <span className="text-slate-400">
                                · {taskLogs.log_bytes} bytes · 更新于{' '}
                                {formatShortTime(taskLogs.updated_at)}
                              </span>
                            )}
                          </div>
                          <div className="flex items-center gap-3">
                            <label className="inline-flex items-center gap-1.5 text-slate-300 cursor-pointer">
                              <input
                                type="checkbox"
                                checked={autoScrollLogs}
                                onChange={(e) => setAutoScrollLogs(e.target.checked)}
                              />
                              <span>自动滚到底部</span>
                            </label>
                            <button
                              type="button"
                              disabled={logsLoading}
                              onClick={() => void fetchTaskLogs(detailTask.id)}
                              className="inline-flex items-center gap-1 px-2 py-0.5 rounded border border-slate-700 bg-slate-800 hover:bg-slate-700 text-slate-200 disabled:opacity-50"
                            >
                              <RefreshCw className={`w-3 h-3 ${logsLoading ? 'animate-spin' : ''}`} />
                              <span>刷新日志</span>
                            </button>
                          </div>
                        </div>
                        <pre
                          ref={logContainerRef}
                          className="p-3.5 text-[11px] leading-relaxed font-mono max-h-64 overflow-y-auto whitespace-pre-wrap break-all text-slate-200"
                        >
                          {logsError
                            ? `[日志读取失败] ${logsError}`
                            : taskLogs?.log_content?.trim()
                              ? taskLogs.log_content
                              : logsLoading
                                ? '正在通过 SFTP 同步容器执行日志...'
                                : '暂无输出日志，任务启动并进入容器后将自动每 3 秒流式刷新执行过程日志...'}
                        </pre>
                      </div>
                    </>
                  )}

                  {/* Snapshot & Findings Breakdown */}
                  <div className="border border-slate-200 rounded-lg p-4 space-y-2 bg-slate-50">
                    <div className="flex flex-wrap justify-between gap-2">
                      <span className="text-slate-500">仓库地址：</span>
                      <span className="font-mono text-slate-800">{detailTask.git_url}</span>
                    </div>
                    {detailTask.target_snapshot && (
                      <div className="flex flex-wrap justify-between gap-2">
                        <span className="text-slate-500">创建时锁定快照：</span>
                        <span className="font-mono text-slate-800">
                          {detailTask.target_snapshot.version_code} /{' '}
                          {detailTask.target_snapshot.branch} @{' '}
                          {detailTask.target_snapshot.commit_sha_at_creation.slice(0, 12)}（锁定于{' '}
                          {formatShortTime(detailTask.target_snapshot.captured_at)}）
                        </span>
                      </div>
                    )}
                    <div className="flex flex-wrap justify-between gap-2">
                      <span className="text-slate-500">绑定凭证：</span>
                      <span className="text-slate-800">
                        {detailTask.token_name || '未绑定 / 公共仓库'}
                      </span>
                    </div>
                    <div className="flex flex-wrap justify-between gap-2">
                      <span className="text-slate-500">AI Agent 算力账号：</span>
                      <span className="text-slate-800">
                        {detailTask.compute_account_name || '自动路由（团队共享池 / 全局默认）'}
                        {detailTask.compute_resolve_mode
                          ? ` (${detailTask.compute_resolve_mode})`
                          : ''}
                      </span>
                    </div>
                    <div className="flex flex-wrap justify-between gap-2">
                      <span className="text-slate-500">检出统计：</span>
                      <span className="font-mono tabular-nums text-slate-900">
                        总上报 {detailTask.findings_total_reported ?? 0} · 新增未确认{' '}
                        <span className="text-[#C9372C]">
                          +{detailTask.findings_new_open ?? 0}
                        </span>{' '}
                        · 继承误报 {detailTask.findings_inherited_fp ?? 0} · 已收敛{' '}
                        {detailTask.findings_fixed ?? 0}
                      </span>
                    </div>
                    <div className="flex flex-wrap justify-between gap-2">
                      <span className="text-slate-500">状态说明：</span>
                      <span className="text-slate-800">{detailTask.status_message}</span>
                    </div>
                    {detailTask.error_message && (
                      <div className="flex flex-wrap justify-between gap-2 text-red-700 font-medium">
                        <span>错误信息：</span>
                        <span>{detailTask.error_message}</span>
                      </div>
                    )}
                    <div className="flex flex-wrap justify-between gap-2 font-mono text-[11px] text-slate-500 pt-1 border-t border-slate-200">
                      <span>创建: {formatShortTime(detailTask.created_at)}</span>
                      <span>开始: {formatShortTime(detailTask.started_at)}</span>
                      <span>
                        超时截止: {detailTask.timeout_at ? formatShortTime(detailTask.timeout_at) : '-'}
                      </span>
                      <span>
                        完成: {detailTask.completed_at ? formatShortTime(detailTask.completed_at) : '-'}
                      </span>
                    </div>
                  </div>

                  {detailTask.is_batch_parent && (
                    <div className="border border-slate-200 rounded-lg overflow-hidden">
                      <div className="px-4 py-2.5 bg-slate-50 border-b border-slate-200 flex items-center justify-between">
                        <span className="font-semibold text-slate-900">
                          子任务拆解明细（共 {detailSubtasks.length} 个仓库分支）
                        </span>
                        <span className="font-mono text-[11px] text-slate-500 tabular-nums">
                          成功 {detailTask.completed_subtasks} · 失败 {detailTask.failed_subtasks} · 取消{' '}
                          {detailTask.cancelled_subtasks}
                        </span>
                      </div>
                      <table className="w-full text-left border-collapse text-xs">
                        <thead>
                          <tr className="border-b border-slate-200 bg-slate-50/70 text-[11px] font-semibold text-slate-500">
                            <th className="py-2 px-4">仓库 / 分支</th>
                            <th className="py-2 px-3">状态</th>
                            <th className="py-2 px-3">检出 / 耗时</th>
                            <th className="py-2 px-3">重试</th>
                            <th className="py-2 px-3">执行说明</th>
                            <th className="py-2 px-4 text-right">操作</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-slate-100">
                          {subtaskPagination.pagedItems.map((sub) => (
                            <tr key={sub.id} className="hover:bg-slate-50/70">
                              <td className="py-2 px-4">
                                <div className="font-mono font-medium text-slate-900">
                                  {sub.repo_name}
                                </div>
                                <div className="font-mono text-[11px] text-slate-500">
                                  {sub.target_snapshot?.branch || sub.target_branch} · {sub.id}
                                </div>
                              </td>
                              <td className="py-2 px-3">
                                <ScanTaskStatusLabel status={sub.status} />
                              </td>
                              <td className="py-2 px-3 font-mono tabular-nums text-slate-700 whitespace-nowrap">
                                <div>
                                  {sub.findings_total_reported ?? 0} 条 (+{sub.findings_new_open ?? 0})
                                </div>
                                <div className="text-[11px] text-slate-400">
                                  {formatDurationMs(sub.duration_ms)}
                                </div>
                              </td>
                              <td className="py-2 px-3 font-mono tabular-nums text-slate-600">
                                {sub.retry_count}/{sub.max_retries}
                              </td>
                              <td className="py-2 px-3 text-slate-600 max-w-xs truncate">
                                {sub.error_message || sub.status_message}
                              </td>
                              <td className="py-2 px-4 text-right whitespace-nowrap space-x-2">
                                <button
                                  type="button"
                                  onClick={() => openTaskDetail(sub.id)}
                                  className="inline-flex items-center gap-0.5 text-slate-700 hover:text-slate-900 font-medium"
                                >
                                  <Terminal className="w-3 h-3" />
                                  <span>日志</span>
                                </button>
                                {canCancel(sub) && (
                                  <button
                                    type="button"
                                    onClick={() => handleCancel(sub.id)}
                                    className="text-amber-700 hover:text-amber-900 font-medium"
                                  >
                                    取消
                                  </button>
                                )}
                                {canRetry(sub) && (
                                  <button
                                    type="button"
                                    onClick={() => handleRetry(sub.id)}
                                    className="text-blue-600 hover:text-blue-800 font-medium"
                                  >
                                    重试
                                  </button>
                                )}
                                {sub.scan_run_id && sub.repo_branch_id && (
                                  <button
                                    type="button"
                                    onClick={() => {
                                      setDetailTask(null);
                                      setDetailSubtasks([]);
                                      onJumpTriage(sub.repo_branch_id || undefined);
                                    }}
                                    className="text-[#C9372C] hover:text-[#9E261E] font-medium"
                                  >
                                    问题研判
                                  </button>
                                )}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                      <PaginationBar
                        total={subtaskPagination.total}
                        page={subtaskPagination.page}
                        pageSize={subtaskPagination.pageSize}
                        onPageChange={subtaskPagination.setPage}
                        onPageSizeChange={subtaskPagination.setPageSize}
                      />
                    </div>
                  )}
                </div>
              )
            )}

            <div className="px-6 py-3.5 border-t border-slate-200 bg-slate-50 flex items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                {detailTask && canCancel(detailTask) && (
                  <button
                    type="button"
                    onClick={() => handleCancel(detailTask.id)}
                    className="px-3 py-1.5 text-xs font-medium border border-amber-300 bg-amber-50 text-amber-800 rounded-md hover:bg-amber-100"
                  >
                    取消任务
                  </button>
                )}
                {detailTask && canRetry(detailTask) && (
                  <button
                    type="button"
                    onClick={() => handleRetry(detailTask.id)}
                    className="px-3 py-1.5 text-xs font-medium border border-blue-200 bg-blue-50 text-blue-800 rounded-md hover:bg-blue-100"
                  >
                    重试任务
                  </button>
                )}
                {detailTask?.scan_run_id && (
                  <button
                    type="button"
                    onClick={() => {
                      const rb = detailTask.repo_branch_id;
                      setDetailTask(null);
                      setDetailSubtasks([]);
                      if (rb) {
                        onJumpTriage(rb);
                      } else {
                        onJumpResults();
                      }
                    }}
                    className="px-3 py-1.5 text-xs font-medium bg-[#C9372C] text-white rounded-md hover:bg-[#B22D23]"
                  >
                    跳转到扫描问题研判
                  </button>
                )}
              </div>
              <button
                type="button"
                onClick={() => {
                  setDetailTask(null);
                  setDetailSubtasks([]);
                  onClearFocus?.();
                }}
                className="px-4 py-1.5 text-xs font-medium bg-slate-900 text-white rounded-md hover:bg-slate-800"
              >
                关闭
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
