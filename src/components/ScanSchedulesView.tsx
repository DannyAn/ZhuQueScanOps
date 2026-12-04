import {
  CalendarClock,
  Edit2,
  History,
  Pause,
  Play,
  Plus,
  ServerCog,
  Trash2,
  X,
  Zap,
} from 'lucide-react';
import { useCallback, useEffect, useState } from 'react';
import { api } from '../lib/api';
import { useAuth } from '../lib/auth';
import {
  validateFiveFieldCron,
  validateIntRange,
  validateNonEmpty,
  validateTimeHHmm,
  validateVersionCode,
} from '../lib/validation';
import type {
  OverlapPolicy,
  RepoMatrixRow,
  ScanSchedule,
  ScanTask,
  ScheduleFrequency,
  SchedulerStatusInfo,
  VersionSummary,
} from '../shared/types';
import { PaginationBar, usePagination } from './PaginationBar';
import { formatDurationMs, formatShortTime, ScanTaskStatusLabel } from './StatusText';

interface Props {
  selectedVersion: string;
  versions: VersionSummary[];
  matrix: RepoMatrixRow[];
  onJumpScanTasks: (taskId?: string) => void;
  onDataChanged: () => void;
  onNotify: (msg: string, isError?: boolean) => void;
}

const WEEKDAY_LABELS = ['周日', '周一', '周二', '周三', '周四', '周五', '周六'];

export function ScanSchedulesView({
  selectedVersion,
  versions,
  matrix,
  onJumpScanTasks,
  onDataChanged,
  onNotify,
}: Props) {
  const { permissions, canExecuteRepo } = useAuth();
  const canCreateAnySchedule = permissions.can_execute_any_scan || permissions.owned_repo_count > 0;
  const canManageSchedule = (s: ScanSchedule) =>
    s.scope_type === 'VERSION_ALL'
      ? permissions.can_execute_any_scan
      : canExecuteRepo(s.repo_branch_id);

  const [schedules, setSchedules] = useState<ScanSchedule[]>([]);
  const [schedulerStatus, setSchedulerStatus] = useState<SchedulerStatusInfo | null>(null);
  const [loading, setLoading] = useState(true);
  const [modalOpen, setModalOpen] = useState(false);
  const [editingSchedule, setEditingSchedule] = useState<ScanSchedule | null>(null);

  // History Modal
  const [historySchedule, setHistorySchedule] = useState<ScanSchedule | null>(null);
  const [historyTasks, setHistoryTasks] = useState<ScanTask[]>([]);
  const [historyLoading, setHistoryLoading] = useState(false);

  const [formState, setFormState] = useState({
    name: '',
    scope_type: 'VERSION_ALL' as 'SINGLE_REPO' | 'VERSION_ALL',
    version_code: selectedVersion || versions[0]?.version_code || 'V4.0.0-RC2',
    repo_branch_id: '',
    frequency: 'DAILY' as ScheduleFrequency,
    run_time: '01:00',
    day_of_week: 1,
    cron_expression: '0 1 * * *',
    timezone: 'Asia/Shanghai',
    concurrency_limit: 3,
    timeout_minutes: 30,
    stagger_seconds: 15,
    overlap_policy: 'SKIP_IF_RUNNING' as OverlapPolicy,
    max_retries: 2,
    enabled: true,
  });

  const loadSchedules = useCallback(async () => {
    setLoading(true);
    try {
      const res = await api.getScanSchedules(selectedVersion || undefined);
      setSchedules(res.schedules);
      if (res.scheduler_status) {
        setSchedulerStatus(res.scheduler_status);
      }
    } catch (err) {
      onNotify(err instanceof Error ? err.message : '加载扫描计划失败', true);
    } finally {
      setLoading(false);
    }
  }, [selectedVersion, onNotify]);

  useEffect(() => {
    void loadSchedules();
  }, [loadSchedules]);

  const pagination = usePagination(schedules, 10);
  const historyPagination = usePagination(historyTasks, 8);

  const [reposInFormVersion, setReposInFormVersion] = useState<RepoMatrixRow[]>([]);

  useEffect(() => {
    if (!modalOpen || !formState.version_code) return;
    let cancelled = false;
    api
      .getRepos(formState.version_code)
      .then((res) => {
        if (cancelled) return;
        setReposInFormVersion(res.repos);
        setFormState((prev) => ({
          ...prev,
          repo_branch_id: res.repos.some((r) => r.id === prev.repo_branch_id)
            ? prev.repo_branch_id
            : res.repos[0]?.id || '',
        }));
      })
      .catch(() => {
        if (!cancelled) {
          setReposInFormVersion(matrix.filter((r) => r.version_code === formState.version_code));
        }
      });
    return () => {
      cancelled = true;
    };
  }, [modalOpen, formState.version_code, matrix]);

  const openCreateModal = () => {
    const defaultVer = selectedVersion || versions[0]?.version_code || 'V4.0.0-RC2';
    const firstAuthorizedRepo =
      matrix.find((r) => r.version_code === defaultVer && canExecuteRepo(r.id)) ||
      matrix.find((r) => canExecuteRepo(r.id));
    setEditingSchedule(null);
    setFormState({
      name: `${defaultVer} 夜间自动扫描计划`,
      scope_type: permissions.can_execute_any_scan ? 'VERSION_ALL' : 'SINGLE_REPO',
      version_code: defaultVer,
      repo_branch_id: firstAuthorizedRepo?.id || '',
      frequency: 'DAILY',
      run_time: '01:00',
      day_of_week: 1,
      cron_expression: '0 1 * * *',
      timezone: 'Asia/Shanghai',
      concurrency_limit: 3,
      timeout_minutes: 30,
      stagger_seconds: 15,
      overlap_policy: 'SKIP_IF_RUNNING',
      max_retries: 2,
      enabled: true,
    });
    setModalOpen(true);
  };

  const openEditModal = (s: ScanSchedule) => {
    setEditingSchedule(s);
    setFormState({
      name: s.name,
      scope_type: s.scope_type,
      version_code: s.version_code,
      repo_branch_id: s.repo_branch_id || '',
      frequency: s.frequency,
      run_time: s.run_time || '01:00',
      day_of_week: s.day_of_week ?? 1,
      cron_expression: s.cron_expression || '0 1 * * *',
      timezone: s.timezone || 'Asia/Shanghai',
      concurrency_limit: s.concurrency_limit ?? 3,
      timeout_minutes: s.timeout_minutes ?? 30,
      stagger_seconds: s.stagger_seconds ?? 0,
      overlap_policy: s.overlap_policy,
      max_retries: s.max_retries,
      enabled: s.enabled,
    });
    setModalOpen(true);
  };

  const handleSaveSchedule = async () => {
    const errMsg = [
      validateNonEmpty(formState.name, '计划名称', 120),
      validateVersionCode(formState.version_code, '目标版本', true),
      formState.scope_type === 'SINGLE_REPO' && !formState.repo_branch_id
        ? '单仓库扫描计划必须指定目标仓库分支。'
        : null,
      formState.frequency === 'CUSTOM_CRON'
        ? validateFiveFieldCron(formState.cron_expression, '自定义 Cron 表达式', true)
        : validateTimeHHmm(formState.run_time, '执行时间'),
      validateIntRange(formState.concurrency_limit, 1, 3, '批次并发限制'),
      validateIntRange(formState.timeout_minutes, 5, 240, '单仓库任务超时 (分钟)'),
      validateIntRange(formState.max_retries, 0, 3, '重试上限'),
      validateIntRange(formState.stagger_seconds, 0, 300, '错峰延迟 (秒)'),
    ].find(Boolean);
    if (errMsg) {
      onNotify(errMsg, true);
      return;
    }

    try {
      const payload = {
        ...formState,
        name: formState.name.trim(),
        version_code: formState.version_code.trim(),
        cron_expression: formState.cron_expression.trim(),
        repo_branch_id: formState.scope_type === 'SINGLE_REPO' ? formState.repo_branch_id : null,
      };
      if (editingSchedule) {
        await api.updateScanSchedule(editingSchedule.id, payload);
        onNotify(`已更新扫描计划「${formState.name.trim()}」`);
      } else {
        await api.createScanSchedule(payload);
        onNotify(`已创建扫描计划「${formState.name.trim()}」`);
      }
      setModalOpen(false);
      setEditingSchedule(null);
      await loadSchedules();
    } catch (err) {
      onNotify(
        err instanceof Error ? err.message : editingSchedule ? '更新扫描计划失败' : '创建扫描计划失败',
        true,
      );
    }
  };

  const handleToggleEnabled = async (s: ScanSchedule) => {
    try {
      await api.updateScanSchedule(s.id, { enabled: !s.enabled });
      onNotify(`已${s.enabled ? '暂停' : '启用'}扫描计划「${s.name}」`);
      await loadSchedules();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : '更新状态失败', true);
    }
  };

  const handleTriggerNow = async (s: ScanSchedule) => {
    try {
      const res = await api.triggerScanSchedule(s.id);
      const taskId = res.parent_task?.id || res.created_tasks[0]?.id;
      onNotify(
        `计划「${s.name}」已立即触发：创建 ${res.created_tasks.length} 个执行任务${
          res.skipped.length > 0 ? `，防重跳过 ${res.skipped.length} 个` : ''
        }`,
      );
      await loadSchedules();
      onDataChanged();
      if (taskId) {
        onJumpScanTasks(taskId);
      }
    } catch (err) {
      onNotify(err instanceof Error ? err.message : '触发扫描计划失败', true);
    }
  };

  const handleDelete = async (s: ScanSchedule) => {
    try {
      await api.deleteScanSchedule(s.id);
      onNotify(`已删除扫描计划「${s.name}」`);
      await loadSchedules();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : '删除扫描计划失败', true);
    }
  };

  const openHistory = async (s: ScanSchedule) => {
    setHistorySchedule(s);
    setHistoryLoading(true);
    try {
      const res = await api.getScanTasks({ schedule_id: s.id, top_level_only: true });
      setHistoryTasks(res.tasks);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : '加载计划执行历史失败', true);
    } finally {
      setHistoryLoading(false);
    }
  };

  const describeFrequency = (s: ScanSchedule) => {
    if (s.frequency === 'DAILY') return `每天 ${s.run_time}`;
    if (s.frequency === 'WEEKLY') return `每${WEEKDAY_LABELS[s.day_of_week] || '周一'} ${s.run_time}`;
    return `自定义 Cron: ${s.cron_expression}`;
  };

  return (
    <div className="space-y-5">
      {/* Backend Persistent Scheduler Runtime Status Banner */}
      {schedulerStatus && (
        <div className="bg-white border border-slate-200 rounded-lg px-4 py-3 flex flex-wrap items-center justify-between gap-4 text-xs">
          <div className="flex items-start gap-2.5">
            <ServerCog className="w-4 h-4 text-slate-700 shrink-0 mt-0.5" />
            <div className="space-y-0.5">
              <div className="font-medium text-slate-900">
                后端持久定时调度引擎：
                <span className="ml-1.5 font-mono text-emerald-700">
                  {schedulerStatus.running
                    ? `运行中（每 ${schedulerStatus.tick_interval_seconds}s 巡检 · 服务端持久化恢复）`
                    : '已停止'}
                </span>
              </div>
              <div className="text-slate-500 font-mono text-[11px] tabular-nums">
                最近重启恢复：{formatShortTime(schedulerStatus.recovered_on_boot_at)} · 最近巡检：
                {formatShortTime(schedulerStatus.last_tick_at)} · 全局并发槽位：
                {schedulerStatus.active_running_slots}/{schedulerStatus.max_global_concurrency}
                （排队 {schedulerStatus.queued_waiting_count}）
              </div>
            </div>
          </div>

          <div className="font-mono text-[11px] text-slate-600 text-right">
            <div>启用计划 {schedulerStatus.active_schedules_count} 个</div>
            <div className="text-amber-700">
              {schedulerStatus.worker_adapter_connected
                ? '已连接外部 secguard-clang Worker'
                : '队列调度就绪 · 等待外部 secguard-clang Worker 拉取/回调'}
            </div>
          </div>
        </div>
      )}

      {/* Action Header */}
      <div className="bg-white border border-slate-200 rounded-lg p-4 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-3">
          <CalendarClock className="w-4 h-4 text-slate-600 shrink-0" />
          <div className="text-xs text-slate-600">
            三层模型严格分离：「扫描计划」按 IANA 时区自动触发生成「扫描批次」，再逐仓拆解进入「扫描任务」并发队列；暂停计划仅停止未来触发，完整保留历史批次记录。
          </div>
        </div>

        <button
          type="button"
          onClick={openCreateModal}
          disabled={!canCreateAnySchedule}
          title={
            canCreateAnySchedule
              ? undefined
              : '仅管理员、安全工程师或仓库责任人可创建定期扫描计划'
          }
          className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium bg-[#0F172A] text-white rounded-md hover:bg-slate-800 whitespace-nowrap disabled:opacity-50 disabled:cursor-not-allowed"
        >
          <Plus className="w-3.5 h-3.5" />
          <span>新建扫描计划</span>
        </button>
      </div>

      {/* Schedules Table */}
      <div className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-slate-200 bg-slate-50/70 text-[11px] font-semibold text-slate-500">
                <th className="py-2.5 px-4">计划名称 / 范围</th>
                <th className="py-2.5 px-3">周期频率 / 时区</th>
                <th className="py-2.5 px-3">并发 / 超时 / 防重策略</th>
                <th className="py-2.5 px-3">状态</th>
                <th className="py-2.5 px-3">上次 / 下次执行时间</th>
                <th className="py-2.5 px-4 text-right">操作</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {pagination.pagedItems.map((s) => (
                <tr key={s.id} className="hover:bg-slate-50/80 transition-colors">
                  <td className="py-2.5 px-4">
                    <div className="font-semibold text-slate-900">{s.name}</div>
                    <div className="font-mono text-[11px] text-slate-500 mt-0.5">
                      {s.scope_type === 'SINGLE_REPO'
                        ? `单仓库 · ${s.version_code} · ${s.repo_name} (${s.target_branch})`
                        : `全版本 · ${s.version_code} 下全部仓库资产`}
                    </div>
                  </td>
                  <td className="py-2.5 px-3 whitespace-nowrap">
                    <div className="font-medium text-slate-800">{describeFrequency(s)}</div>
                    <div className="font-mono text-[11px] text-slate-400 mt-0.5">
                      {s.cron_expression} · {s.timezone}
                    </div>
                  </td>
                  <td className="py-2.5 px-3 whitespace-nowrap">
                    <div className="text-slate-700 font-mono tabular-nums">
                      并发 ≤ {s.concurrency_limit ?? 3} · 超时 {s.timeout_minutes ?? 30}m
                      {(s.stagger_seconds ?? 0) > 0 ? ` · 错峰 ${s.stagger_seconds}s` : ''}
                    </div>
                    <div className="text-[11px] text-slate-400 mt-0.5">
                      {s.overlap_policy === 'SKIP_IF_RUNNING'
                        ? '运行中跳过本次'
                        : '排队顺序执行'}{' '}
                      · 重试上限 {s.max_retries} 次
                    </div>
                  </td>
                  <td className="py-2.5 px-3 whitespace-nowrap">
                    {s.enabled ? (
                      <span className="text-emerald-700 font-semibold">已启用</span>
                    ) : (
                      <span className="text-slate-400 font-medium">已暂停</span>
                    )}
                  </td>
                  <td className="py-2.5 px-3 font-mono text-[11px] text-slate-500 whitespace-nowrap tabular-nums">
                    <div>上次: {formatShortTime(s.last_run_at)}</div>
                    <div>下次: {s.enabled ? formatShortTime(s.next_run_at) : '已暂停（保留历史）'}</div>
                  </td>
                  <td className="py-2.5 px-4 text-right whitespace-nowrap space-x-2.5">
                    {canManageSchedule(s) && (
                      <>
                        <button
                          type="button"
                          onClick={() => handleTriggerNow(s)}
                          className="inline-flex items-center gap-0.5 text-[#C9372C] hover:text-[#9E261E] font-medium"
                        >
                          <Zap className="w-3 h-3" />
                          <span>立即触发</span>
                        </button>
                        <button
                          type="button"
                          onClick={() => openEditModal(s)}
                          className="inline-flex items-center gap-0.5 text-slate-700 hover:text-slate-900 font-medium"
                        >
                          <Edit2 className="w-3 h-3" />
                          <span>编辑</span>
                        </button>
                        <button
                          type="button"
                          onClick={() => handleToggleEnabled(s)}
                          className="inline-flex items-center gap-0.5 text-slate-700 hover:text-slate-900 font-medium"
                        >
                          {s.enabled ? (
                            <>
                              <Pause className="w-3 h-3" />
                              <span>暂停</span>
                            </>
                          ) : (
                            <>
                              <Play className="w-3 h-3" />
                              <span>启用</span>
                            </>
                          )}
                        </button>
                      </>
                    )}
                    <button
                      type="button"
                      onClick={() => openHistory(s)}
                      className="inline-flex items-center gap-0.5 text-blue-600 hover:text-blue-800 font-medium"
                    >
                      <History className="w-3 h-3" />
                      <span>执行历史</span>
                    </button>
                    {canManageSchedule(s) && (
                      <button
                        type="button"
                        onClick={() => handleDelete(s)}
                        className="inline-flex items-center gap-0.5 text-slate-400 hover:text-red-700"
                        aria-label={`删除计划 ${s.name}`}
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    )}
                  </td>
                </tr>
              ))}
              {!loading && schedules.length === 0 && (
                <tr>
                  <td colSpan={6} className="py-12 text-center text-sm text-slate-500">
                    当前版本暂无定期扫描计划，点击右上角「新建扫描计划」创建。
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

      {/* Create / Edit Schedule Modal */}
      {modalOpen && (
        <div className="fixed inset-0 z-50 bg-slate-900/50 flex items-center justify-center p-4">
          <div className="bg-white border border-slate-200 rounded-lg max-w-2xl w-full p-6 space-y-4 max-h-[90vh] overflow-y-auto shadow-xl">
            <div className="flex items-center justify-between">
              <h3 className="text-base font-semibold text-slate-900">
                {editingSchedule ? `编辑扫描计划：${editingSchedule.name}` : '新建定期 AI Agent 扫描计划'}
              </h3>
              <button
                type="button"
                onClick={() => {
                  setModalOpen(false);
                  setEditingSchedule(null);
                }}
                className="p-1 text-slate-400 hover:text-slate-700"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="grid grid-cols-2 gap-3 text-xs">
              <div className="col-span-2">
                <label className="block font-medium text-slate-700 mb-1">计划名称 *</label>
                <input
                  type="text"
                  value={formState.name}
                  onChange={(e) => setFormState({ ...formState, name: e.target.value })}
                  className="w-full border border-slate-200 rounded-md px-3 py-1.5"
                />
              </div>

              <div>
                <label className="block font-medium text-slate-700 mb-1">扫描范围类型</label>
                <select
                  value={formState.scope_type}
                  onChange={(e) =>
                    setFormState({
                      ...formState,
                      scope_type: e.target.value as 'SINGLE_REPO' | 'VERSION_ALL',
                    })
                  }
                  className="w-full border border-slate-200 rounded-md px-3 py-1.5 bg-white"
                >
                  {permissions.can_execute_any_scan && (
                    <option value="VERSION_ALL">指定版本全部仓库</option>
                  )}
                  <option value="SINGLE_REPO">单个代码仓库分支</option>
                </select>
              </div>

              <div>
                <label className="block font-medium text-slate-700 mb-1">目标版本</label>
                <select
                  value={formState.version_code}
                  onChange={(e) => {
                    const nextVer = e.target.value;
                    const first = matrix.find((r) => r.version_code === nextVer);
                    setFormState({
                      ...formState,
                      version_code: nextVer,
                      repo_branch_id: first?.id || '',
                    });
                  }}
                  className="w-full font-mono border border-slate-200 rounded-md px-3 py-1.5 bg-white"
                >
                  {versions.map((v) => (
                    <option key={v.version_code} value={v.version_code}>
                      {v.version_code}
                    </option>
                  ))}
                </select>
              </div>

              {formState.scope_type === 'SINGLE_REPO' && (
                <div className="col-span-2">
                  <label className="block font-medium text-slate-700 mb-1">
                    目标仓库（严格锁定资产配置分支）
                  </label>
                  <select
                    value={formState.repo_branch_id}
                    onChange={(e) => setFormState({ ...formState, repo_branch_id: e.target.value })}
                    className="w-full font-mono border border-slate-200 rounded-md px-3 py-1.5 bg-white"
                  >
                    {reposInFormVersion
                      .filter((r) => canExecuteRepo(r.id))
                      .map((r) => (
                        <option key={r.id} value={r.id}>
                          {r.repo_name} ({r.branch})
                        </option>
                      ))}
                  </select>
                </div>
              )}

              <div>
                <label className="block font-medium text-slate-700 mb-1">执行频率</label>
                <select
                  value={formState.frequency}
                  onChange={(e) =>
                    setFormState({ ...formState, frequency: e.target.value as ScheduleFrequency })
                  }
                  className="w-full border border-slate-200 rounded-md px-3 py-1.5 bg-white"
                >
                  <option value="DAILY">每天定时</option>
                  <option value="WEEKLY">每周定时</option>
                  <option value="CUSTOM_CRON">自定义 Cron 表达式</option>
                </select>
              </div>

              <div>
                <label className="block font-medium text-slate-700 mb-1">执行时区</label>
                <select
                  value={formState.timezone}
                  onChange={(e) => setFormState({ ...formState, timezone: e.target.value })}
                  className="w-full font-mono border border-slate-200 rounded-md px-3 py-1.5 bg-white"
                >
                  <option value="Asia/Shanghai">Asia/Shanghai (UTC+8)</option>
                  <option value="UTC">UTC</option>
                  <option value="Asia/Tokyo">Asia/Tokyo (UTC+9)</option>
                  <option value="America/Los_Angeles">America/Los_Angeles</option>
                  <option value="Europe/London">Europe/London</option>
                </select>
              </div>

              {formState.frequency === 'CUSTOM_CRON' ? (
                <div className="col-span-2">
                  <label className="block font-medium text-slate-700 mb-1">
                    标准 5 段 Cron 表达式（分 时 日 月 周）
                  </label>
                  <input
                    type="text"
                    value={formState.cron_expression}
                    onChange={(e) =>
                      setFormState({ ...formState, cron_expression: e.target.value })
                    }
                    placeholder="0 1 * * *"
                    className="w-full font-mono border border-slate-200 rounded-md px-3 py-1.5"
                  />
                </div>
              ) : (
                <>
                  <div>
                    <label className="block font-medium text-slate-700 mb-1">执行时间</label>
                    <input
                      type="time"
                      value={formState.run_time}
                      onChange={(e) => setFormState({ ...formState, run_time: e.target.value })}
                      className="w-full font-mono border border-slate-200 rounded-md px-3 py-1.5"
                    />
                  </div>
                  {formState.frequency === 'WEEKLY' && (
                    <div>
                      <label className="block font-medium text-slate-700 mb-1">每周执行日</label>
                      <select
                        value={formState.day_of_week}
                        onChange={(e) =>
                          setFormState({ ...formState, day_of_week: Number(e.target.value) })
                        }
                        className="w-full border border-slate-200 rounded-md px-3 py-1.5 bg-white"
                      >
                        {WEEKDAY_LABELS.map((lbl, idx) => (
                          <option key={lbl} value={idx}>
                            {lbl}
                          </option>
                        ))}
                      </select>
                    </div>
                  )}
                </>
              )}

              <div>
                <label className="block font-medium text-slate-700 mb-1">
                  批次并发限制 (1-3 槽位)
                </label>
                <input
                  type="number"
                  min={1}
                  max={3}
                  value={formState.concurrency_limit}
                  onChange={(e) =>
                    setFormState({ ...formState, concurrency_limit: Number(e.target.value) })
                  }
                  className="w-full font-mono border border-slate-200 rounded-md px-3 py-1.5"
                />
              </div>

              <div>
                <label className="block font-medium text-slate-700 mb-1">
                  单仓库任务超时 (5-240 分钟)
                </label>
                <input
                  type="number"
                  min={5}
                  max={240}
                  value={formState.timeout_minutes}
                  onChange={(e) =>
                    setFormState({ ...formState, timeout_minutes: Number(e.target.value) })
                  }
                  className="w-full font-mono border border-slate-200 rounded-md px-3 py-1.5"
                />
              </div>

              <div>
                <label className="block font-medium text-slate-700 mb-1">任务冲突保护策略</label>
                <select
                  value={formState.overlap_policy}
                  onChange={(e) =>
                    setFormState({ ...formState, overlap_policy: e.target.value as OverlapPolicy })
                  }
                  className="w-full border border-slate-200 rounded-md px-3 py-1.5 bg-white"
                >
                  <option value="SKIP_IF_RUNNING">若正在运行则跳过本次</option>
                  <option value="QUEUE_AFTER_CURRENT">排队等待当前任务完成后执行</option>
                </select>
              </div>

              <div className="grid grid-cols-2 gap-2">
                <div>
                  <label className="block font-medium text-slate-700 mb-1">重试上限 (0-3)</label>
                  <input
                    type="number"
                    min={0}
                    max={3}
                    value={formState.max_retries}
                    onChange={(e) =>
                      setFormState({ ...formState, max_retries: Number(e.target.value) })
                    }
                    className="w-full font-mono border border-slate-200 rounded-md px-3 py-1.5"
                  />
                </div>
                <div>
                  <label className="block font-medium text-slate-700 mb-1">错峰延迟 (秒)</label>
                  <input
                    type="number"
                    min={0}
                    max={300}
                    value={formState.stagger_seconds}
                    onChange={(e) =>
                      setFormState({ ...formState, stagger_seconds: Number(e.target.value) })
                    }
                    className="w-full font-mono border border-slate-200 rounded-md px-3 py-1.5"
                  />
                </div>
              </div>
            </div>

            <div className="flex items-center justify-between pt-2 border-t border-slate-200 text-xs">
              <label className="flex items-center gap-2 text-slate-700">
                <input
                  type="checkbox"
                  checked={formState.enabled}
                  onChange={(e) => setFormState({ ...formState, enabled: e.target.checked })}
                />
                <span>启用该定期扫描计划</span>
              </label>

              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => {
                    setModalOpen(false);
                    setEditingSchedule(null);
                  }}
                  className="px-4 py-2 font-medium border border-slate-200 rounded-md text-slate-700 hover:bg-slate-50"
                >
                  取消
                </button>
                <button
                  type="button"
                  onClick={handleSaveSchedule}
                  className="px-4 py-2 font-medium bg-slate-900 text-white rounded-md hover:bg-slate-800"
                >
                  {editingSchedule ? '保存修改' : '创建计划'}
                </button>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Schedule Execution History Modal */}
      {historySchedule && (
        <div className="fixed inset-0 z-50 bg-slate-900/50 flex items-center justify-center p-4">
          <div className="bg-white border border-slate-200 rounded-lg max-w-4xl w-full max-h-[85vh] flex flex-col shadow-xl overflow-hidden">
            <div className="px-6 py-4 border-b border-slate-200 flex items-center justify-between">
              <div>
                <h3 className="text-base font-semibold text-slate-900">
                  计划执行历史：{historySchedule.name}
                </h3>
                <p className="text-xs text-slate-500 mt-0.5 font-mono">
                  {historySchedule.version_code} · {describeFrequency(historySchedule)} ·{' '}
                  {historySchedule.timezone}
                </p>
              </div>
              <button
                type="button"
                onClick={() => setHistorySchedule(null)}
                className="p-1.5 text-slate-400 hover:text-slate-700"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="flex-1 overflow-y-auto p-6">
              <div className="border border-slate-200 rounded-lg overflow-hidden">
                <table className="w-full text-left border-collapse text-xs">
                  <thead>
                    <tr className="border-b border-slate-200 bg-slate-50 text-[11px] font-semibold text-slate-500">
                      <th className="py-2 px-4">批次 / 任务 ID</th>
                      <th className="py-2 px-3">状态</th>
                      <th className="py-2 px-3">子任务与检出</th>
                      <th className="py-2 px-3">触发时间 / 耗时</th>
                      <th className="py-2 px-4 text-right">详情</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100">
                    {historyLoading && (
                      <tr>
                        <td colSpan={5} className="py-8 text-center text-slate-500">
                          加载历史执行记录...
                        </td>
                      </tr>
                    )}
                    {!historyLoading &&
                      historyPagination.pagedItems.map((t) => (
                        <tr key={t.id}>
                          <td className="py-2 px-4">
                            <div className="font-medium text-slate-900">{t.task_name}</div>
                            <div className="font-mono text-[11px] text-slate-400">{t.id}</div>
                          </td>
                          <td className="py-2 px-3">
                            <ScanTaskStatusLabel status={t.status} />
                          </td>
                          <td className="py-2 px-3 font-mono tabular-nums text-slate-600">
                            {t.is_batch_parent
                              ? `${t.completed_subtasks}/${t.total_subtasks} 成功 · ${t.failed_subtasks} 失败`
                              : '单仓任务'}
                            <div className="text-[11px] text-slate-400">
                              上报 {t.findings_total_reported ?? 0} · 新增 +{t.findings_new_open ?? 0}
                            </div>
                          </td>
                          <td className="py-2 px-3 font-mono text-slate-500 tabular-nums">
                            <div>{formatShortTime(t.created_at)}</div>
                            <div className="text-[11px] text-slate-400">
                              耗时 {formatDurationMs(t.duration_ms)}
                            </div>
                          </td>
                          <td className="py-2 px-4 text-right">
                            <button
                              type="button"
                              onClick={() => {
                                setHistorySchedule(null);
                                onJumpScanTasks(t.id);
                              }}
                              className="text-blue-600 hover:text-blue-800 font-medium"
                            >
                              查看批次/任务详情
                            </button>
                          </td>
                        </tr>
                      ))}
                    {!historyLoading && historyTasks.length === 0 && (
                      <tr>
                        <td colSpan={5} className="py-8 text-center text-slate-400">
                          该计划暂未生成过执行任务。
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
                <PaginationBar
                  total={historyPagination.total}
                  page={historyPagination.page}
                  pageSize={historyPagination.pageSize}
                  onPageChange={historyPagination.setPage}
                  onPageSizeChange={historyPagination.setPageSize}
                />
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
