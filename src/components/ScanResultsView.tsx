import { ArrowRight, Search } from 'lucide-react';
import { useEffect, useMemo, useState } from 'react';
import type { RepoMatrixRow, ScanRun } from '../shared/types';
import { PaginationBar, usePagination } from './PaginationBar';
import { formatShortTime } from './StatusText';

interface Props {
  selectedVersion: string;
  recentScans: ScanRun[];
  matrix: RepoMatrixRow[];
  onInspectRepo: (repoBranchId: string) => void;
  onGoSarif: () => void;
}

export function ScanResultsView({
  selectedVersion,
  recentScans,
  matrix,
  onInspectRepo,
  onGoSarif,
}: Props) {
  const [statusFilter, setStatusFilter] = useState<'ALL' | 'COMPLETED' | 'SKIPPED_UNCHANGED'>('ALL');
  const [triggerFilter, setTriggerFilter] = useState<string>('');
  const [search, setSearch] = useState('');

  const filteredScans = useMemo(() => {
    const q = search.trim().toLowerCase();
    return recentScans.filter((s) => {
      if (statusFilter !== 'ALL' && s.status !== statusFilter) return false;
      if (triggerFilter && s.trigger_mode !== triggerFilter) return false;
      if (!q) return true;
      return (
        s.repo_name.toLowerCase().includes(q) ||
        s.branch.toLowerCase().includes(q) ||
        s.commit_sha.toLowerCase().includes(q) ||
        s.summary_note.toLowerCase().includes(q)
      );
    });
  }, [recentScans, statusFilter, triggerFilter, search]);

  const pagination = usePagination(filteredScans, 15);
  useEffect(() => {
    pagination.resetPage();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [selectedVersion, statusFilter, triggerFilter, search]);

  const stats = useMemo(() => {
    const completed = recentScans.filter((s) => s.status === 'COMPLETED');
    const skipped = recentScans.filter((s) => s.status === 'SKIPPED_UNCHANGED');
    const inherited = completed.reduce((acc, s) => acc + s.inherited_fp_count, 0);
    const newOpen = completed.reduce((acc, s) => acc + s.new_open_count, 0);
    return {
      total: recentScans.length,
      completed: completed.length,
      skipped: skipped.length,
      inherited,
      newOpen,
    };
  }, [recentScans]);

  const repoById = useMemo(() => new Map(matrix.map((r) => [r.id, r])), [matrix]);

  return (
    <div className="space-y-5">
      <div className="bg-white border border-slate-200 rounded-lg p-4 grid grid-cols-2 sm:grid-cols-5 gap-4">
        <div>
          <div className="text-xs text-slate-500">当前范围流水总数</div>
          <div className="text-xl font-semibold font-mono tabular-nums text-slate-900 mt-1">
            {stats.total}
          </div>
        </div>
        <div>
          <div className="text-xs text-slate-500">完成 SARIF 入库</div>
          <div className="text-xl font-semibold font-mono tabular-nums text-emerald-700 mt-1">
            {stats.completed}
          </div>
        </div>
        <div>
          <div className="text-xs text-slate-500">预检无变更跳过</div>
          <div className="text-xl font-semibold font-mono tabular-nums text-slate-700 mt-1">
            {stats.skipped}
          </div>
        </div>
        <div>
          <div className="text-xs text-slate-500">自动继承误报</div>
          <div className="text-xl font-semibold font-mono tabular-nums text-emerald-700 mt-1">
            {stats.inherited}
          </div>
        </div>
        <div>
          <div className="text-xs text-slate-500">新增待研判问题</div>
          <div className="text-xl font-semibold font-mono tabular-nums text-amber-700 mt-1">
            {stats.newOpen}
          </div>
        </div>
      </div>

      <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        <div className="p-4 border-b border-slate-200 flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-2.5">
            <div className="flex items-center gap-1 p-1 bg-slate-100 rounded-md">
              {[
                { id: 'ALL' as const, label: '全部流水' },
                { id: 'COMPLETED' as const, label: '已完成扫描' },
                { id: 'SKIPPED_UNCHANGED' as const, label: '预检跳过' },
              ].map((t) => (
                <button
                  key={t.id}
                  type="button"
                  onClick={() => setStatusFilter(t.id)}
                  className={`px-2.5 py-1 text-xs font-medium rounded transition-colors whitespace-nowrap ${
                    statusFilter === t.id
                      ? 'bg-white text-slate-900 shadow-xs'
                      : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  {t.label}
                </button>
              ))}
            </div>

            <select
              value={triggerFilter}
              onChange={(e) => setTriggerFilter(e.target.value)}
              className="text-xs border border-slate-200 rounded-md px-2.5 py-1.5 bg-white text-slate-700"
            >
              <option value="">全部触发方式</option>
              <option value="SCHEDULED_WORKER">定时 Worker (SCHEDULED_WORKER)</option>
              <option value="CI_PUSH">CI 流水线推送 (CI_PUSH)</option>
              <option value="MANUAL_UPLOAD">手动上传 (MANUAL_UPLOAD)</option>
              <option value="PRECHECK_SKIP">Git 预检跳过 (PRECHECK_SKIP)</option>
            </select>
          </div>

          <div className="flex items-center gap-2">
            <div className="relative">
              <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="搜索仓库、Commit 或摘要..."
                className="pl-8 pr-3 py-1.5 text-xs border border-slate-200 rounded-md w-56 focus:outline-none focus:border-blue-600"
              />
            </div>
            <button
              type="button"
              onClick={onGoSarif}
              className="px-3 py-1.5 text-xs font-medium bg-slate-900 text-white rounded-md hover:bg-slate-800 whitespace-nowrap"
            >
              SARIF 接入 / 预检
            </button>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-200 bg-slate-50/70 text-[11px] font-semibold text-slate-500">
                <th className="py-2.5 px-4">执行时间</th>
                <th className="py-2.5 px-3">仓库 / 分支 ({selectedVersion || '全版本'})</th>
                <th className="py-2.5 px-3">触发方式 / Commit</th>
                <th className="py-2.5 px-3 text-right">上报</th>
                <th className="py-2.5 px-3 text-right">新增待判</th>
                <th className="py-2.5 px-3 text-right">继承误报</th>
                <th className="py-2.5 px-3 text-right">自动关闭</th>
                <th className="py-2.5 px-3">执行说明</th>
                <th className="py-2.5 px-4 text-right">操作</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 text-xs">
              {pagination.pagedItems.map((run) => {
                const exists = repoById.has(run.repo_branch_id);
                return (
                  <tr key={run.id} className="hover:bg-slate-50/80">
                    <td className="py-2.5 px-4 font-mono text-slate-500 whitespace-nowrap">
                      {formatShortTime(run.created_at)}
                    </td>
                    <td className="py-2.5 px-3 whitespace-nowrap">
                      <div className="font-mono font-semibold text-slate-900">{run.repo_name}</div>
                      <div className="font-mono text-[11px] text-slate-500">
                        {run.version_code} · {run.branch}
                      </div>
                    </td>
                    <td className="py-2.5 px-3 font-mono whitespace-nowrap">
                      <div
                        className={
                          run.status === 'SKIPPED_UNCHANGED'
                            ? 'text-slate-500'
                            : run.trigger_mode === 'CI_PUSH'
                              ? 'text-blue-700'
                              : 'text-emerald-700'
                        }
                      >
                        {run.trigger_mode}
                      </div>
                      <div className="text-[11px] text-slate-400">
                        {run.commit_sha.slice(0, 8)} · {(run.duration_ms / 1000).toFixed(2)}s
                      </div>
                    </td>
                    <td className="py-2.5 px-3 text-right font-mono tabular-nums text-slate-800">
                      {run.total_reported}
                    </td>
                    <td className="py-2.5 px-3 text-right font-mono tabular-nums text-amber-700 font-medium">
                      {run.new_open_count}
                    </td>
                    <td className="py-2.5 px-3 text-right font-mono tabular-nums text-emerald-700 font-medium">
                      {run.inherited_fp_count}
                    </td>
                    <td className="py-2.5 px-3 text-right font-mono tabular-nums text-slate-600">
                      {run.fixed_count}
                    </td>
                    <td className="py-2.5 px-3 text-slate-600 max-w-xs truncate">
                      {run.summary_note}
                    </td>
                    <td className="py-2.5 px-4 text-right whitespace-nowrap">
                      {exists && (
                        <button
                          type="button"
                          onClick={() => onInspectRepo(run.repo_branch_id)}
                          className="inline-flex items-center gap-1 text-xs font-medium text-blue-600 hover:text-blue-800"
                        >
                          <span>研判</span>
                          <ArrowRight className="w-3.5 h-3.5" />
                        </button>
                      )}
                    </td>
                  </tr>
                );
              })}
              {filteredScans.length === 0 && (
                <tr>
                  <td colSpan={9} className="py-12 text-center text-sm text-slate-500">
                    当前筛选条件下没有扫描流水记录。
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
    </div>
  );
}
