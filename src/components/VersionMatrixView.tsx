import { ArrowRight, Search } from 'lucide-react';
import { useEffect, useMemo, useState } from 'react';
import { useAuth } from '../lib/auth';
import type { RepoMatrixRow, VersionSummary } from '../shared/types';
import { PaginationBar, usePagination } from './PaginationBar';
import { formatShortTime } from './StatusText';

interface Props {
  versions: VersionSummary[];
  selectedVersion: string;
  onSelectVersion: (v: string) => void;
  matrix: RepoMatrixRow[];
  onInspectRepo: (repoBranchId: string) => void;
  onRunPrecheck: () => void;
  precheckRunning: boolean;
}

export function VersionMatrixView({
  versions,
  selectedVersion,
  onSelectVersion,
  matrix,
  onInspectRepo,
  onRunPrecheck,
  precheckRunning,
}: Props) {
  const { permissions } = useAuth();
  const [search, setSearch] = useState('');
  const [filterMode, setFilterMode] = useState<'all' | 'has_open' | 'auto_dts'>('all');

  const activeSummary = useMemo(() => {
    if (selectedVersion) {
      return versions.find((v) => v.version_code === selectedVersion) || null;
    }
    if (versions.length === 0) return null;
    return versions.reduce<VersionSummary>(
      (acc, cur) => ({
        version_code: '全部版本',
        repo_count: acc.repo_count + cur.repo_count,
        total_findings: acc.total_findings + cur.total_findings,
        open_count: acc.open_count + cur.open_count,
        confirmed_tp_count: acc.confirmed_tp_count + cur.confirmed_tp_count,
        confirmed_fp_count: acc.confirmed_fp_count + cur.confirmed_fp_count,
        inherited_fp_count: acc.inherited_fp_count + cur.inherited_fp_count,
        fixed_count: acc.fixed_count + cur.fixed_count,
        dts_ticket_count: acc.dts_ticket_count + cur.dts_ticket_count,
        dts_open_count: acc.dts_open_count + cur.dts_open_count,
        skipped_unchanged_runs: acc.skipped_unchanged_runs + cur.skipped_unchanged_runs,
        triage_completion_rate: 0,
      }),
      {
        version_code: '全部版本',
        repo_count: 0,
        total_findings: 0,
        open_count: 0,
        confirmed_tp_count: 0,
        confirmed_fp_count: 0,
        inherited_fp_count: 0,
        fixed_count: 0,
        dts_ticket_count: 0,
        dts_open_count: 0,
        skipped_unchanged_runs: 0,
        triage_completion_rate: 0,
      },
    );
  }, [versions, selectedVersion]);

  const computedCompletionRate = useMemo(() => {
    if (!activeSummary || activeSummary.total_findings === 0) return 100;
    const triaged = activeSummary.total_findings - activeSummary.open_count;
    return Math.round((triaged / activeSummary.total_findings) * 100);
  }, [activeSummary]);

  const filteredMatrix = useMemo(() => {
    const q = search.trim().toLowerCase();
    return matrix.filter((row) => {
      if (filterMode === 'has_open' && row.open_count === 0) return false;
      if (filterMode === 'auto_dts' && !row.auto_dts_enabled) return false;
      if (!q) return true;
      return (
        row.repo_name.toLowerCase().includes(q) ||
        row.subsystem.toLowerCase().includes(q) ||
        row.dev_owner.toLowerCase().includes(q) ||
        row.security_owner.toLowerCase().includes(q) ||
        row.branch.toLowerCase().includes(q) ||
        row.dts_project_key.toLowerCase().includes(q)
      );
    });
  }, [matrix, search, filterMode]);

  const pagination = usePagination(filteredMatrix, 15);
  useEffect(() => {
    pagination.resetPage();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [search, filterMode, selectedVersion]);

  return (
    <div className="space-y-6">
      {/* Version Switcher Strip */}
      <section aria-label="版本基线概览">
        <div className="flex flex-wrap items-center justify-between gap-4 mb-3">
          <div>
            <h2 className="text-base font-semibold text-slate-900">版本扫描收敛全景</h2>
            <p className="text-xs text-slate-500 mt-0.5">
              按产品发布版本聚合各仓库分支的 secguard-clang 扫描结果、研发确认进度、误报继承与 DTS 提单状态
            </p>
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => onSelectVersion('')}
              className={`px-3 py-1.5 text-xs font-medium rounded-md border transition-colors whitespace-nowrap shrink-0 ${
                selectedVersion === ''
                  ? 'bg-slate-900 text-white border-slate-900'
                  : 'bg-white text-slate-700 border-slate-200 hover:border-slate-300'
              }`}
            >
              全部版本 ({versions.reduce((s, v) => s + v.repo_count, 0)} 仓分支)
            </button>
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          {versions.map((v) => {
            const isActive = selectedVersion === v.version_code;
            const totalFp = v.confirmed_fp_count + v.inherited_fp_count;
            return (
              <button
                key={v.version_code}
                type="button"
                onClick={() => onSelectVersion(isActive ? '' : v.version_code)}
                className={`text-left p-4 rounded-lg border transition-colors bg-white ${
                  isActive
                    ? 'border-blue-600 ring-1 ring-blue-600'
                    : 'border-slate-200 hover:border-slate-300'
                }`}
              >
                <div className="flex items-baseline justify-between gap-2">
                  <span className="font-mono text-sm font-semibold text-slate-900">
                    {v.version_code}
                  </span>
                  <span className="text-xs text-slate-500 font-mono tabular-nums">
                    {v.repo_count} 个仓库分支
                  </span>
                </div>

                <div className="mt-3 grid grid-cols-4 gap-2 pt-3 border-t border-slate-100">
                  <div>
                    <div className="text-[11px] text-slate-500">总问题</div>
                    <div className="font-mono tabular-nums text-sm font-semibold text-slate-900 mt-0.5">
                      {v.total_findings}
                    </div>
                  </div>
                  <div>
                    <div className="text-[11px] text-slate-500">待确认</div>
                    <div className="font-mono tabular-nums text-sm font-semibold text-amber-700 mt-0.5">
                      {v.open_count}
                    </div>
                  </div>
                  <div>
                    <div className="text-[11px] text-slate-500">误报/继承</div>
                    <div className="font-mono tabular-nums text-sm font-semibold text-emerald-700 mt-0.5">
                      {totalFp}
                    </div>
                  </div>
                  <div>
                    <div className="text-[11px] text-slate-500">DTS 单</div>
                    <div className="font-mono tabular-nums text-sm font-semibold text-blue-700 mt-0.5">
                      {v.dts_ticket_count}
                    </div>
                  </div>
                </div>

                <div className="mt-3 flex items-center justify-between text-[11px] text-slate-500">
                  <span>研判完成率 {v.triage_completion_rate}%</span>
                  <span className="font-mono tabular-nums">
                    预检跳过 {v.skipped_unchanged_runs} 次
                  </span>
                </div>
              </button>
            );
          })}
        </div>
      </section>

      {/* Active Version KPI Bar */}
      {activeSummary && (
        <section
          aria-label="版本关键指标"
          className="bg-white border border-slate-200 rounded-lg p-5"
        >
          <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-6">
            <div>
              <div className="text-xs text-slate-500">当前基线范围</div>
              <div className="text-lg font-semibold text-slate-900 font-mono mt-1 truncate">
                {activeSummary.version_code}
              </div>
              <div className="text-xs text-slate-500 mt-0.5 font-mono tabular-nums">
                {activeSummary.repo_count} 个仓分支目标
              </div>
            </div>

            <div>
              <div className="text-xs text-slate-500">累计检出问题</div>
              <div className="text-2xl font-semibold text-slate-900 font-mono tabular-nums mt-1">
                {activeSummary.total_findings}
              </div>
              <div className="text-xs text-slate-500 mt-0.5">secguard-clang SARIF</div>
            </div>

            <div>
              <div className="text-xs text-slate-500">待研发确认</div>
              <div className="text-2xl font-semibold text-amber-700 font-mono tabular-nums mt-1">
                {activeSummary.open_count}
              </div>
              <div className="text-xs text-slate-500 mt-0.5 font-mono tabular-nums">
                研判收敛 {computedCompletionRate}%
              </div>
            </div>

            <div>
              <div className="text-xs text-slate-500">确认真实漏洞</div>
              <div className="text-2xl font-semibold text-red-700 font-mono tabular-nums mt-1">
                {activeSummary.confirmed_tp_count}
              </div>
              <div className="text-xs text-slate-500 mt-0.5 font-mono tabular-nums">
                已修复 {activeSummary.fixed_count} 条
              </div>
            </div>

            <div>
              <div className="text-xs text-slate-500">误报与自动继承</div>
              <div className="text-2xl font-semibold text-emerald-700 font-mono tabular-nums mt-1">
                {activeSummary.confirmed_fp_count + activeSummary.inherited_fp_count}
              </div>
              <div className="text-xs text-slate-500 mt-0.5 font-mono tabular-nums">
                继承豁免 {activeSummary.inherited_fp_count} 条
              </div>
            </div>

            <div>
              <div className="text-xs text-slate-500">DTS 缺陷问题单</div>
              <div className="text-2xl font-semibold text-blue-700 font-mono tabular-nums mt-1">
                {activeSummary.dts_ticket_count}
              </div>
              <div className="text-xs text-slate-500 mt-0.5 font-mono tabular-nums">
                未闭环 {activeSummary.dts_open_count} 单
              </div>
            </div>
          </div>
        </section>
      )}

      {/* Repository Matrix Table */}
      <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        <div className="p-4 border-b border-slate-200 flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-3">
            <div className="relative">
              <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
              <input
                type="text"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="搜索仓库名、子系统、分支、责任人或 DTS 项目..."
                className="pl-9 pr-3 py-1.5 text-sm border border-slate-200 rounded-md w-72 focus:outline-none focus:border-blue-600"
              />
            </div>

            <div className="flex items-center gap-1 p-1 bg-slate-100 rounded-md">
              <button
                type="button"
                onClick={() => setFilterMode('all')}
                className={`px-2.5 py-1 text-xs font-medium rounded transition-colors whitespace-nowrap ${
                  filterMode === 'all'
                    ? 'bg-white text-slate-900 shadow-xs'
                    : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                全部 ({matrix.length})
              </button>
              <button
                type="button"
                onClick={() => setFilterMode('has_open')}
                className={`px-2.5 py-1 text-xs font-medium rounded transition-colors whitespace-nowrap ${
                  filterMode === 'has_open'
                    ? 'bg-white text-slate-900 shadow-xs'
                    : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                有待确认 ({matrix.filter((r) => r.open_count > 0).length})
              </button>
              <button
                type="button"
                onClick={() => setFilterMode('auto_dts')}
                className={`px-2.5 py-1 text-xs font-medium rounded transition-colors whitespace-nowrap ${
                  filterMode === 'auto_dts'
                    ? 'bg-white text-slate-900 shadow-xs'
                    : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                自动提单 ({matrix.filter((r) => r.auto_dts_enabled).length})
              </button>
            </div>
          </div>

          <button
            type="button"
            onClick={onRunPrecheck}
            disabled={precheckRunning || !permissions.can_execute_any_scan}
            title={
              permissions.can_execute_any_scan
                ? undefined
                : '全版本扫描预检需平台管理员或安全工程师权限'
            }
            className="px-3.5 py-1.5 text-xs font-medium bg-slate-900 text-white rounded-md hover:bg-slate-800 disabled:opacity-50 disabled:cursor-not-allowed transition-colors whitespace-nowrap shrink-0"
          >
            {precheckRunning ? '正在执行预检...' : '执行 Git 变更预检并调度扫描'}
          </button>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-200 bg-slate-50/70 text-[11px] font-semibold text-slate-500">
                <th className="py-2.5 px-4">仓库 / 子系统</th>
                <th className="py-2.5 px-3">版本 / 分支</th>
                <th className="py-2.5 px-3">责任人 / DTS 项目</th>
                <th className="py-2.5 px-3">最新 Commit · 扫描状态</th>
                <th className="py-2.5 px-3 text-right">总检出</th>
                <th className="py-2.5 px-3 text-right">待确认</th>
                <th className="py-2.5 px-3 text-right">真实漏洞</th>
                <th className="py-2.5 px-3 text-right">误报/继承</th>
                <th className="py-2.5 px-3 text-right">已提 DTS</th>
                <th className="py-2.5 px-4 text-right">操作</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 text-sm">
              {pagination.pagedItems.map((row) => (
                <tr key={row.id} className="hover:bg-slate-50/80 transition-colors">
                  <td className="py-2.5 px-4">
                    <div className="font-mono text-xs font-semibold text-slate-900">
                      {row.repo_name}
                    </div>
                    <div className="text-xs text-slate-500 mt-0.5">
                      {row.subsystem}
                      {row.auto_dts_enabled && ' · 自动提单'}
                    </div>
                  </td>
                  <td className="py-2.5 px-3">
                    <div className="font-mono text-xs text-slate-900">{row.version_code}</div>
                    <div className="font-mono text-xs text-slate-500 mt-0.5">{row.branch}</div>
                  </td>
                  <td className="py-2.5 px-3">
                    <div className="text-xs text-slate-800">{row.dev_owner}</div>
                    <div className="text-xs text-slate-500 font-mono mt-0.5">
                      {row.dts_project_key} · {row.security_owner.split(' ')[0]}
                    </div>
                  </td>
                  <td className="py-2.5 px-3">
                    <div className="font-mono text-xs text-slate-700">
                      {row.last_commit_sha.slice(0, 8)}
                      <span className="text-slate-400"> · </span>
                      <span
                        className={
                          row.last_scan_status === 'SKIPPED_UNCHANGED'
                            ? 'text-slate-500'
                            : 'text-emerald-700'
                        }
                      >
                        {row.last_scan_status === 'SKIPPED_UNCHANGED'
                          ? '预检无变更跳过'
                          : row.last_scan_status === 'COMPLETED'
                            ? '已完成入库'
                            : '待首次扫描'}
                      </span>
                    </div>
                    <div className="text-[11px] text-slate-400 font-mono mt-0.5">
                      {formatShortTime(row.last_scan_at)}
                    </div>
                  </td>
                  <td className="py-2.5 px-3 text-right font-mono tabular-nums text-xs font-medium text-slate-900">
                    {row.total_findings}
                  </td>
                  <td className="py-2.5 px-3 text-right font-mono tabular-nums text-xs font-semibold">
                    <span className={row.open_count > 0 ? 'text-amber-700' : 'text-slate-400'}>
                      {row.open_count}
                    </span>
                  </td>
                  <td className="py-2.5 px-3 text-right font-mono tabular-nums text-xs font-semibold">
                    <span
                      className={row.confirmed_tp_count > 0 ? 'text-red-700' : 'text-slate-400'}
                    >
                      {row.confirmed_tp_count}
                    </span>
                  </td>
                  <td className="py-2.5 px-3 text-right font-mono tabular-nums text-xs">
                    <span className="text-emerald-700 font-medium">
                      {row.confirmed_fp_count + row.inherited_fp_count}
                    </span>
                    <span className="text-slate-400 text-[11px]">
                      {' '}
                      ({row.inherited_fp_count}继承)
                    </span>
                  </td>
                  <td className="py-2.5 px-3 text-right font-mono tabular-nums text-xs font-semibold">
                    <span className={row.dts_ticket_count > 0 ? 'text-blue-700' : 'text-slate-400'}>
                      {row.dts_ticket_count}
                    </span>
                  </td>
                  <td className="py-2.5 px-4 text-right">
                    <button
                      type="button"
                      onClick={() => onInspectRepo(row.id)}
                      className="inline-flex items-center gap-1 text-xs font-medium text-blue-600 hover:text-blue-800 whitespace-nowrap"
                    >
                      <span>研判</span>
                      <ArrowRight className="w-3.5 h-3.5" />
                    </button>
                  </td>
                </tr>
              ))}
              {filteredMatrix.length === 0 && (
                <tr>
                  <td colSpan={10} className="py-12 text-center text-sm text-slate-500">
                    当前筛选条件下没有匹配的仓库分支记录。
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
