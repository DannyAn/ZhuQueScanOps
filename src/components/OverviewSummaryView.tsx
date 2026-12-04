import { AlertTriangle, ArrowRight, CalendarClock } from 'lucide-react';
import { useEffect, useMemo } from 'react';
import type { SecondaryNavId } from '../lib/navigation';
import type {
  OvernightScanDigest,
  RepoMatrixRow,
  RuleAnalyticsRow,
  ScanRun,
  VersionSummary,
} from '../shared/types';
import { PaginationBar, usePagination } from './PaginationBar';
import { formatDurationMs, formatShortTime, ScanTaskStatusLabel } from './StatusText';

interface Props {
  versions: VersionSummary[];
  selectedVersion: string;
  onSelectVersion: (v: string) => void;
  matrix: RepoMatrixRow[];
  rules: RuleAnalyticsRow[];
  recentScans: ScanRun[];
  fpLedgerCount: number;
  digest: OvernightScanDigest | null;
  onNavigate: (secondary: SecondaryNavId, repoBranchId?: string) => void;
  onInspectBatch: (batchId: string) => void;
}

export function OverviewSummaryView({
  versions,
  selectedVersion,
  onSelectVersion,
  matrix,
  rules,
  recentScans,
  fpLedgerCount,
  digest,
  onNavigate,
  onInspectBatch,
}: Props) {
  const totals = useMemo(() => {
    return versions.reduce(
      (acc, v) => ({
        repos: acc.repos + v.repo_count,
        findings: acc.findings + v.total_findings,
        open: acc.open + v.open_count,
        tp: acc.tp + v.confirmed_tp_count,
        fp: acc.fp + v.confirmed_fp_count + v.inherited_fp_count,
        inherited: acc.inherited + v.inherited_fp_count,
        dts: acc.dts + v.dts_ticket_count,
        dtsOpen: acc.dtsOpen + v.dts_open_count,
        skipped: acc.skipped + v.skipped_unchanged_runs,
      }),
      { repos: 0, findings: 0, open: 0, tp: 0, fp: 0, inherited: 0, dts: 0, dtsOpen: 0, skipped: 0 },
    );
  }, [versions]);

  const priorityRepos = useMemo(() => {
    return [...matrix]
      .filter((r) => r.open_count > 0)
      .sort((a, b) => b.critical_open_count - a.critical_open_count || b.open_count - a.open_count);
  }, [matrix]);

  const priorityPag = usePagination(priorityRepos, 6);
  useEffect(() => {
    priorityPag.resetPage();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [selectedVersion]);

  const topFpRules = useMemo(() => {
    return [...rules].sort((a, b) => b.fp_rate - a.fp_rate).slice(0, 5);
  }, [rules]);

  const allFailedInDigest = useMemo(() => {
    if (!digest) return [];
    return digest.batches.flatMap((b) =>
      b.failed_repos.map((fr) => ({
        ...fr,
        batch_id: b.batch_id,
        version_code: b.version_code,
      })),
    );
  }, [digest]);

  const allAttentionInDigest = useMemo(() => {
    if (!digest) return [];
    return digest.batches
      .flatMap((b) =>
        b.attention_repos.map((ar) => ({
          ...ar,
          batch_id: b.batch_id,
          version_code: b.version_code,
        })),
      )
      .sort(
        (a, b) =>
          b.new_open_count - a.new_open_count ||
          (b.delta_vs_previous ?? 0) - (a.delta_vs_previous ?? 0) ||
          b.total_reported - a.total_reported,
      );
  }, [digest]);

  return (
    <div className="space-y-6">
      {/* Executive Governance KPI Strip */}
      <section className="bg-white border border-slate-200 rounded-lg p-5">
        <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-6">
          <div>
            <div className="text-xs text-slate-500">纳入治理分支目标</div>
            <div className="text-2xl font-semibold text-slate-900 font-mono tabular-nums mt-1">
              {totals.repos}
            </div>
            <div className="text-xs text-slate-500 mt-0.5 font-mono tabular-nums">
              覆盖 {versions.length} 个产品版本
            </div>
          </div>

          <div>
            <div className="text-xs text-slate-500">累计检出问题</div>
            <div className="text-2xl font-semibold text-slate-900 font-mono tabular-nums mt-1">
              {totals.findings}
            </div>
            <div className="text-xs text-slate-500 mt-0.5">secguard-clang SARIF</div>
          </div>

          <div>
            <div className="text-xs text-slate-500">待研发研判</div>
            <div className="text-2xl font-semibold text-amber-700 font-mono tabular-nums mt-1">
              {totals.open}
            </div>
            <button
              type="button"
              onClick={() => onNavigate('triage')}
              className="text-xs text-blue-600 hover:text-blue-800 mt-0.5 font-medium"
            >
              前往问题研判
            </button>
          </div>

          <div>
            <div className="text-xs text-slate-500">确认真实漏洞</div>
            <div className="text-2xl font-semibold text-red-700 font-mono tabular-nums mt-1">
              {totals.tp}
            </div>
            <div className="text-xs text-slate-500 mt-0.5 font-mono tabular-nums">
              已提 DTS {totals.dts} 单
            </div>
          </div>

          <div>
            <div className="text-xs text-slate-500">误报继承豁免</div>
            <div className="text-2xl font-semibold text-emerald-700 font-mono tabular-nums mt-1">
              {totals.inherited}
            </div>
            <div className="text-xs text-slate-500 mt-0.5 font-mono tabular-nums">
              指纹台账 {fpLedgerCount} 条
            </div>
          </div>

          <div>
            <div className="text-xs text-slate-500">预检无变更跳过</div>
            <div className="text-2xl font-semibold text-slate-900 font-mono tabular-nums mt-1">
              {totals.skipped}
            </div>
            <button
              type="button"
              onClick={() => onNavigate('sarif')}
              className="text-xs text-blue-600 hover:text-blue-800 mt-0.5 font-medium"
            >
              调度 Git 预检
            </button>
          </div>
        </div>
      </section>

      {/* Next-Morning Automated Scan Digest (自动扫描日报) */}
      <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-200 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2.5">
            <CalendarClock className="w-4 h-4 text-[#C9372C] shrink-0" />
            <div>
              <h2 className="text-sm font-semibold text-slate-900">自动扫描日报</h2>
              <p className="text-xs text-slate-500">
                {digest?.window_label || '最近一轮定时自动扫描汇总'} · 对比历史基线精确区分累计检出与本轮新增未确认
              </p>
            </div>
          </div>

          <div className="flex items-center gap-4 text-xs">
            <button
              type="button"
              onClick={() => onNavigate('scan-schedules')}
              className="text-slate-600 hover:text-slate-900 font-medium"
            >
              管理扫描计划
            </button>
            <button
              type="button"
              onClick={() => onNavigate('scan-tasks')}
              className="inline-flex items-center gap-1 text-blue-600 hover:text-blue-800 font-medium"
            >
              <span>查看全部批次与任务</span>
              <ArrowRight className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>

        {digest && digest.batches.length > 0 ? (
          <div className="p-5 space-y-5">
            {/* Digest Metrics Row */}
            <div className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-7 gap-4 pb-4 border-b border-slate-100 text-xs">
              <div>
                <div className="text-slate-500">扫描覆盖版本</div>
                <div className="font-mono font-semibold text-slate-900 mt-1 truncate">
                  {digest.versions_scanned.join(', ') || '-'}
                </div>
              </div>
              <div>
                <div className="text-slate-500">纳入调度仓库</div>
                <div className="text-lg font-semibold font-mono tabular-nums text-slate-900 mt-0.5">
                  {digest.total_repos}
                </div>
              </div>
              <div>
                <div className="text-slate-500">成功仓库</div>
                <div className="text-lg font-semibold font-mono tabular-nums text-emerald-700 mt-0.5">
                  {digest.succeeded_repos}
                </div>
              </div>
              <div>
                <div className="text-slate-500">失败 / 异常仓库</div>
                <div
                  className={`text-lg font-semibold font-mono tabular-nums mt-0.5 ${
                    digest.failed_repos > 0 ? 'text-red-700' : 'text-slate-700'
                  }`}
                >
                  {digest.failed_repos}
                </div>
              </div>
              <div>
                <div className="text-slate-500">本轮共检出问题</div>
                <div className="text-lg font-semibold font-mono tabular-nums text-slate-900 mt-0.5">
                  {digest.total_reported_findings}
                </div>
              </div>
              <div>
                <div className="text-slate-500">基线对比新增未确认</div>
                <div className="text-lg font-semibold font-mono tabular-nums text-[#C9372C] mt-0.5">
                  +{digest.new_open_findings}
                </div>
              </div>
              <div>
                <div className="text-slate-500">继承豁免 / 已收敛</div>
                <div className="text-lg font-semibold font-mono tabular-nums text-slate-800 mt-0.5">
                  {digest.inherited_fp_findings} / {digest.fixed_findings}
                </div>
              </div>
            </div>

            {/* Latest Scheduled Batch Summaries */}
            <div className="space-y-2.5">
              {digest.batches.map((b) => {
                const delta = b.delta_reported_vs_previous;
                const deltaSign =
                  delta === null ? '首轮基线' : delta > 0 ? `+${delta}` : `${delta}`;
                return (
                  <div
                    key={b.batch_id}
                    className="border border-slate-200 rounded-md px-4 py-3 flex flex-wrap items-center justify-between gap-4 text-xs"
                  >
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-2.5">
                        <button
                          type="button"
                          onClick={() => onInspectBatch(b.batch_id)}
                          className="font-semibold text-slate-900 hover:text-blue-700"
                        >
                          {b.batch_name}
                        </button>
                        <ScanTaskStatusLabel status={b.status} />
                        <span className="font-mono text-slate-500">{b.version_code}</span>
                      </div>
                      <div className="text-[11px] text-slate-500 font-mono tabular-nums mt-1">
                        批次 {b.batch_id} · 完成于{' '}
                        {b.completed_at ? formatShortTime(b.completed_at) : '执行中'} · 耗时{' '}
                        {formatDurationMs(b.duration_ms)}
                        {b.previous_batch_id ? ` · 对比上轮批次 ${b.previous_batch_id}` : ''}
                      </div>
                    </div>

                    <div className="flex flex-wrap items-center gap-5 font-mono tabular-nums shrink-0">
                      <div className="text-right">
                        <div className="text-[11px] text-slate-500">仓库完成 / 失败</div>
                        <div className="font-semibold text-slate-900">
                          {b.succeeded_count}/{b.total_repos}
                          {b.failed_count > 0 && (
                            <span className="text-red-700 ml-1.5">({b.failed_count} 失败)</span>
                          )}
                        </div>
                      </div>
                      <div className="text-right">
                        <div className="text-[11px] text-slate-500">共检出 · 新增 · 较上轮</div>
                        <div className="font-semibold text-slate-900">
                          {b.total_reported_findings} ·{' '}
                          <span className="text-[#C9372C]">+{b.new_open_findings}</span> ·{' '}
                          <span
                            className={
                              delta !== null && delta > 0
                                ? 'text-amber-700'
                                : delta !== null && delta < 0
                                  ? 'text-emerald-700'
                                  : 'text-slate-500'
                            }
                          >
                            {deltaSign}
                          </span>
                        </div>
                      </div>
                      <button
                        type="button"
                        onClick={() => onInspectBatch(b.batch_id)}
                        className="text-blue-600 hover:text-blue-800 font-medium font-sans whitespace-nowrap"
                      >
                        查看批次明细
                      </button>
                    </div>
                  </div>
                );
              })}
            </div>

            {/* Two-column Morning Triage Focus: Attention Repos vs Failed Repos */}
            <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
              <div className="lg:col-span-7 border border-slate-200 rounded-md overflow-hidden">
                <div className="px-4 py-2.5 bg-slate-50/70 border-b border-slate-200 flex items-center justify-between text-xs">
                  <span className="font-semibold text-slate-900">
                    需重点关注仓库（基线对比新增与检出变化）
                  </span>
                  <button
                    type="button"
                    onClick={() => onNavigate('results')}
                    className="text-blue-600 hover:text-blue-800 font-medium"
                  >
                    全部扫描结果
                  </button>
                </div>
                <div className="divide-y divide-slate-100">
                  {allAttentionInDigest.slice(0, 6).map((repo) => (
                    <div
                      key={repo.task_id}
                      className="px-4 py-2.5 flex items-center justify-between gap-3 text-xs hover:bg-slate-50/70"
                    >
                      <div className="min-w-0">
                        <div className="font-mono font-semibold text-slate-900 truncate">
                          {repo.repo_name}
                          <span className="text-slate-400 font-normal">
                            {' '}
                            · {repo.version_code} ({repo.target_branch})
                          </span>
                        </div>
                        <div className="font-mono text-[11px] text-slate-500 tabular-nums mt-0.5">
                          总上报 {repo.total_reported}（上次 {repo.previous_reported ?? '-'}，变化{' '}
                          {repo.delta_vs_previous === null
                            ? '基线'
                            : repo.delta_vs_previous >= 0
                              ? `+${repo.delta_vs_previous}`
                              : repo.delta_vs_previous}
                          ）· 继承误报 {repo.inherited_fp_count} · 收敛 {repo.fixed_count}
                        </div>
                      </div>
                      <div className="flex items-center gap-3 shrink-0 font-mono tabular-nums">
                        <span
                          className={`font-semibold ${
                            repo.new_open_count > 0 ? 'text-[#C9372C]' : 'text-slate-500'
                          }`}
                        >
                          新增 +{repo.new_open_count}
                        </span>
                        {repo.repo_branch_id && (
                          <button
                            type="button"
                            onClick={() => onNavigate('triage', repo.repo_branch_id || undefined)}
                            className="font-sans text-blue-600 hover:text-blue-800 font-medium whitespace-nowrap"
                          >
                            去研判
                          </button>
                        )}
                      </div>
                    </div>
                  ))}
                  {allAttentionInDigest.length === 0 && (
                    <div className="py-8 text-center text-xs text-slate-400">
                      本轮暂无已完成扫描的仓库记录。
                    </div>
                  )}
                </div>
              </div>

              <div className="lg:col-span-5 border border-slate-200 rounded-md overflow-hidden">
                <div className="px-4 py-2.5 bg-slate-50/70 border-b border-slate-200 flex items-center justify-between text-xs">
                  <span className="font-semibold text-slate-900 flex items-center gap-1.5">
                    <AlertTriangle className="w-3.5 h-3.5 text-amber-600" />
                    <span>夜间扫描失败 / 超时仓库 ({allFailedInDigest.length})</span>
                  </span>
                  <button
                    type="button"
                    onClick={() => onNavigate('scan-tasks')}
                    className="text-blue-600 hover:text-blue-800 font-medium"
                  >
                    进入调度队列重试
                  </button>
                </div>
                <div className="divide-y divide-slate-100">
                  {allFailedInDigest.map((fr) => (
                    <div key={fr.task_id} className="px-4 py-2.5 text-xs space-y-1">
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-mono font-semibold text-slate-900">
                          {fr.repo_name} ({fr.target_branch})
                        </span>
                        <button
                          type="button"
                          onClick={() => onInspectBatch(fr.batch_id)}
                          className="text-blue-600 hover:text-blue-800 font-medium shrink-0"
                        >
                          排查批次
                        </button>
                      </div>
                      <div className="text-red-700 text-[11px]">
                        {fr.error_message || '外部 Worker 执行失败'}
                      </div>
                      <div className="font-mono text-[11px] text-slate-400 tabular-nums">
                        {fr.version_code} · 已自动/手工重试 {fr.retry_count}/{fr.max_retries}
                      </div>
                    </div>
                  ))}
                  {allFailedInDigest.length === 0 && (
                    <div className="py-10 text-center text-xs text-slate-500">
                      本轮自动扫描全部成功，无失败或超时仓库。
                    </div>
                  )}
                </div>
              </div>
            </div>
          </div>
        ) : (
          <div className="py-10 text-center text-xs text-slate-500">
            当前筛选范围内暂无定时自动扫描批次记录，可前往「扫描治理 → 扫描计划」配置每日自动巡检。
          </div>
        )}
      </section>

      {/* Version Convergence Summary */}
      <section className="space-y-3">
        <div className="flex items-center justify-between">
          <h2 className="text-sm font-semibold text-slate-900">各发布版本安全收敛状态</h2>
          <button
            type="button"
            onClick={() => onNavigate('versions')}
            className="inline-flex items-center gap-1 text-xs font-medium text-blue-600 hover:text-blue-800"
          >
            <span>进入完整版本治理矩阵</span>
            <ArrowRight className="w-3.5 h-3.5" />
          </button>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          {versions.map((v) => {
            const isSelected = selectedVersion === v.version_code;
            return (
              <div
                key={v.version_code}
                className={`bg-white border rounded-lg p-4 transition-colors ${
                  isSelected ? 'border-blue-600' : 'border-slate-200'
                }`}
              >
                <div className="flex items-center justify-between">
                  <button
                    type="button"
                    onClick={() => {
                      onSelectVersion(v.version_code);
                      onNavigate('versions');
                    }}
                    className="font-mono text-sm font-semibold text-slate-900 hover:text-blue-700"
                  >
                    {v.version_code}
                  </button>
                  <span className="text-xs text-slate-500 font-mono tabular-nums">
                    {v.repo_count} 仓库分支
                  </span>
                </div>

                <div className="mt-3 grid grid-cols-4 gap-2 pt-3 border-t border-slate-100 text-xs">
                  <div>
                    <div className="text-slate-500">检出</div>
                    <div className="font-mono tabular-nums font-semibold text-slate-900 mt-0.5">
                      {v.total_findings}
                    </div>
                  </div>
                  <div>
                    <div className="text-slate-500">待确认</div>
                    <div className="font-mono tabular-nums font-semibold text-amber-700 mt-0.5">
                      {v.open_count}
                    </div>
                  </div>
                  <div>
                    <div className="text-slate-500">误报/继承</div>
                    <div className="font-mono tabular-nums font-semibold text-emerald-700 mt-0.5">
                      {v.confirmed_fp_count + v.inherited_fp_count}
                    </div>
                  </div>
                  <div>
                    <div className="text-slate-500">DTS</div>
                    <div className="font-mono tabular-nums font-semibold text-blue-700 mt-0.5">
                      {v.dts_ticket_count}
                    </div>
                  </div>
                </div>

                <div className="mt-3 flex items-center justify-between text-[11px] text-slate-500">
                  <span>研判完成率 {v.triage_completion_rate}%</span>
                  <button
                    type="button"
                    onClick={() => {
                      onSelectVersion(v.version_code);
                      onNavigate('versions');
                    }}
                    className="text-blue-600 hover:text-blue-800 font-medium"
                  >
                    查看该版本
                  </button>
                </div>
              </div>
            );
          })}
        </div>
      </section>

      {/* Two-column Actionable Priority Queue & Recent Scans */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-stretch">
        <section className="lg:col-span-7 bg-white border border-slate-200 rounded-lg overflow-hidden flex flex-col">
          <div className="px-4 py-3 border-b border-slate-200 flex items-center justify-between">
            <h3 className="text-sm font-semibold text-slate-900">
              待优先研判仓库队列 ({selectedVersion || '全部版本'})
            </h3>
            <button
              type="button"
              onClick={() => onNavigate('triage')}
              className="text-xs font-medium text-blue-600 hover:text-blue-800"
            >
              全部问题研判
            </button>
          </div>
          <div className="divide-y divide-slate-100 flex-1">
            {priorityPag.pagedItems.map((row) => (
              <div
                key={row.id}
                className="px-4 py-2.5 flex items-center justify-between gap-3 hover:bg-slate-50/80 text-xs"
              >
                <div className="min-w-0">
                  <div className="font-mono font-semibold text-slate-900 truncate">
                    {row.repo_name}
                    <span className="text-slate-400 font-normal"> · {row.version_code}</span>
                  </div>
                  <div className="text-slate-500 mt-0.5">
                    {row.dev_owner} · {row.dts_project_key}
                  </div>
                </div>
                <div className="flex items-center gap-4 shrink-0">
                  <div className="text-right font-mono tabular-nums">
                    <span className="text-amber-700 font-semibold">{row.open_count} 待确认</span>
                    {row.critical_open_count > 0 && (
                      <span className="text-red-700 ml-2">({row.critical_open_count} 高/严重)</span>
                    )}
                  </div>
                  <button
                    type="button"
                    onClick={() => onNavigate('triage', row.id)}
                    className="text-blue-600 hover:text-blue-800 font-medium whitespace-nowrap"
                  >
                    研判
                  </button>
                </div>
              </div>
            ))}
            {priorityRepos.length === 0 && (
              <div className="py-12 text-center text-xs text-slate-500">
                当前版本所有仓库问题均已完成研判。
              </div>
            )}
          </div>
          <PaginationBar
            total={priorityPag.total}
            page={priorityPag.page}
            pageSize={priorityPag.pageSize}
            onPageChange={priorityPag.setPage}
            onPageSizeChange={priorityPag.setPageSize}
            pageSizeOptions={[6, 12, 20, 50]}
          />
        </section>

        <section className="lg:col-span-5 bg-white border border-slate-200 rounded-lg overflow-hidden flex flex-col">
          <div className="px-4 py-3 border-b border-slate-200 flex items-center justify-between">
            <h3 className="text-sm font-semibold text-slate-900">Skill 误报率与近期扫描</h3>
            <button
              type="button"
              onClick={() => onNavigate('effectiveness')}
              className="text-xs font-medium text-blue-600 hover:text-blue-800"
            >
              Skills 治理
            </button>
          </div>

          <div className="p-4 space-y-3 border-b border-slate-100">
            {topFpRules.map((rule) => (
              <div key={rule.skill_id || rule.rule_id} className="text-xs">
                <div className="flex items-center justify-between">
                  <span className="font-mono font-medium text-slate-800">
                    {rule.skill_id || rule.rule_id}
                  </span>
                  <span className="font-mono tabular-nums text-slate-600">
                    误报率 {rule.fp_rate}%
                    {rule.top_fp_category ? ` · ${rule.top_fp_category}` : ''}
                  </span>
                </div>
                <div className="h-1.5 bg-slate-100 rounded-full overflow-hidden mt-1">
                  <div
                    className="h-full bg-slate-800 rounded-full"
                    style={{ width: `${rule.fp_rate}%` }}
                  />
                </div>
              </div>
            ))}
          </div>

          <div className="divide-y divide-slate-100">
            {recentScans.slice(0, 4).map((scan) => (
              <div key={scan.id} className="px-4 py-2.5 text-xs flex items-center justify-between gap-2">
                <div className="min-w-0">
                  <div className="font-mono font-medium text-slate-800 truncate">
                    {scan.repo_name} · {scan.trigger_mode}
                  </div>
                  <div className="text-slate-500 truncate mt-0.5">{scan.summary_note}</div>
                </div>
                <span className="font-mono text-[11px] text-slate-400 shrink-0">
                  {formatShortTime(scan.created_at)}
                </span>
              </div>
            ))}
          </div>
        </section>
      </div>
    </div>
  );
}
