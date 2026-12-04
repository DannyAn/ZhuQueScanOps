import { ArrowRight } from 'lucide-react';
import { useEffect, useMemo, useState } from 'react';
import { api, type EnrichedFinding } from '../lib/api';
import { useAuth } from '../lib/auth';
import type { DtsTicket, DtsTicketStatus } from '../shared/types';
import { PaginationBar, usePagination } from './PaginationBar';
import { DtsStatusLabel, SeverityLabel, formatShortTime } from './StatusText';

interface Props {
  selectedVersion: string;
  onDataChanged: () => void;
  onNotify: (msg: string, isError?: boolean) => void;
  onJumpTriage: (repoBranchId: string) => void;
}

export function DefectClosureView({
  selectedVersion,
  onDataChanged,
  onNotify,
  onJumpTriage,
}: Props) {
  const { canExecuteRepo } = useAuth();
  const [tpFindings, setTpFindings] = useState<EnrichedFinding[]>([]);
  const [fixedFindings, setFixedFindings] = useState<EnrichedFinding[]>([]);
  const [tickets, setTickets] = useState<DtsTicket[]>([]);
  const [loading, setLoading] = useState(true);

  const loadClosure = async () => {
    setLoading(true);
    try {
      const [tpRes, fixedRes, dtsRes] = await Promise.all([
        api.getFindings({
          version: selectedVersion || undefined,
          status: 'CONFIRMED_TP',
          limit: 1000,
        }),
        api.getFindings({
          version: selectedVersion || undefined,
          status: 'FIXED',
          limit: 1000,
        }),
        api.getDtsTickets(selectedVersion || undefined),
      ]);
      setTpFindings(tpRes.findings);
      setFixedFindings(fixedRes.findings);
      setTickets(dtsRes.tickets);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : '加载缺陷闭环数据失败', true);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadClosure();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [selectedVersion]);

  const metrics = useMemo(() => {
    const awaitingDts = tpFindings.filter((f) => !f.dts_ticket_id);
    const activeDts = tickets.filter((t) => t.status === 'OPEN' || t.status === 'IN_PROGRESS');
    const resolvedDts = tickets.filter((t) => t.status === 'RESOLVED' || t.status === 'CLOSED');
    const totalTpAndFixed = tpFindings.length + fixedFindings.length;
    const closureRate =
      totalTpAndFixed > 0 ? Math.round((fixedFindings.length / totalTpAndFixed) * 100) : 100;
    const dtsCoverage =
      tpFindings.length > 0
        ? Math.round(((tpFindings.length - awaitingDts.length) / tpFindings.length) * 100)
        : 100;

    return {
      awaitingDts,
      activeDts,
      resolvedDts,
      closureRate,
      dtsCoverage,
    };
  }, [tpFindings, fixedFindings, tickets]);

  const awaitingPag = usePagination(metrics.awaitingDts, 10);
  const activeDtsPag = usePagination(metrics.activeDts, 10);
  useEffect(() => {
    awaitingPag.resetPage();
    activeDtsPag.resetPage();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [selectedVersion]);

  const handleQuickCreateDts = async (f: EnrichedFinding) => {
    try {
      const res = await api.createDtsTicket(f.id, {
        assignee: f.dts_default_assignee || f.dev_owner,
        project_key: f.dts_project_key,
      });
      onNotify(`已补提 DTS 问题单 ${res.ticket.ticket_key}，指派给 ${res.ticket.assignee}`);
      await loadClosure();
      onDataChanged();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : '提单失败', true);
    }
  };

  const handleCloseTicket = async (t: DtsTicket, nextStatus: DtsTicketStatus) => {
    try {
      await api.updateDtsTicket(t.id, { status: nextStatus });
      onNotify(`DTS 单 ${t.ticket_key} 已流转为 ${nextStatus}`);
      await loadClosure();
      onDataChanged();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : '状态更新失败', true);
    }
  };

  return (
    <div className="space-y-6">
      <div className="bg-white border border-slate-200 rounded-lg p-5 grid grid-cols-2 sm:grid-cols-5 gap-6">
        <div>
          <div className="text-xs text-slate-500">真实漏洞闭环率</div>
          <div className="text-2xl font-semibold font-mono tabular-nums text-emerald-700 mt-1">
            {metrics.closureRate}%
          </div>
          <div className="text-xs text-slate-500 mt-0.5 font-mono tabular-nums">
            已修复 {fixedFindings.length} / 总需修复 {tpFindings.length + fixedFindings.length}
          </div>
        </div>

        <div>
          <div className="text-xs text-slate-500">确认漏洞提单覆盖率</div>
          <div className="text-2xl font-semibold font-mono tabular-nums text-blue-700 mt-1">
            {metrics.dtsCoverage}%
          </div>
          <div className="text-xs text-slate-500 mt-0.5">确认漏洞转 DTS 比例</div>
        </div>

        <div>
          <div className="text-xs text-slate-500">已确认待提 DTS</div>
          <div className="text-2xl font-semibold font-mono tabular-nums text-amber-700 mt-1">
            {metrics.awaitingDts.length}
          </div>
          <div className="text-xs text-slate-500 mt-0.5">需及时下发责任人</div>
        </div>

        <div>
          <div className="text-xs text-slate-500">在途修复中 DTS</div>
          <div className="text-2xl font-semibold font-mono tabular-nums text-red-700 mt-1">
            {metrics.activeDts.length}
          </div>
          <div className="text-xs text-slate-500 mt-0.5">OPEN / IN_PROGRESS</div>
        </div>

        <div>
          <div className="text-xs text-slate-500">已解决 / 闭环 DTS</div>
          <div className="text-2xl font-semibold font-mono tabular-nums text-slate-900 mt-1">
            {metrics.resolvedDts.length}
          </div>
          <div className="text-xs text-slate-500 mt-0.5">支持自动回归关闭</div>
        </div>
      </div>

      {/* Queue 1: Confirmed TPs awaiting DTS ticket */}
      <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        <div className="px-4 py-3 border-b border-slate-200 flex items-center justify-between">
          <div>
            <h3 className="text-sm font-semibold text-slate-900">
              已确认真实漏洞但尚未提交 DTS 问题单 ({metrics.awaitingDts.length})
            </h3>
            <p className="text-xs text-slate-500 mt-0.5">
              点击“一键提单”将按照仓库预设的 DTS 项目与默认指派人创建问题单
            </p>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-200 bg-slate-50/70 text-[11px] font-semibold text-slate-500">
                <th className="py-2.5 px-4">严重度 / 规则</th>
                <th className="py-2.5 px-3">仓库 / 位置</th>
                <th className="py-2.5 px-3">预设 DTS 项目 · 指派人</th>
                <th className="py-2.5 px-3">确认时间</th>
                <th className="py-2.5 px-4 text-right">操作</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 text-xs">
              {awaitingPag.pagedItems.map((f) => (
                <tr key={f.id} className="hover:bg-slate-50/80">
                  <td className="py-2.5 px-4 whitespace-nowrap">
                    <div className="flex items-center gap-2">
                      <SeverityLabel severity={f.severity} />
                      <span className="font-mono font-semibold text-slate-900">{f.rule_id}</span>
                    </div>
                  </td>
                  <td className="py-2.5 px-3">
                    <div className="font-mono text-slate-900">
                      {f.repo_name} · {f.version_code}
                    </div>
                    <div className="font-mono text-[11px] text-slate-500">
                      {f.file_path}:{f.start_line} ({f.function_name})
                    </div>
                  </td>
                  <td className="py-2.5 px-3 whitespace-nowrap">
                    <span className="font-mono text-slate-700">{f.dts_project_key}</span>
                    <span className="text-slate-400"> · </span>
                    <span className="text-slate-900">{f.dts_default_assignee}</span>
                  </td>
                  <td className="py-2.5 px-3 font-mono text-slate-500 whitespace-nowrap">
                    {formatShortTime(f.triaged_at)}
                  </td>
                  <td className="py-2.5 px-4 text-right whitespace-nowrap space-x-3">
                    <button
                      type="button"
                      onClick={() => onJumpTriage(f.repo_branch_id)}
                      className="text-slate-600 hover:text-slate-900"
                    >
                      详情
                    </button>
                    <button
                      type="button"
                      disabled={!canExecuteRepo(f.repo_branch_id)}
                      title={
                        canExecuteRepo(f.repo_branch_id)
                          ? undefined
                          : '仅该仓库责任人或安全管理员可提交 DTS'
                      }
                      onClick={() => handleQuickCreateDts(f)}
                      className="text-blue-600 hover:text-blue-800 font-medium disabled:opacity-40 disabled:cursor-not-allowed"
                    >
                      一键提单
                    </button>
                  </td>
                </tr>
              ))}
              {!loading && metrics.awaitingDts.length === 0 && (
                <tr>
                  <td colSpan={5} className="py-10 text-center text-xs text-slate-500">
                    所有已确认真实漏洞均已完成 DTS 提单。
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
        <PaginationBar
          total={awaitingPag.total}
          page={awaitingPag.page}
          pageSize={awaitingPag.pageSize}
          onPageChange={awaitingPag.setPage}
          onPageSizeChange={awaitingPag.setPageSize}
        />
      </section>

      {/* Queue 2: Active DTS Tickets Awaiting Closure */}
      <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        <div className="px-4 py-3 border-b border-slate-200">
          <h3 className="text-sm font-semibold text-slate-900">
            在途 DTS 修复追踪队列 ({metrics.activeDts.length})
          </h3>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-200 bg-slate-50/70 text-[11px] font-semibold text-slate-500">
                <th className="py-2.5 px-4">DTS 单号</th>
                <th className="py-2.5 px-3">仓库 / 问题标题</th>
                <th className="py-2.5 px-3">责任人</th>
                <th className="py-2.5 px-3">当前状态</th>
                <th className="py-2.5 px-4 text-right">验证闭环</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 text-xs">
              {activeDtsPag.pagedItems.map((t) => (
                <tr key={t.id} className="hover:bg-slate-50/80">
                  <td className="py-2.5 px-4 font-mono font-semibold text-blue-700 whitespace-nowrap">
                    {t.ticket_key} ({t.priority})
                  </td>
                  <td className="py-2.5 px-3 max-w-md">
                    <div className="font-medium text-slate-900 truncate">{t.title}</div>
                    <div className="font-mono text-[11px] text-slate-500">
                      {t.repo_name} · {t.version_code}
                    </div>
                  </td>
                  <td className="py-2.5 px-3 whitespace-nowrap text-slate-800">{t.assignee}</td>
                  <td className="py-2.5 px-3 whitespace-nowrap">
                    <DtsStatusLabel status={t.status} />
                  </td>
                  <td className="py-2.5 px-4 text-right whitespace-nowrap">
                    <button
                      type="button"
                      disabled={!canExecuteRepo(t.repo_branch_id)}
                      title={
                        canExecuteRepo(t.repo_branch_id)
                          ? undefined
                          : '仅该仓库责任人或安全管理员可验证闭环'
                      }
                      onClick={() => handleCloseTicket(t, 'RESOLVED')}
                      className="inline-flex items-center gap-1 text-xs font-medium text-emerald-700 hover:text-emerald-900 disabled:opacity-40 disabled:cursor-not-allowed"
                    >
                      <span>标记已修复</span>
                      <ArrowRight className="w-3.5 h-3.5" />
                    </button>
                  </td>
                </tr>
              ))}
              {!loading && metrics.activeDts.length === 0 && (
                <tr>
                  <td colSpan={5} className="py-10 text-center text-xs text-slate-500">
                    当前没有在途未闭环的 DTS 问题单。
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
        <PaginationBar
          total={activeDtsPag.total}
          page={activeDtsPag.page}
          pageSize={activeDtsPag.pageSize}
          onPageChange={activeDtsPag.setPage}
          onPageSizeChange={activeDtsPag.setPageSize}
        />
      </section>
    </div>
  );
}
