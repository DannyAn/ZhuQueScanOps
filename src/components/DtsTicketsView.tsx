import { Search } from 'lucide-react';
import { useEffect, useMemo, useState } from 'react';
import { api } from '../lib/api';
import { useAuth } from '../lib/auth';
import type { DtsTicket, DtsTicketStatus } from '../shared/types';
import { PaginationBar, usePagination } from './PaginationBar';
import { DtsStatusLabel, formatShortTime } from './StatusText';

interface Props {
  selectedVersion: string;
  onDataChanged: () => void;
  onNotify: (msg: string, isError?: boolean) => void;
}

export function DtsTicketsView({ selectedVersion, onDataChanged, onNotify }: Props) {
  const { canExecuteRepo } = useAuth();
  const [tickets, setTickets] = useState<DtsTicket[]>([]);
  const [loading, setLoading] = useState(false);
  const [statusFilter, setStatusFilter] = useState<string>('');
  const [search, setSearch] = useState('');

  const loadTickets = async () => {
    setLoading(true);
    try {
      const res = await api.getDtsTickets(selectedVersion || undefined, statusFilter || undefined);
      setTickets(res.tickets);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : '加载 DTS 工单失败', true);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadTickets();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [selectedVersion, statusFilter]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return tickets;
    return tickets.filter(
      (t) =>
        t.ticket_key.toLowerCase().includes(q) ||
        t.repo_name.toLowerCase().includes(q) ||
        t.assignee.toLowerCase().includes(q) ||
        t.project_key.toLowerCase().includes(q) ||
        t.rule_id.toLowerCase().includes(q) ||
        t.title.toLowerCase().includes(q),
    );
  }, [tickets, search]);

  const pagination = usePagination(filtered, 15);
  useEffect(() => {
    pagination.resetPage();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [selectedVersion, statusFilter, search]);

  const handleStatusChange = async (ticket: DtsTicket, nextStatus: DtsTicketStatus) => {
    try {
      await api.updateDtsTicket(ticket.id, { status: nextStatus });
      onNotify(`DTS 单 ${ticket.ticket_key} 状态已更新为 ${nextStatus}`);
      await loadTickets();
      onDataChanged();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : '状态更新失败', true);
    }
  };

  const counts = useMemo(() => {
    return {
      total: tickets.length,
      open: tickets.filter((t) => t.status === 'OPEN').length,
      inProgress: tickets.filter((t) => t.status === 'IN_PROGRESS').length,
      resolved: tickets.filter((t) => t.status === 'RESOLVED' || t.status === 'CLOSED').length,
    };
  }, [tickets]);

  return (
    <div className="space-y-5">
      <div className="bg-white border border-slate-200 rounded-lg p-4 grid grid-cols-2 sm:grid-cols-4 gap-4">
        <div>
          <div className="text-xs text-slate-500">DTS 问题单总数</div>
          <div className="text-xl font-semibold font-mono tabular-nums text-slate-900 mt-1">
            {counts.total}
          </div>
        </div>
        <div>
          <div className="text-xs text-slate-500">待研发接单 (OPEN)</div>
          <div className="text-xl font-semibold font-mono tabular-nums text-red-700 mt-1">
            {counts.open}
          </div>
        </div>
        <div>
          <div className="text-xs text-slate-500">修复验证中 (IN_PROGRESS)</div>
          <div className="text-xl font-semibold font-mono tabular-nums text-amber-700 mt-1">
            {counts.inProgress}
          </div>
        </div>
        <div>
          <div className="text-xs text-slate-500">已解决 / 已闭环</div>
          <div className="text-xl font-semibold font-mono tabular-nums text-emerald-700 mt-1">
            {counts.resolved}
          </div>
        </div>
      </div>

      <div className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        <div className="p-4 border-b border-slate-200 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-1 p-1 bg-slate-100 rounded-md">
            {[
              { value: '', label: '全部工单' },
              { value: 'OPEN', label: '待处理' },
              { value: 'IN_PROGRESS', label: '修复中' },
              { value: 'RESOLVED', label: '已解决' },
              { value: 'CLOSED', label: '已闭环' },
            ].map((tab) => (
              <button
                key={tab.value || 'all'}
                type="button"
                onClick={() => setStatusFilter(tab.value)}
                className={`px-2.5 py-1 text-xs font-medium rounded transition-colors whitespace-nowrap ${
                  statusFilter === tab.value
                    ? 'bg-white text-slate-900 shadow-xs'
                    : 'text-slate-600 hover:text-slate-900'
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
              placeholder="搜索 DTS 单号、仓库、指派人或规则..."
              className="pl-8 pr-3 py-1.5 text-xs border border-slate-200 rounded-md w-64 focus:outline-none focus:border-blue-600"
            />
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-200 bg-slate-50/70 text-[11px] font-semibold text-slate-500">
                <th className="py-2.5 px-4">DTS 单号 / 优先级</th>
                <th className="py-2.5 px-3">问题单标题与位置</th>
                <th className="py-2.5 px-3">仓库 / 版本</th>
                <th className="py-2.5 px-3">DTS 项目 / 指派责任人</th>
                <th className="py-2.5 px-3">当前状态</th>
                <th className="py-2.5 px-4 text-right">流转状态</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 text-xs">
              {pagination.pagedItems.map((t) => (
                <tr key={t.id} className="hover:bg-slate-50/80 transition-colors">
                  <td className="py-3 px-4 whitespace-nowrap">
                    <div className="font-mono font-semibold text-blue-700">{t.ticket_key}</div>
                    <div className="font-mono text-[11px] text-slate-500 mt-0.5">
                      {t.priority} · {formatShortTime(t.created_at)}
                    </div>
                  </td>
                  <td className="py-3 px-3 max-w-md">
                    <div className="font-medium text-slate-900 truncate">{t.title}</div>
                    <div className="font-mono text-[11px] text-slate-500 mt-0.5 truncate">
                      {t.rule_id} · {t.file_path}:{t.start_line}
                    </div>
                  </td>
                  <td className="py-3 px-3 whitespace-nowrap">
                    <div className="font-mono text-slate-900">{t.repo_name}</div>
                    <div className="font-mono text-[11px] text-slate-500 mt-0.5">
                      {t.version_code} · {t.branch}
                    </div>
                  </td>
                  <td className="py-3 px-3 whitespace-nowrap">
                    <div className="text-slate-900">{t.assignee}</div>
                    <div className="font-mono text-[11px] text-slate-500 mt-0.5">
                      {t.project_key}
                    </div>
                  </td>
                  <td className="py-3 px-3 whitespace-nowrap">
                    <DtsStatusLabel status={t.status} />
                  </td>
                  <td className="py-3 px-4 text-right whitespace-nowrap">
                    <select
                      value={t.status}
                      disabled={!canExecuteRepo(t.repo_branch_id)}
                      title={
                        canExecuteRepo(t.repo_branch_id)
                          ? undefined
                          : '仅该仓库研发/安全责任人或安全管理员可流转 DTS 工单状态'
                      }
                      onChange={(e) =>
                        handleStatusChange(t, e.target.value as DtsTicketStatus)
                      }
                      className="text-xs border border-slate-200 rounded px-2 py-1 bg-white text-slate-700 disabled:opacity-50 disabled:bg-slate-100 disabled:cursor-not-allowed"
                    >
                      <option value="OPEN">OPEN</option>
                      <option value="IN_PROGRESS">IN_PROGRESS</option>
                      <option value="RESOLVED">RESOLVED (同步关闭漏洞)</option>
                      <option value="CLOSED">CLOSED</option>
                    </select>
                  </td>
                </tr>
              ))}
              {!loading && filtered.length === 0 && (
                <tr>
                  <td colSpan={6} className="py-14 text-center text-sm text-slate-500">
                    暂无匹配的 DTS 问题单记录。可在「问题研判工作台」确认漏洞后直接提交。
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
    </div>
  );
}
