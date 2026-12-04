import {
  CheckCircle2,
  Download,
  Eye,
  FileText,
  Lock,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  X,
  XCircle,
} from 'lucide-react';
import { useCallback, useEffect, useState } from 'react';
import { api } from '../lib/api';
import { useAuth } from '../lib/auth';
import type { AuditLogEntry, AuditModule, AuditResult } from '../shared/types';
import { PaginationBar } from './PaginationBar';
import { formatShortTime } from './StatusText';

interface AuditLogsViewProps {
  onNotify: (msg: string, isError?: boolean) => void;
}

const MODULE_LABELS: Record<AuditModule, { label: string; cls: string }> = {
  ASSET: { label: '资产管理', cls: 'bg-slate-100 text-slate-700 border-slate-200' },
  CREDENTIAL: { label: '凭证管理', cls: 'bg-amber-50 text-amber-800 border-amber-200' },
  SCANNING: { label: '扫描调度', cls: 'bg-blue-50 text-blue-800 border-blue-200' },
  DEFECT: { label: '缺陷研判', cls: 'bg-red-50 text-red-800 border-red-200' },
  RULE: { label: 'Skills 治理', cls: 'bg-purple-50 text-purple-800 border-purple-200' },
  SYSTEM: { label: '系统配置', cls: 'bg-slate-100 text-slate-800 border-slate-300' },
  AUTH: { label: '身份认证', cls: 'bg-emerald-50 text-emerald-800 border-emerald-200' },
};

const RESULT_META: Record<AuditResult, { label: string; cls: string; icon: typeof CheckCircle2 }> = {
  SUCCESS: { label: '成功', cls: 'text-emerald-700 bg-emerald-50 border-emerald-200', icon: CheckCircle2 },
  FAILED: { label: '失败', cls: 'text-amber-700 bg-amber-50 border-amber-200', icon: XCircle },
  DENIED: { label: '越权拒绝', cls: 'text-red-700 bg-red-50 border-red-200', icon: ShieldAlert },
};

function formatFullTime(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString('zh-CN', {
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hour12: false,
  });
}

function escapeCsvCell(val: unknown): string {
  const s = val === null || val === undefined ? '' : String(val);
  if (/[",\n\r]/.test(s)) {
    return `"${s.replace(/"/g, '""')}"`;
  }
  return s;
}

export function AuditLogsView({ onNotify }: AuditLogsViewProps) {
  const { auth, authLoading, permissions } = useAuth();
  const canViewAudit = permissions.can_view_audit_logs;

  const [logs, setLogs] = useState<AuditLogEntry[]>([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(20);
  const [stats, setStats] = useState({
    total: 0,
    success_count: 0,
    failed_count: 0,
    denied_count: 0,
    today_count: 0,
  });

  const [moduleFilter, setModuleFilter] = useState<string>('ALL');
  const [resultFilter, setResultFilter] = useState<string>('ALL');
  const [searchInput, setSearchInput] = useState('');
  const [searchQuery, setSearchQuery] = useState('');
  const [loading, setLoading] = useState(true);
  const [exporting, setExporting] = useState(false);
  const [detailEntry, setDetailEntry] = useState<AuditLogEntry | null>(null);

  const loadLogs = useCallback(async () => {
    if (authLoading || !canViewAudit) {
      setLoading(false);
      return;
    }
    setLoading(true);
    try {
      const res = await api.getAuditLogs({
        module: moduleFilter,
        result: resultFilter,
        search: searchQuery || undefined,
        page,
        page_size: pageSize,
      });
      setLogs(res.logs);
      setTotal(res.total);
      setStats(res.stats);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : '加载操作日志失败', true);
    } finally {
      setLoading(false);
    }
  }, [authLoading, canViewAudit, moduleFilter, resultFilter, searchQuery, page, pageSize, onNotify]);

  useEffect(() => {
    void loadLogs();
  }, [loadLogs]);

  if (!authLoading && !canViewAudit) {
    return (
      <div className="bg-white border border-slate-200 rounded-lg p-8 text-center space-y-3">
        <div className="w-10 h-10 mx-auto rounded-md bg-slate-100 border border-slate-200 flex items-center justify-center">
          <Lock className="w-5 h-5 text-[#C9372C]" />
        </div>
        <h3 className="text-sm font-semibold text-slate-900">操作审计日志仅对管理员与日志审计员开放</h3>
        <p className="text-xs text-slate-600 max-w-lg mx-auto leading-relaxed">
          当前账号 <span className="font-mono font-medium">{auth?.user?.display_name || '当前访客'}</span>（角色：
          <span className="font-mono">{auth?.user?.role || 'VIEWER'}</span>）无权查看全平台审计流水。如需查阅，请联系平台管理员在“授权管理”中授予 <span className="font-mono">AUDITOR</span> 或 <span className="font-mono">ADMIN</span> 角色。
        </p>
      </div>
    );
  }

  const handleSearchSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    setPage(1);
    setSearchQuery(searchInput.trim());
  };

  const handleExport = async (format: 'json' | 'csv') => {
    setExporting(true);
    try {
      const res = await api.getAuditLogs({
        module: moduleFilter,
        result: resultFilter,
        search: searchQuery || undefined,
        page: 1,
        page_size: 100,
      });
      const rows = res.logs;
      let content = '';
      let mime = 'application/json;charset=utf-8';
      let ext = 'json';
      if (format === 'json') {
        content = JSON.stringify(rows, null, 2);
      } else {
        mime = 'text/csv;charset=utf-8';
        ext = 'csv';
        const header = [
          'id',
          'created_at',
          'actor',
          'actor_role',
          'module',
          'action',
          'action_label',
          'target_type',
          'target_id',
          'target_name',
          'result',
          'client_ip',
          'request_path',
          'summary',
        ];
        const lines = [
          header.join(','),
          ...rows.map((r) =>
            [
              r.id,
              r.created_at,
              r.actor,
              r.actor_role,
              r.module,
              r.action,
              r.action_label,
              r.target_type,
              r.target_id,
              r.target_name,
              r.result,
              r.client_ip,
              r.request_path,
              r.summary,
            ]
              .map(escapeCsvCell)
              .join(','),
          ),
        ];
        content = `\uFEFF${lines.join('\n')}`;
      }
      const blob = new Blob([content], { type: mime });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `zhuque-scanops-audit-logs-${new Date().toISOString().slice(0, 10)}.${ext}`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      onNotify(`已导出 ${rows.length} 条审计日志 (${ext.toUpperCase()})`);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : '导出审计日志失败', true);
    } finally {
      setExporting(false);
    }
  };

  return (
    <div className="space-y-4">
      {/* Read-Only Governance Banner */}
      <div className="bg-slate-900 text-slate-100 rounded-lg px-4 py-3 flex flex-wrap items-center justify-between gap-3 border border-slate-800">
        <div className="flex items-center gap-2.5 text-xs">
          <Lock className="w-4 h-4 text-[#F87171] shrink-0" />
          <div>
            <span className="font-semibold text-white">只读合规审计通道</span>
            <span className="text-slate-300 ml-2">
              系统所有关键资产变更、凭证操作、扫描调度、漏洞研判与配置修改均以仅追加（Append-Only）模式落库，不提供任何修改或删除接口；凭证密钥字段已严格脱敏。
            </span>
          </div>
        </div>
        <span className="inline-flex items-center gap-1.5 text-[11px] font-mono px-2.5 py-1 rounded bg-slate-800 text-slate-200 border border-slate-700 shrink-0">
          <ShieldCheck className="w-3.5 h-3.5 text-emerald-400" />
          <span>ROLE: AUDITOR / ADMIN (READ-ONLY)</span>
        </span>
      </div>

      {/* Summary Cards */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
        <div className="bg-white border border-slate-200 rounded-lg p-3.5">
          <div className="text-xs text-slate-500">累计审计流水</div>
          <div className="text-xl font-semibold font-mono tabular-nums text-slate-900 mt-1">
            {stats.total}
          </div>
        </div>
        <div className="bg-white border border-slate-200 rounded-lg p-3.5">
          <div className="text-xs text-slate-500">今日新增操作</div>
          <div className="text-xl font-semibold font-mono tabular-nums text-slate-900 mt-1">
            {stats.today_count}
          </div>
        </div>
        <div className="bg-white border border-slate-200 rounded-lg p-3.5">
          <div className="text-xs text-slate-500">成功执行</div>
          <div className="text-xl font-semibold font-mono tabular-nums text-emerald-700 mt-1">
            {stats.success_count}
          </div>
        </div>
        <div className="bg-white border border-slate-200 rounded-lg p-3.5">
          <div className="text-xs text-slate-500">失败 / 越权拒绝</div>
          <div className="text-xl font-semibold font-mono tabular-nums text-[#C9372C] mt-1">
            {stats.failed_count + stats.denied_count}
          </div>
        </div>
      </div>

      {/* Filter & Export Bar */}
      <div className="bg-white border border-slate-200 rounded-lg p-3.5 flex flex-wrap items-center justify-between gap-3">
        <form onSubmit={handleSearchSubmit} className="flex flex-wrap items-center gap-2 flex-1 min-w-[260px]">
          <select
            value={moduleFilter}
            onChange={(e) => {
              setModuleFilter(e.target.value);
              setPage(1);
            }}
            aria-label="按业务模块筛选"
            className="text-xs border border-slate-200 rounded-md px-2.5 py-1.5 bg-white text-slate-700"
          >
            <option value="ALL">全部业务模块</option>
            <option value="ASSET">资产管理 (ASSET)</option>
            <option value="CREDENTIAL">凭证管理 (CREDENTIAL)</option>
            <option value="SCANNING">扫描调度 (SCANNING)</option>
            <option value="DEFECT">缺陷研判 (DEFECT)</option>
            <option value="RULE">Skills 治理 (RULE)</option>
            <option value="SYSTEM">系统配置 (SYSTEM)</option>
            <option value="AUTH">身份认证 (AUTH)</option>
          </select>

          <select
            value={resultFilter}
            onChange={(e) => {
              setResultFilter(e.target.value);
              setPage(1);
            }}
            aria-label="按执行结果筛选"
            className="text-xs border border-slate-200 rounded-md px-2.5 py-1.5 bg-white text-slate-700"
          >
            <option value="ALL">全部执行结果</option>
            <option value="SUCCESS">成功 (SUCCESS)</option>
            <option value="FAILED">失败 (FAILED)</option>
            <option value="DENIED">越权拒绝 (DENIED)</option>
          </select>

          <div className="relative flex-1 min-w-[200px] max-w-sm">
            <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={searchInput}
              onChange={(e) => setSearchInput(e.target.value)}
              placeholder="搜索操作人、动作、对象或摘要..."
              className="w-full text-xs border border-slate-200 rounded-md pl-8 pr-3 py-1.5 bg-white text-slate-800 focus:outline-none focus:border-slate-400"
            />
          </div>

          <button
            type="submit"
            className="px-3 py-1.5 text-xs font-medium bg-slate-900 text-white rounded-md hover:bg-slate-800 transition-colors"
          >
            查询
          </button>
        </form>

        <div className="flex items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={() => void loadLogs()}
            disabled={loading}
            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium border border-slate-200 rounded-md bg-white text-slate-700 hover:bg-slate-50 disabled:opacity-50"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            <span>刷新</span>
          </button>

          <button
            type="button"
            onClick={() => void handleExport('csv')}
            disabled={exporting || total === 0}
            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium border border-slate-200 rounded-md bg-white text-slate-700 hover:bg-slate-50 disabled:opacity-50"
          >
            <Download className="w-3.5 h-3.5" />
            <span>导出 CSV</span>
          </button>

          <button
            type="button"
            onClick={() => void handleExport('json')}
            disabled={exporting || total === 0}
            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium border border-slate-200 rounded-md bg-white text-slate-700 hover:bg-slate-50 disabled:opacity-50"
          >
            <FileText className="w-3.5 h-3.5" />
            <span>导出 JSON</span>
          </button>
        </div>
      </div>

      {/* Audit Table */}
      <div className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-200 bg-slate-50/80 text-[11px] font-semibold text-slate-600 uppercase tracking-wider">
                <th className="py-2.5 px-3.5 whitespace-nowrap">时间</th>
                <th className="py-2.5 px-3.5 whitespace-nowrap">操作人 / 角色</th>
                <th className="py-2.5 px-3.5 whitespace-nowrap">模块</th>
                <th className="py-2.5 px-3.5 whitespace-nowrap">动作</th>
                <th className="py-2.5 px-3.5 whitespace-nowrap">操作对象</th>
                <th className="py-2.5 px-3.5">变更摘要</th>
                <th className="py-2.5 px-3.5 whitespace-nowrap">结果</th>
                <th className="py-2.5 px-3.5 whitespace-nowrap">来源 IP</th>
                <th className="py-2.5 px-3.5 whitespace-nowrap text-right">详情</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 text-xs">
              {loading && logs.length === 0 ? (
                <tr>
                  <td colSpan={9} className="py-12 text-center text-slate-400">
                    正在加载操作审计日志...
                  </td>
                </tr>
              ) : logs.length === 0 ? (
                <tr>
                  <td colSpan={9} className="py-12 text-center text-slate-400">
                    当前筛选条件下暂无操作审计记录
                  </td>
                </tr>
              ) : (
                logs.map((entry) => {
                  const modMeta = MODULE_LABELS[entry.module] || MODULE_LABELS.SYSTEM;
                  const resMeta = RESULT_META[entry.result] || RESULT_META.SUCCESS;
                  const ResIcon = resMeta.icon;
                  return (
                    <tr key={entry.id} className="hover:bg-slate-50/80 transition-colors">
                      <td
                        className="py-2.5 px-3.5 font-mono text-[11px] text-slate-600 whitespace-nowrap"
                        title={formatFullTime(entry.created_at)}
                      >
                        {formatShortTime(entry.created_at)}
                      </td>
                      <td className="py-2.5 px-3.5 whitespace-nowrap">
                        <div className="font-medium text-slate-900">{entry.actor}</div>
                        <div className="text-[10px] font-mono text-slate-400">{entry.actor_role}</div>
                      </td>
                      <td className="py-2.5 px-3.5 whitespace-nowrap">
                        <span
                          className={`inline-block px-2 py-0.5 text-[11px] font-medium rounded border ${modMeta.cls}`}
                        >
                          {modMeta.label}
                        </span>
                      </td>
                      <td className="py-2.5 px-3.5 whitespace-nowrap">
                        <div className="font-medium text-slate-800">{entry.action_label}</div>
                        <div className="text-[10px] font-mono text-slate-400">{entry.action}</div>
                      </td>
                      <td className="py-2.5 px-3.5 whitespace-nowrap max-w-[210px]">
                        <div className="font-medium text-slate-800 truncate" title={entry.target_name}>
                          {entry.target_name}
                        </div>
                        <div className="text-[10px] font-mono text-slate-400 truncate">
                          {entry.target_type} · {entry.target_id}
                        </div>
                      </td>
                      <td className="py-2.5 px-3.5 text-slate-600 max-w-[300px]">
                        <div className="line-clamp-2" title={entry.summary}>
                          {entry.summary}
                        </div>
                      </td>
                      <td className="py-2.5 px-3.5 whitespace-nowrap">
                        <span
                          className={`inline-flex items-center gap-1 px-2 py-0.5 text-[11px] font-medium rounded border ${resMeta.cls}`}
                        >
                          <ResIcon className="w-3 h-3" />
                          <span>{resMeta.label}</span>
                        </span>
                      </td>
                      <td className="py-2.5 px-3.5 font-mono text-[11px] text-slate-500 whitespace-nowrap">
                        {entry.client_ip}
                      </td>
                      <td className="py-2.5 px-3.5 text-right whitespace-nowrap">
                        <button
                          type="button"
                          onClick={() => setDetailEntry(entry)}
                          className="inline-flex items-center gap-1 px-2 py-1 text-xs font-medium text-slate-700 hover:text-slate-900 border border-slate-200 rounded bg-white hover:bg-slate-50"
                        >
                          <Eye className="w-3 h-3" />
                          <span>快照</span>
                        </button>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>

        <PaginationBar
          total={total}
          page={page}
          pageSize={pageSize}
          onPageChange={setPage}
          onPageSizeChange={(size) => {
            setPageSize(size);
            setPage(1);
          }}
          pageSizeOptions={[10, 20, 50]}
        />
      </div>

      {/* Read-Only Audit Snapshot Detail Modal */}
      {detailEntry && (
        <div
          className="fixed inset-0 z-50 bg-slate-900/50 flex items-center justify-center p-4"
          role="dialog"
          aria-modal="true"
          aria-label="审计日志快照详情"
        >
          <div className="bg-white border border-slate-200 rounded-lg shadow-xl max-w-3xl w-full max-h-[85vh] flex flex-col overflow-hidden">
            <div className="px-5 py-3.5 border-b border-slate-200 flex items-center justify-between bg-slate-50">
              <div>
                <h2 className="text-sm font-semibold text-slate-900">
                  操作审计详情 · {detailEntry.action_label}
                </h2>
                <p className="text-[11px] font-mono text-slate-500 mt-0.5">
                  {detailEntry.id} · {formatFullTime(detailEntry.created_at)}
                </p>
              </div>
              <button
                type="button"
                onClick={() => setDetailEntry(null)}
                aria-label="关闭详情"
                className="p-1.5 text-slate-400 hover:text-slate-700 rounded hover:bg-slate-200/60"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="p-5 overflow-y-auto space-y-4 text-xs">
              <div className="grid grid-cols-2 sm:grid-cols-3 gap-3 bg-slate-50 border border-slate-200 rounded-md p-3">
                <div>
                  <div className="text-slate-400">操作人</div>
                  <div className="font-medium text-slate-900 mt-0.5">{detailEntry.actor}</div>
                </div>
                <div>
                  <div className="text-slate-400">角色</div>
                  <div className="font-mono text-slate-800 mt-0.5">{detailEntry.actor_role}</div>
                </div>
                <div>
                  <div className="text-slate-400">来源 IP</div>
                  <div className="font-mono text-slate-800 mt-0.5">{detailEntry.client_ip}</div>
                </div>
                <div>
                  <div className="text-slate-400">接口路径</div>
                  <div className="font-mono text-slate-800 mt-0.5 break-all">
                    {detailEntry.request_path || '-'}
                  </div>
                </div>
                <div>
                  <div className="text-slate-400">目标对象</div>
                  <div className="font-medium text-slate-900 mt-0.5">{detailEntry.target_name}</div>
                </div>
                <div>
                  <div className="text-slate-400">对象标识</div>
                  <div className="font-mono text-slate-800 mt-0.5">
                    {detailEntry.target_type}:{detailEntry.target_id}
                  </div>
                </div>
              </div>

              <div>
                <div className="font-semibold text-slate-700 mb-1">操作摘要</div>
                <div className="p-3 rounded border border-slate-200 bg-white text-slate-800">
                  {detailEntry.summary}
                </div>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                <div>
                  <div className="font-semibold text-slate-700 mb-1">变更前快照 (Before)</div>
                  <pre className="p-3 rounded border border-slate-200 bg-slate-900 text-slate-100 font-mono text-[11px] overflow-x-auto max-h-60">
                    {detailEntry.before_state
                      ? JSON.stringify(detailEntry.before_state, null, 2)
                      : 'null（无前序状态）'}
                  </pre>
                </div>
                <div>
                  <div className="font-semibold text-slate-700 mb-1">变更后快照 (After)</div>
                  <pre className="p-3 rounded border border-slate-200 bg-slate-900 text-slate-100 font-mono text-[11px] overflow-x-auto max-h-60">
                    {detailEntry.after_state
                      ? JSON.stringify(detailEntry.after_state, null, 2)
                      : 'null（资源已移除或无变更后载荷）'}
                  </pre>
                </div>
              </div>
            </div>

            <div className="px-5 py-3 border-t border-slate-200 bg-slate-50 flex items-center justify-between text-[11px] text-slate-500">
              <span>提示：审计日志为只读流水，所有敏感密钥已脱敏</span>
              <button
                type="button"
                onClick={() => setDetailEntry(null)}
                className="px-3 py-1.5 text-xs font-medium bg-slate-900 text-white rounded hover:bg-slate-800"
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
