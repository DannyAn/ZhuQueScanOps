import { CheckSquare, Search, Square, Ticket } from 'lucide-react';
import { useEffect, useMemo, useState } from 'react';
import { api, type EnrichedFinding } from '../lib/api';
import { useAuth } from '../lib/auth';
import { validateNonEmpty } from '../lib/validation';
import {
  FP_REASON_LABELS,
  type FindingStatus,
  type FpReasonCategory,
  type RepoMatrixRow,
  type Severity,
} from '../shared/types';
import { PaginationBar, usePagination } from './PaginationBar';
import { FindingStatusLabel, SeverityLabel, formatShortTime } from './StatusText';

interface Props {
  selectedVersion: string;
  initialRepoBranchId?: string;
  matrix: RepoMatrixRow[];
  onDataChanged: () => void;
  onNotify: (msg: string, isError?: boolean) => void;
}

export function FindingsWorkbenchView({
  selectedVersion,
  initialRepoBranchId,
  matrix,
  onDataChanged,
  onNotify,
}: Props) {
  const { canExecuteRepo } = useAuth();
  const [findings, setFindings] = useState<EnrichedFinding[]>([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(false);

  const [repoBranchFilter, setRepoBranchFilter] = useState(initialRepoBranchId || '');
  const [statusFilter, setStatusFilter] = useState<string>('OPEN');
  const [severityFilter, setSeverityFilter] = useState<string>('');
  const [search, setSearch] = useState('');

  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [checkedIds, setCheckedIds] = useState<Set<string>>(new Set());

  // Triage & DTS forms
  const [fpModalOpen, setFpModalOpen] = useState(false);
  const [fpCategory, setFpCategory] = useState<FpReasonCategory>('macro_contract');
  const [fpNote, setFpNote] = useState('');
  const [fpActor, setFpActor] = useState('');
  const [isBatchFp, setIsBatchFp] = useState(false);

  const [dtsModalOpen, setDtsModalOpen] = useState(false);
  const [dtsAssignee, setDtsAssignee] = useState('');
  const [dtsProjectKey, setDtsProjectKey] = useState('');
  const [dtsPriority, setDtsPriority] = useState<'P0' | 'P1' | 'P2' | 'P3'>('P1');
  const [dtsTitle, setDtsTitle] = useState('');
  const [dtsDesc, setDtsDesc] = useState('');
  const [isBatchDts, setIsBatchDts] = useState(false);
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    if (initialRepoBranchId !== undefined) {
      setRepoBranchFilter(initialRepoBranchId);
      if (initialRepoBranchId) setStatusFilter('');
    }
  }, [initialRepoBranchId]);

  const loadFindings = async () => {
    setLoading(true);
    try {
      const res = await api.getFindings({
        version: selectedVersion || undefined,
        repo_branch_id: repoBranchFilter || undefined,
        status: statusFilter || undefined,
        severity: severityFilter || undefined,
        search: search.trim() || undefined,
        limit: 1000,
      });
      setFindings(res.findings);
      setTotal(res.total);
      if (res.findings.length > 0) {
        setSelectedId((prev) =>
          prev && res.findings.some((f) => f.id === prev) ? prev : res.findings[0].id,
        );
      } else {
        setSelectedId(null);
      }
      setCheckedIds(new Set());
    } catch (err) {
      onNotify(err instanceof Error ? err.message : '加载问题列表失败', true);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadFindings();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [selectedVersion, repoBranchFilter, statusFilter, severityFilter]);

  const pagination = usePagination(findings, 15);
  useEffect(() => {
    pagination.resetPage();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [selectedVersion, repoBranchFilter, statusFilter, severityFilter]);

  const activeFinding = useMemo(
    () => findings.find((f) => f.id === selectedId) || null,
    [findings, selectedId],
  );

  const canTriageActive = activeFinding ? canExecuteRepo(activeFinding.repo_branch_id) : false;
  const canTriageChecked = useMemo(() => {
    if (checkedIds.size === 0) return false;
    const selectedRows = findings.filter((f) => checkedIds.has(f.id));
    return selectedRows.length > 0 && selectedRows.every((f) => canExecuteRepo(f.repo_branch_id));
  }, [checkedIds, findings, canExecuteRepo]);

  const toggleChecked = (id: string) => {
    setCheckedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const pageIds = useMemo(
    () => pagination.pagedItems.map((f) => f.id),
    [pagination.pagedItems],
  );
  const allPageChecked =
    pageIds.length > 0 && pageIds.every((id) => checkedIds.has(id));

  const toggleAll = () => {
    if (allPageChecked) {
      setCheckedIds((prev) => {
        const next = new Set(prev);
        pageIds.forEach((id) => next.delete(id));
        return next;
      });
    } else {
      setCheckedIds((prev) => {
        const next = new Set(prev);
        pageIds.forEach((id) => next.add(id));
        return next;
      });
    }
  };

  const handleConfirmTp = async (finding: EnrichedFinding) => {
    setSubmitting(true);
    try {
      await api.triageFinding(finding.id, {
        action: 'CONFIRM_TP',
        triaged_by: finding.dev_owner,
      });
      onNotify(`已确认真实漏洞 (${finding.rule_id})，可直接提交 DTS 问题单`);
      await loadFindings();
      onDataChanged();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : '确认失败', true);
    } finally {
      setSubmitting(false);
    }
  };

  const handleBatchConfirmTp = async () => {
    if (checkedIds.size === 0) return;
    setSubmitting(true);
    try {
      const res = await api.batchTriage({
        finding_ids: Array.from(checkedIds),
        action: 'CONFIRM_TP',
      });
      onNotify(`已批量确认 ${res.updated_count} 条为真实漏洞`);
      await loadFindings();
      onDataChanged();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : '批量确认失败', true);
    } finally {
      setSubmitting(false);
    }
  };

  const openFpModal = (batch: boolean) => {
    setIsBatchFp(batch);
    setFpCategory('macro_contract');
    setFpNote('');
    setFpActor(activeFinding?.dev_owner || '研发工程师');
    setFpModalOpen(true);
  };

  const submitFp = async () => {
    if (isBatchFp && checkedIds.size === 0) {
      onNotify('请先勾选至少一条待确认问题记录。', true);
      return;
    }
    const actorErr = validateNonEmpty(fpActor, '研判确认人', 64);
    if (actorErr) {
      onNotify(actorErr, true);
      return;
    }
    setSubmitting(true);
    try {
      if (isBatchFp) {
        const res = await api.batchTriage({
          finding_ids: Array.from(checkedIds),
          action: 'MARK_FP',
          fp_reason_category: fpCategory,
          triage_note: fpNote.trim(),
          triaged_by: fpActor.trim(),
        });
        onNotify(`已批量标记 ${res.updated_count} 条为误报，指纹已录入台账供下次扫描继承`);
      } else if (activeFinding) {
        await api.triageFinding(activeFinding.id, {
          action: 'MARK_FP',
          fp_reason_category: fpCategory,
          triage_note: fpNote.trim(),
          triaged_by: fpActor.trim(),
        });
        onNotify(`已标记为误报 (${fpCategory})，指纹 ${activeFinding.fingerprint} 下轮自动继承`);
      }
      setFpModalOpen(false);
      await loadFindings();
      onDataChanged();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : '误报标记失败', true);
    } finally {
      setSubmitting(false);
    }
  };

  const openDtsModal = (batch: boolean) => {
    setIsBatchDts(batch);
    if (!batch && activeFinding) {
      setDtsAssignee(activeFinding.dts_default_assignee || activeFinding.dev_owner);
      setDtsProjectKey(activeFinding.dts_project_key);
      setDtsPriority(
        activeFinding.severity === 'CRITICAL'
          ? 'P0'
          : activeFinding.severity === 'HIGH'
            ? 'P1'
            : activeFinding.severity === 'MEDIUM'
              ? 'P2'
              : 'P3',
      );
      setDtsTitle(
        `[secguard-clang][${activeFinding.version_code}] ${activeFinding.repo_name}: ${activeFinding.rule_id} in ${activeFinding.function_name}()`,
      );
      setDtsDesc(
        `${activeFinding.message}\n\n文件位置: ${activeFinding.file_path}:${activeFinding.start_line}\nFingerprint: ${activeFinding.fingerprint}\n\nAI Agent 分析:\n${activeFinding.agent_reasoning}`,
      );
    } else {
      setDtsAssignee(activeFinding?.dts_default_assignee || '');
      setDtsProjectKey(activeFinding?.dts_project_key || 'DTS-PLAT-OS');
      setDtsPriority('P1');
      setDtsTitle('');
      setDtsDesc('');
    }
    setDtsModalOpen(true);
  };

  const submitDts = async () => {
    if (isBatchDts) {
      if (checkedIds.size === 0) {
        onNotify('请先勾选至少一条需要提交 DTS 缺陷单的问题。', true);
        return;
      }
      const keyErr = validateNonEmpty(dtsProjectKey, '目标 DTS 项目 Key', 64);
      if (keyErr) {
        onNotify(keyErr, true);
        return;
      }
    } else {
      const errMsg = [
        validateNonEmpty(dtsProjectKey, '目标 DTS 项目 Key', 64),
        validateNonEmpty(dtsAssignee, 'DTS 责任人 / 指派对象', 64),
        validateNonEmpty(dtsTitle, 'DTS 问题单标题', 240),
      ].find(Boolean);
      if (errMsg) {
        onNotify(errMsg, true);
        return;
      }
    }

    setSubmitting(true);
    try {
      if (isBatchDts) {
        const res = await api.batchCreateDts({
          finding_ids: Array.from(checkedIds),
          assignee: dtsAssignee.trim() || undefined,
          project_key: dtsProjectKey.trim() || undefined,
          priority: dtsPriority,
        });
        onNotify(`已批量创建 ${res.created_count} 张 DTS 缺陷单`);
      } else if (activeFinding) {
        const res = await api.createDtsTicket(activeFinding.id, {
          assignee: dtsAssignee.trim(),
          project_key: dtsProjectKey.trim(),
          priority: dtsPriority,
          title: dtsTitle.trim(),
          description: dtsDesc.trim(),
        });
        onNotify(`已创建 DTS 问题单 ${res.ticket.ticket_key}，指派给 ${res.ticket.assignee}`);
      }
      setDtsModalOpen(false);
      await loadFindings();
      onDataChanged();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'DTS 提单失败', true);
    } finally {
      setSubmitting(false);
    }
  };

  const statusTabs: Array<{ value: string; label: string }> = [
    { value: '', label: '全部' },
    { value: 'OPEN', label: '待确认' },
    { value: 'CONFIRMED_TP', label: '确认漏洞' },
    { value: 'CONFIRMED_FP', label: '确认误报' },
    { value: 'INHERITED_FP', label: '继承误报' },
    { value: 'FIXED', label: '已修复' },
  ];

  return (
    <div className="space-y-4">
      {/* Filter Toolbar */}
      <div className="bg-white border border-slate-200 rounded-lg p-4 flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2.5">
          <div className="flex items-center gap-1 p-1 bg-slate-100 rounded-md">
            {statusTabs.map((tab) => (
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

          <select
            value={repoBranchFilter}
            onChange={(e) => setRepoBranchFilter(e.target.value)}
            className="text-xs border border-slate-200 rounded-md px-2.5 py-1.5 bg-white text-slate-700 max-w-xs"
          >
            <option value="">全部仓库分支 ({matrix.length})</option>
            {matrix.map((r) => (
              <option key={r.id} value={r.id}>
                {r.repo_name} ({r.version_code} · 待确认 {r.open_count})
              </option>
            ))}
          </select>

          <select
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value)}
            className="text-xs border border-slate-200 rounded-md px-2.5 py-1.5 bg-white text-slate-700"
          >
            <option value="">全部严重度</option>
            <option value="CRITICAL">严重 (CRITICAL)</option>
            <option value="HIGH">高危 (HIGH)</option>
            <option value="MEDIUM">中危 (MEDIUM)</option>
            <option value="LOW">低危 (LOW)</option>
          </select>
        </div>

        <form
          onSubmit={(e) => {
            e.preventDefault();
            pagination.resetPage();
            void loadFindings();
          }}
          className="flex items-center gap-2"
        >
          <div className="relative">
            <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="规则 / 文件路径 / 函数 / 指纹..."
              className="pl-8 pr-3 py-1.5 text-xs border border-slate-200 rounded-md w-56 focus:outline-none focus:border-blue-600"
            />
          </div>
          <button
            type="submit"
            className="px-3 py-1.5 text-xs font-medium bg-slate-900 text-white rounded-md hover:bg-slate-800 whitespace-nowrap"
          >
            查询
          </button>
        </form>
      </div>

      {/* Batch Action Bar */}
      {checkedIds.size > 0 && (
        <div className="bg-slate-900 text-white rounded-lg px-4 py-2.5 flex flex-wrap items-center justify-between gap-3">
          <div className="text-xs font-medium font-mono tabular-nums">
            已选中 {checkedIds.size} 条扫描问题
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={handleBatchConfirmTp}
              disabled={submitting || !canTriageChecked}
              title={
                canTriageChecked
                  ? undefined
                  : '所选包含您非责任人的仓库，仅仓库责任人或安全管理员可批量研判'
              }
              className="px-3 py-1.5 text-xs font-medium bg-red-600 hover:bg-red-700 rounded-md transition-colors whitespace-nowrap disabled:opacity-50 disabled:cursor-not-allowed"
            >
              批量确认真实漏洞
            </button>
            <button
              type="button"
              onClick={() => openFpModal(true)}
              disabled={submitting || !canTriageChecked}
              title={
                canTriageChecked
                  ? undefined
                  : '所选包含您非责任人的仓库，仅仓库责任人或安全管理员可批量标记误报'
              }
              className="px-3 py-1.5 text-xs font-medium bg-slate-700 hover:bg-slate-600 rounded-md transition-colors whitespace-nowrap disabled:opacity-50 disabled:cursor-not-allowed"
            >
              批量标记误报 (继承)
            </button>
            <button
              type="button"
              onClick={() => openDtsModal(true)}
              disabled={submitting || !canTriageChecked}
              title={
                canTriageChecked
                  ? undefined
                  : '所选包含您非责任人的仓库，仅仓库责任人或安全管理员可批量提交 DTS'
              }
              className="px-3 py-1.5 text-xs font-medium bg-blue-600 hover:bg-blue-700 rounded-md transition-colors whitespace-nowrap disabled:opacity-50 disabled:cursor-not-allowed"
            >
              批量提 DTS 问题单
            </button>
          </div>
        </div>
      )}

      {/* Split Master-Detail Workbench */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-start">
        {/* Findings Table */}
        <div className="lg:col-span-7 bg-white border border-slate-200 rounded-lg overflow-hidden">
          <div className="px-4 py-2.5 border-b border-slate-200 bg-slate-50/70 flex items-center justify-between text-xs text-slate-600">
            <span className="font-mono tabular-nums">
              共匹配 {total} 条
            </span>
            {loading && <span>正在刷新...</span>}
          </div>

          <div className="divide-y divide-slate-100">
            {pagination.pagedItems.length > 0 && (
              <div className="px-4 py-2 bg-slate-50/50 border-b border-slate-100 flex items-center gap-3 text-[11px] font-semibold text-slate-500">
                <button
                  type="button"
                  onClick={toggleAll}
                  aria-label="全选本页"
                  className="text-slate-500 hover:text-slate-900"
                >
                  {allPageChecked ? (
                    <CheckSquare className="w-4 h-4 text-blue-600" />
                  ) : (
                    <Square className="w-4 h-4" />
                  )}
                </button>
                <span>全选本页 ({pagination.pagedItems.length} 条)</span>
              </div>
            )}

            {pagination.pagedItems.map((f) => {
              const isSelected = f.id === selectedId;
              const isChecked = checkedIds.has(f.id);
              return (
                <div
                  key={f.id}
                  onClick={() => setSelectedId(f.id)}
                  className={`px-4 py-3 cursor-pointer transition-colors flex items-start gap-3 ${
                    isSelected ? 'bg-blue-50/60' : 'hover:bg-slate-50'
                  }`}
                >
                  <button
                    type="button"
                    onClick={(e) => {
                      e.stopPropagation();
                      toggleChecked(f.id);
                    }}
                    className="mt-0.5 text-slate-400 hover:text-slate-800 shrink-0"
                    aria-label="勾选问题"
                  >
                    {isChecked ? (
                      <CheckSquare className="w-4 h-4 text-blue-600" />
                    ) : (
                      <Square className="w-4 h-4" />
                    )}
                  </button>

                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2 min-w-0">
                        <SeverityLabel severity={f.severity as Severity} />
                        <span className="text-slate-300">·</span>
                        <span className="font-mono text-xs font-semibold text-slate-900 truncate">
                          {f.rule_id}
                        </span>
                      </div>
                      <FindingStatusLabel status={f.status as FindingStatus} />
                    </div>

                    <div className="text-xs text-slate-700 mt-1 line-clamp-1">{f.message}</div>

                    <div className="mt-1.5 flex flex-wrap items-center gap-x-2 gap-y-1 text-[11px] text-slate-500 font-mono">
                      <span className="text-slate-700 font-medium">{f.repo_name}</span>
                      <span>·</span>
                      <span>
                        {f.file_path}:{f.start_line}
                      </span>
                      <span>·</span>
                      <span>{f.dev_owner.split(' ')[0]}</span>
                      {f.dts_ticket && (
                        <>
                          <span>·</span>
                          <span className="text-blue-700 font-semibold">
                            {f.dts_ticket.ticket_key}
                          </span>
                        </>
                      )}
                    </div>
                  </div>
                </div>
              );
            })}

            {!loading && findings.length === 0 && (
              <div className="py-16 text-center text-sm text-slate-500">
                当前筛选条件下没有需要处理的扫描问题。
              </div>
            )}
          </div>
          <PaginationBar
            total={pagination.total}
            page={pagination.page}
            pageSize={pagination.pageSize}
            onPageChange={pagination.setPage}
            onPageSizeChange={pagination.setPageSize}
          />
        </div>

        {/* Detail Inspector */}
        <div className="lg:col-span-5 bg-white border border-slate-200 rounded-lg p-5 lg:sticky lg:top-6">
          {activeFinding ? (
            <div className="space-y-4">
              <div className="flex items-start justify-between gap-3 pb-3 border-b border-slate-200">
                <div>
                  <div className="flex items-center gap-2">
                    <SeverityLabel severity={activeFinding.severity} />
                    <span className="text-slate-300">·</span>
                    <span className="font-mono text-sm font-semibold text-slate-900">
                      {activeFinding.rule_id}
                    </span>
                  </div>
                  <div className="text-xs text-slate-500 font-mono mt-1">
                    {activeFinding.repo_name} / {activeFinding.branch} ({activeFinding.version_code})
                  </div>
                </div>
                <FindingStatusLabel status={activeFinding.status} />
              </div>

              <p className="text-sm text-slate-800 leading-relaxed">{activeFinding.message}</p>

              <div className="grid grid-cols-2 gap-3 text-xs bg-slate-50 border border-slate-200 rounded-md p-3">
                <div>
                  <div className="text-slate-400">代码位置</div>
                  <div className="font-mono text-slate-900 mt-0.5 break-all">
                    {activeFinding.file_path}:{activeFinding.start_line}
                  </div>
                </div>
                <div>
                  <div className="text-slate-400">所属函数</div>
                  <div className="font-mono text-slate-900 mt-0.5">
                    {activeFinding.function_name}()
                  </div>
                </div>
                <div>
                  <div className="text-slate-400">语义指纹 (FP 继承键)</div>
                  <div className="font-mono text-slate-900 mt-0.5">
                    {activeFinding.fingerprint}
                  </div>
                </div>
                <div>
                  <div className="text-slate-400">研发责任人 / DTS 项目</div>
                  <div className="text-slate-900 mt-0.5">
                    {activeFinding.dev_owner} ·{' '}
                    <span className="font-mono">{activeFinding.dts_project_key}</span>
                  </div>
                </div>
              </div>

              <div>
                <div className="text-xs font-semibold text-slate-700 mb-1.5">源码上下文</div>
                <pre className="bg-slate-900 text-slate-100 rounded-md p-3 text-xs font-mono overflow-x-auto leading-relaxed">
                  {activeFinding.code_snippet}
                </pre>
              </div>

              <div>
                <div className="text-xs font-semibold text-slate-700 mb-1">
                  secguard-clang AI Agent 推理轨迹
                </div>
                <div className="text-xs text-slate-600 leading-relaxed bg-slate-50 border border-slate-200 rounded-md p-3">
                  {activeFinding.agent_reasoning}
                </div>
              </div>

              {activeFinding.fp_reason_category && (
                <div className="text-xs bg-emerald-50/70 border border-emerald-200 rounded-md p-3 text-emerald-900">
                  <div className="font-semibold">
                    误报归因：{FP_REASON_LABELS[activeFinding.fp_reason_category]?.label}
                  </div>
                  <div className="mt-1 text-emerald-800">{activeFinding.triage_note}</div>
                  {activeFinding.inherited_from_scan_id && (
                    <div className="mt-1 font-mono text-[11px] text-emerald-700">
                      自动继承自历史扫描：{activeFinding.inherited_from_scan_id}
                    </div>
                  )}
                </div>
              )}

              {activeFinding.dts_ticket && (
                <div className="text-xs bg-blue-50/60 border border-blue-200 rounded-md p-3">
                  <div className="flex items-center justify-between">
                    <span className="font-mono font-semibold text-blue-800 flex items-center gap-1.5">
                      <Ticket className="w-3.5 h-3.5" />
                      {activeFinding.dts_ticket.ticket_key}
                    </span>
                    <span className="font-mono text-blue-700">
                      {activeFinding.dts_ticket.priority} · {activeFinding.dts_ticket.status}
                    </span>
                  </div>
                  <div className="mt-1 text-slate-700">
                    指派人：{activeFinding.dts_ticket.assignee} · 创建于{' '}
                    {formatShortTime(activeFinding.dts_ticket.created_at)}
                  </div>
                </div>
              )}

              {/* Action Buttons */}
              <div className="pt-2 border-t border-slate-200 flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  disabled={submitting || !canTriageActive}
                  title={
                    canTriageActive
                      ? undefined
                      : '仅该仓库研发/安全责任人或安全管理员可执行研判确认'
                  }
                  onClick={() => handleConfirmTp(activeFinding)}
                  className="px-3.5 py-2 text-xs font-medium bg-red-600 text-white rounded-md hover:bg-red-700 disabled:opacity-50 disabled:cursor-not-allowed transition-colors whitespace-nowrap"
                >
                  确认真实漏洞
                </button>
                <button
                  type="button"
                  disabled={submitting || !canTriageActive}
                  title={
                    canTriageActive
                      ? undefined
                      : '仅该仓库研发/安全责任人或安全管理员可标记误报'
                  }
                  onClick={() => openFpModal(false)}
                  className="px-3.5 py-2 text-xs font-medium bg-slate-100 text-slate-800 border border-slate-200 rounded-md hover:bg-slate-200 disabled:opacity-50 disabled:cursor-not-allowed transition-colors whitespace-nowrap"
                >
                  标记为误报 (自动继承)
                </button>
                {!activeFinding.dts_ticket && (
                  <button
                    type="button"
                    disabled={submitting || !canTriageActive}
                    title={
                      canTriageActive
                        ? undefined
                        : '仅该仓库研发/安全责任人或安全管理员可提交 DTS'
                    }
                    onClick={() => openDtsModal(false)}
                    className="px-3.5 py-2 text-xs font-medium bg-blue-600 text-white rounded-md hover:bg-blue-700 disabled:opacity-50 disabled:cursor-not-allowed transition-colors whitespace-nowrap"
                  >
                    提交 DTS 问题单
                  </button>
                )}
              </div>
            </div>
          ) : (
            <div className="py-20 text-center text-sm text-slate-400">
              请在左侧列表选择一条扫描问题进行代码审计与研判。
            </div>
          )}
        </div>
      </div>

      {/* FP Classification Modal */}
      {fpModalOpen && (
        <div className="fixed inset-0 z-50 bg-slate-900/40 flex items-center justify-center p-4">
          <div className="bg-white border border-slate-200 rounded-lg max-w-lg w-full p-6 space-y-4">
            <h3 className="text-base font-semibold text-slate-900">
              {isBatchFp ? `批量标记 ${checkedIds.size} 条为误报` : '标记误报并写入指纹继承台账'}
            </h3>
            <p className="text-xs text-slate-500">
              确认误报后，系统将保存该问题的语义指纹与误报归因分类。下次扫描命中相同指纹时自动继承豁免，并反哺{' '}
              secguard-clang Skills 演进与策略调优。
            </p>

            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1.5">
                误报归因分类 (fp_reason_category)
              </label>
              <select
                value={fpCategory}
                onChange={(e) => setFpCategory(e.target.value as FpReasonCategory)}
                className="w-full text-sm border border-slate-200 rounded-md px-3 py-2 bg-white"
              >
                {(Object.keys(FP_REASON_LABELS) as FpReasonCategory[]).map((key) => (
                  <option key={key} value={key}>
                    {FP_REASON_LABELS[key].label}
                  </option>
                ))}
              </select>
              <p className="text-[11px] text-slate-500 mt-1">
                {FP_REASON_LABELS[fpCategory].description}
              </p>
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1.5">
                研判确认人
              </label>
              <input
                type="text"
                value={fpActor}
                onChange={(e) => setFpActor(e.target.value)}
                className="w-full text-sm border border-slate-200 rounded-md px-3 py-2"
              />
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1.5">
                误报依据说明
              </label>
              <textarea
                rows={3}
                value={fpNote}
                onChange={(e) => setFpNote(e.target.value)}
                placeholder="例如：SECGUARD_ASSERT 宏在 release 编译选项下已保证指针非空..."
                className="w-full text-sm border border-slate-200 rounded-md px-3 py-2"
              />
            </div>

            <div className="flex justify-end gap-2 pt-2">
              <button
                type="button"
                onClick={() => setFpModalOpen(false)}
                className="px-4 py-2 text-xs font-medium text-slate-700 border border-slate-200 rounded-md hover:bg-slate-50"
              >
                取消
              </button>
              <button
                type="button"
                disabled={submitting}
                onClick={submitFp}
                className="px-4 py-2 text-xs font-medium bg-slate-900 text-white rounded-md hover:bg-slate-800 disabled:opacity-50"
              >
                确认误报并记录指纹
              </button>
            </div>
          </div>
        </div>
      )}

      {/* DTS Ticket Creation Modal */}
      {dtsModalOpen && (
        <div className="fixed inset-0 z-50 bg-slate-900/40 flex items-center justify-center p-4">
          <div className="bg-white border border-slate-200 rounded-lg max-w-lg w-full p-6 space-y-4">
            <h3 className="text-base font-semibold text-slate-900">
              {isBatchDts ? `批量提交 ${checkedIds.size} 张 DTS 缺陷单` : '创建 DTS 缺陷管理系统问题单'}
            </h3>

            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">
                  DTS 项目模块 Key
                </label>
                <input
                  type="text"
                  value={dtsProjectKey}
                  onChange={(e) => setDtsProjectKey(e.target.value)}
                  className="w-full text-sm font-mono border border-slate-200 rounded-md px-3 py-1.5"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">
                  问题单指派责任人
                </label>
                <input
                  type="text"
                  value={dtsAssignee}
                  onChange={(e) => setDtsAssignee(e.target.value)}
                  placeholder="默认取仓库责任人"
                  className="w-full text-sm border border-slate-200 rounded-md px-3 py-1.5"
                />
              </div>
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1">缺陷优先级</label>
              <select
                value={dtsPriority}
                onChange={(e) => setDtsPriority(e.target.value as 'P0' | 'P1' | 'P2' | 'P3')}
                className="w-full text-sm border border-slate-200 rounded-md px-3 py-1.5 bg-white"
              >
                <option value="P0">P0 - 阻断级 (Critical)</option>
                <option value="P1">P1 - 严重级 (High)</option>
                <option value="P2">P2 - 一般级 (Medium)</option>
                <option value="P3">P3 - 提示级 (Low)</option>
              </select>
            </div>

            {!isBatchDts && (
              <>
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">问题单标题</label>
                  <input
                    type="text"
                    value={dtsTitle}
                    onChange={(e) => setDtsTitle(e.target.value)}
                    className="w-full text-sm border border-slate-200 rounded-md px-3 py-1.5"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">缺陷描述</label>
                  <textarea
                    rows={4}
                    value={dtsDesc}
                    onChange={(e) => setDtsDesc(e.target.value)}
                    className="w-full text-xs font-mono border border-slate-200 rounded-md px-3 py-2"
                  />
                </div>
              </>
            )}

            <div className="flex justify-end gap-2 pt-2">
              <button
                type="button"
                onClick={() => setDtsModalOpen(false)}
                className="px-4 py-2 text-xs font-medium text-slate-700 border border-slate-200 rounded-md hover:bg-slate-50"
              >
                取消
              </button>
              <button
                type="button"
                disabled={submitting}
                onClick={submitDts}
                className="px-4 py-2 text-xs font-medium bg-blue-600 text-white rounded-md hover:bg-blue-700 disabled:opacity-50"
              >
                确认提单至 DTS
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
