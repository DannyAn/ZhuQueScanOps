import { GitBranch, Play, Upload } from 'lucide-react';
import { useEffect, useState } from 'react';
import { api } from '../lib/api';
import { useAuth } from '../lib/auth';
import { validateCommitSha } from '../lib/validation';
import type { RepoMatrixRow, ScanRun } from '../shared/types';
import { PaginationBar, usePagination } from './PaginationBar';
import { formatShortTime } from './StatusText';

interface Props {
  selectedVersion: string;
  matrix: RepoMatrixRow[];
  recentScans: ScanRun[];
  onDataChanged: () => void;
  onNotify: (msg: string, isError?: boolean) => void;
}

export function SarifPrecheckView({
  selectedVersion,
  matrix,
  recentScans,
  onDataChanged,
  onNotify,
}: Props) {
  const { permissions, canExecuteRepo } = useAuth();
  const [targetRepoId, setTargetRepoId] = useState(matrix[0]?.id || '');
  const [commitSha, setCommitSha] = useState('a94f3c2d81e0b77c45f21a9d001e84b761c39a12');
  const [sarifFile, setSarifFile] = useState<File | null>(null);
  const [uploading, setUploading] = useState(false);
  const [lastUploadResult, setLastUploadResult] = useState<{
    total_reported: number;
    inherited_fp_count: number;
    new_open_count: number;
    fixed_count: number;
    auto_dts_count: number;
  } | null>(null);

  const [probeLiveGit, setProbeLiveGit] = useState(false);
  const [changedRatio, setChangedRatio] = useState(0.15);
  const [prechecking, setPrechecking] = useState(false);
  const [precheckSummary, setPrecheckSummary] = useState<{
    checked_count: number;
    skipped_count: number;
    scanned_count: number;
    estimated_tokens_saved: number;
  } | null>(null);

  const activeRepoId = targetRepoId || matrix[0]?.id || '';
  const canExecuteActiveRepo = canExecuteRepo(activeRepoId);
  const canRunPrecheck = permissions.can_execute_any_scan || permissions.owned_repo_count > 0;
  const pagination = usePagination(recentScans, 10);
  useEffect(() => {
    pagination.resetPage();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [selectedVersion]);

  const handleUploadSarif = async () => {
    if (!activeRepoId) {
      onNotify('请先选择目标仓库分支', true);
      return;
    }
    if (!sarifFile) {
      onNotify('请选择 .sarif 文件，或点击“生成含已知误报的测试 SARIF”', true);
      return;
    }
    if (!/\.(sarif|json)$/i.test(sarifFile.name)) {
      onNotify('仅支持上传 .sarif 或 .json 格式的扫描结果文件。', true);
      return;
    }
    if (sarifFile.size > 15 * 1024 * 1024) {
      onNotify('SARIF 文件体积超过 15MB 上限，请先精简或压缩后再上传。', true);
      return;
    }
    const shaErr = validateCommitSha(commitSha, false);
    if (shaErr) {
      onNotify(shaErr, true);
      return;
    }
    setUploading(true);
    try {
      const fd = new FormData();
      fd.append('repo_branch_id', activeRepoId);
      fd.append('commit_sha', commitSha.trim() || 'manual-ci-commit');
      fd.append('trigger_mode', 'MANUAL_UPLOAD');
      fd.append('file', sarifFile);
      const res = await api.uploadSarifFile(fd);
      setLastUploadResult({
        total_reported: res.scan_run.total_reported,
        inherited_fp_count: res.inherited_fp_count,
        new_open_count: res.new_open_count,
        fixed_count: res.fixed_count,
        auto_dts_count: res.auto_dts_count,
      });
      onNotify(
        `SARIF 入库成功：继承误报 ${res.inherited_fp_count} 条，新增待确认 ${res.new_open_count} 条`,
      );
      onDataChanged();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'SARIF 上传失败', true);
    } finally {
      setUploading(false);
    }
  };

  const handleTestFpInheritance = async () => {
    if (!activeRepoId) return;
    setUploading(true);
    try {
      const existing = await api.getFindings({
        repo_branch_id: activeRepoId,
        limit: 50,
      });
      const fpItems = existing.findings.filter(
        (f) => f.status === 'CONFIRMED_FP' || f.status === 'INHERITED_FP',
      );
      const targetRepo = matrix.find((r) => r.id === activeRepoId);

      const sampleSarif = {
        $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json',
        version: '2.1.0',
        runs: [
          {
            tool: {
              driver: {
                name: 'secguard-clang',
                version: '1.4.0',
              },
            },
            results: [
              ...fpItems.map((f) => ({
                ruleId: f.rule_id,
                level: f.severity === 'CRITICAL' || f.severity === 'HIGH' ? 'error' : 'warning',
                message: { text: f.message },
                partialFingerprints: {
                  secguardSemanticHash: f.fingerprint,
                },
                locations: [
                  {
                    physicalLocation: {
                      artifactLocation: { uri: f.file_path },
                      region: {
                        startLine: f.start_line + 3,
                        endLine: f.end_line + 3,
                        snippet: { text: f.code_snippet },
                      },
                    },
                    logicalLocations: [{ name: f.function_name }],
                  },
                ],
                properties: {
                  severity: f.severity,
                  agentReasoning: f.agent_reasoning,
                },
              })),
              {
                ruleId: 'secguard.oob-write',
                level: 'error',
                message: {
                  text: `[新引入缺陷] ${targetRepo?.repo_name || 'repo'} 新提交中存在未校验长度的 memcpy 拷贝`,
                },
                locations: [
                  {
                    physicalLocation: {
                      artifactLocation: { uri: 'src/net/rx_ring_parser.c' },
                      region: {
                        startLine: 118,
                        endLine: 121,
                        snippet: {
                          text: 'memcpy(frame_slot, pkt->raw, pkt->len); /* unchecked pkt->len */',
                        },
                      },
                    },
                    logicalLocations: [{ name: 'ingest_rx_ring_slot' }],
                  },
                ],
                properties: {
                  severity: 'CRITICAL',
                  agentReasoning:
                    'secguard-clang 跨过程分析确认 pkt->len 未经 <= MAX_SLOT_BYTES 检查直接写入固定长度栈数组。',
                },
              },
            ],
          },
        ],
      };

      const blob = new Blob([JSON.stringify(sampleSarif, null, 2)], { type: 'application/json' });
      const fd = new FormData();
      fd.append('repo_branch_id', activeRepoId);
      fd.append('commit_sha', `${Math.random().toString(16).slice(2, 10)}e4b89c112a98`);
      fd.append('trigger_mode', 'CI_PUSH');
      fd.append('file', blob, 'result.sarif');

      const res = await api.uploadSarifFile(fd);
      setLastUploadResult({
        total_reported: res.scan_run.total_reported,
        inherited_fp_count: res.inherited_fp_count,
        new_open_count: res.new_open_count,
        fixed_count: res.fixed_count,
        auto_dts_count: res.auto_dts_count,
      });
      onNotify(
        `误报继承验证成功：重放 ${res.scan_run.total_reported} 条结果，自动继承豁免 ${res.inherited_fp_count} 条历史误报，检出新增 ${res.new_open_count} 条`,
      );
      onDataChanged();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : '测试验证失败', true);
    } finally {
      setUploading(false);
    }
  };

  const handleRunPrecheck = async () => {
    setPrechecking(true);
    try {
      const res = await api.runPrecheckBatch({
        version_code: selectedVersion || undefined,
        repo_branch_ids: permissions.can_execute_any_scan
          ? undefined
          : permissions.executable_repo_ids,
        probe_live_git: probeLiveGit,
        changed_ratio: probeLiveGit ? undefined : changedRatio,
      });
      setPrecheckSummary({
        checked_count: res.checked_count,
        skipped_count: res.skipped_count,
        scanned_count: res.scanned_count,
        estimated_tokens_saved: res.estimated_tokens_saved,
      });
      onNotify(
        `${probeLiveGit ? '真实 Git 探测' : 'Git 预检'}完成：检查 ${res.checked_count} 个分支，跳过无变更 ${res.skipped_count} 个，触发增量扫描 ${res.scanned_count} 个`,
      );
      onDataChanged();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : '预检执行失败', true);
    } finally {
      setPrechecking(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Card 1: Git Pre-Check Scheduler */}
        <section className="bg-white border border-slate-200 rounded-lg p-5 space-y-4">
          <div className="flex items-start justify-between gap-3">
            <div>
              <h3 className="text-base font-semibold text-slate-900">
                Git 变更预检调度 (Skip-If-Unchanged)
              </h3>
              <p className="text-xs text-slate-500 mt-1">
                定时任务触发扫描前先执行 git ls-remote 比对 RepoBranch.last_commit_sha，无新 Commit 直接跳过以节省 AI Token 与编译算力。
              </p>
            </div>
            <GitBranch className="w-5 h-5 text-slate-400 shrink-0" />
          </div>

          <div className="bg-slate-50 border border-slate-200 rounded-md p-3.5 space-y-3 text-xs">
            <div className="flex items-center justify-between">
              <span className="text-slate-600">当前调度版本范围</span>
              <span className="font-mono font-semibold text-slate-900">
                {selectedVersion || '全部版本'} ({matrix.length} 个仓库分支)
              </span>
            </div>
            <div className="flex items-center justify-between gap-3">
              <span className="text-slate-600">预检探测模式</span>
              <select
                value={probeLiveGit ? 'LIVE_GIT' : 'SIMULATED'}
                onChange={(e) => setProbeLiveGit(e.target.value === 'LIVE_GIT')}
                className="border border-slate-200 rounded px-2 py-1 bg-white text-slate-800"
              >
                <option value="SIMULATED">内网隔离仿真比对</option>
                <option value="LIVE_GIT">真实 Git / GitHub ls-remote 探测</option>
              </select>
            </div>
            {!probeLiveGit ? (
              <div className="flex items-center justify-between gap-3">
                <span className="text-slate-600">模拟上游变更仓库比例</span>
                <select
                  value={changedRatio}
                  onChange={(e) => setChangedRatio(Number(e.target.value))}
                  className="border border-slate-200 rounded px-2 py-1 bg-white font-mono"
                >
                  <option value={0.1}>10% 仓库有新提交</option>
                  <option value={0.18}>18% 仓库有新提交</option>
                  <option value={0.35}>35% 仓库有新提交</option>
                </select>
              </div>
            ) : (
              <div className="text-[11px] text-slate-500 leading-relaxed">
                将使用服务端存储的 Git Token 执行 <span className="font-mono">git ls-remote</span> 探测远端真实分支 HEAD SHA 并更新基线。
              </div>
            )}
          </div>

          <button
            type="button"
            disabled={prechecking || !canRunPrecheck}
            title={
              canRunPrecheck
                ? undefined
                : '仅管理员、安全工程师或名下责任仓库所有者可执行预检'
            }
            onClick={handleRunPrecheck}
            className="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 text-xs font-medium bg-slate-900 text-white rounded-md hover:bg-slate-800 disabled:opacity-50 disabled:cursor-not-allowed transition-colors"
          >
            <Play className="w-3.5 h-3.5" />
            <span>
              {prechecking
                ? '正在比对 HEAD SHA...'
                : probeLiveGit
                  ? '立即执行真实 Git 远端分支探测'
                  : '立即执行仓库 Git 变更预检'}
            </span>
          </button>

          {precheckSummary && (
            <div className="grid grid-cols-4 gap-3 pt-3 border-t border-slate-200 text-xs">
              <div>
                <div className="text-slate-500">检查分支</div>
                <div className="font-mono tabular-nums text-base font-semibold text-slate-900 mt-0.5">
                  {precheckSummary.checked_count}
                </div>
              </div>
              <div>
                <div className="text-slate-500">无变更跳过</div>
                <div className="font-mono tabular-nums text-base font-semibold text-emerald-700 mt-0.5">
                  {precheckSummary.skipped_count}
                </div>
              </div>
              <div>
                <div className="text-slate-500">触发增量扫</div>
                <div className="font-mono tabular-nums text-base font-semibold text-blue-700 mt-0.5">
                  {precheckSummary.scanned_count}
                </div>
              </div>
              <div>
                <div className="text-slate-500">节省 Token</div>
                <div className="font-mono tabular-nums text-base font-semibold text-slate-900 mt-0.5">
                  {(precheckSummary.estimated_tokens_saved / 1000).toFixed(0)}k
                </div>
              </div>
            </div>
          )}
        </section>

        {/* Card 2: Dual-Mode SARIF Push & Inheritance Verification */}
        <section className="bg-white border border-slate-200 rounded-lg p-5 space-y-4">
          <div className="flex items-start justify-between gap-3">
            <div>
              <h3 className="text-base font-semibold text-slate-900">
                CI / 手动 SARIF 上传与误报继承验证
              </h3>
              <p className="text-xs text-slate-500 mt-1">
                接收 secguard-clang 产出的 .codeagent/secguard-clang/scans/latest/result.sarif，自动匹配历史误报指纹并关闭已修复项。
              </p>
            </div>
            <Upload className="w-5 h-5 text-slate-400 shrink-0" />
          </div>

          <div className="space-y-3 text-xs">
            <div>
              <label className="block font-medium text-slate-700 mb-1">目标仓库分支</label>
              <select
                value={activeRepoId}
                onChange={(e) => setTargetRepoId(e.target.value)}
                className="w-full border border-slate-200 rounded-md px-3 py-2 bg-white font-mono"
              >
                {matrix.map((r) => (
                  <option key={r.id} value={r.id}>
                    {r.repo_name} · {r.version_code} ({r.branch})
                  </option>
                ))}
              </select>
            </div>

            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="block font-medium text-slate-700 mb-1">Commit SHA</label>
                <input
                  type="text"
                  value={commitSha}
                  onChange={(e) => setCommitSha(e.target.value)}
                  className="w-full font-mono border border-slate-200 rounded-md px-3 py-1.5"
                />
              </div>
              <div>
                <label className="block font-medium text-slate-700 mb-1">选择 .sarif 文件</label>
                <input
                  type="file"
                  accept=".sarif,.json"
                  onChange={(e) => setSarifFile(e.target.files?.[0] || null)}
                  className="w-full text-xs text-slate-600 file:mr-2 file:py-1 file:px-2.5 file:rounded file:border file:border-slate-200 file:text-xs file:bg-slate-50"
                />
              </div>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              disabled={uploading || !canExecuteActiveRepo}
              title={
                canExecuteActiveRepo
                  ? undefined
                  : '仅目标仓库研发/安全责任人或安全管理员可上传 SARIF'
              }
              onClick={handleUploadSarif}
              className="px-4 py-2 text-xs font-medium bg-blue-600 text-white rounded-md hover:bg-blue-700 disabled:opacity-50 disabled:cursor-not-allowed transition-colors"
            >
              上传并解析 SARIF
            </button>
            <button
              type="button"
              disabled={uploading || !canExecuteActiveRepo}
              title={
                canExecuteActiveRepo
                  ? undefined
                  : '仅目标仓库研发/安全责任人或安全管理员可执行 CI 推送验证'
              }
              onClick={handleTestFpInheritance}
              className="px-4 py-2 text-xs font-medium border border-slate-200 bg-white text-slate-800 rounded-md hover:bg-slate-50 disabled:opacity-50 disabled:cursor-not-allowed transition-colors"
            >
              模拟 CI 推送 (含历史误报指纹重放)
            </button>
          </div>

          {lastUploadResult && (
            <div className="grid grid-cols-4 gap-3 pt-3 border-t border-slate-200 text-xs">
              <div>
                <div className="text-slate-500">SARIF 上报</div>
                <div className="font-mono tabular-nums text-base font-semibold text-slate-900 mt-0.5">
                  {lastUploadResult.total_reported}
                </div>
              </div>
              <div>
                <div className="text-slate-500">自动继承误报</div>
                <div className="font-mono tabular-nums text-base font-semibold text-emerald-700 mt-0.5">
                  {lastUploadResult.inherited_fp_count}
                </div>
              </div>
              <div>
                <div className="text-slate-500">新增待确认</div>
                <div className="font-mono tabular-nums text-base font-semibold text-amber-700 mt-0.5">
                  {lastUploadResult.new_open_count}
                </div>
              </div>
              <div>
                <div className="text-slate-500">自动闭环修复</div>
                <div className="font-mono tabular-nums text-base font-semibold text-slate-700 mt-0.5">
                  {lastUploadResult.fixed_count}
                </div>
              </div>
            </div>
          )}
        </section>
      </div>

      {/* Recent Scan Runs Table */}
      <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        <div className="px-4 py-3 border-b border-slate-200 flex items-center justify-between">
          <h3 className="text-sm font-semibold text-slate-900">近期扫描与预检流水记录</h3>
          <span className="text-xs text-slate-500 font-mono tabular-nums">
            最近 {recentScans.length} 条记录
          </span>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-200 bg-slate-50/70 text-[11px] font-semibold text-slate-500">
                <th className="py-2.5 px-4">时间</th>
                <th className="py-2.5 px-3">仓库 / 版本</th>
                <th className="py-2.5 px-3">触发模式</th>
                <th className="py-2.5 px-3">Commit</th>
                <th className="py-2.5 px-3">执行结论与继承摘要</th>
                <th className="py-2.5 px-4 text-right">耗时</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 text-xs">
              {pagination.pagedItems.map((run) => (
                <tr key={run.id} className="hover:bg-slate-50/80">
                  <td className="py-2.5 px-4 font-mono text-slate-500 whitespace-nowrap">
                    {formatShortTime(run.created_at)}
                  </td>
                  <td className="py-2.5 px-3 whitespace-nowrap">
                    <span className="font-mono font-semibold text-slate-900">{run.repo_name}</span>
                    <span className="text-slate-400"> · </span>
                    <span className="font-mono text-slate-600">{run.version_code}</span>
                  </td>
                  <td className="py-2.5 px-3 font-mono whitespace-nowrap">
                    <span
                      className={
                        run.status === 'SKIPPED_UNCHANGED'
                          ? 'text-slate-500'
                          : run.trigger_mode === 'CI_PUSH'
                            ? 'text-blue-700'
                            : 'text-emerald-700'
                      }
                    >
                      {run.trigger_mode}
                    </span>
                  </td>
                  <td className="py-2.5 px-3 font-mono text-slate-600 whitespace-nowrap">
                    {run.commit_sha.slice(0, 8)}
                  </td>
                  <td className="py-2.5 px-3 text-slate-700">{run.summary_note}</td>
                  <td className="py-2.5 px-4 text-right font-mono tabular-nums text-slate-500 whitespace-nowrap">
                    {(run.duration_ms / 1000).toFixed(2)}s
                  </td>
                </tr>
              ))}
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
