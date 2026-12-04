import { Copy, Download, FileCode2, Search, SlidersHorizontal, X } from 'lucide-react';
import { useCallback, useEffect, useMemo, useState } from 'react';
import { api } from '../lib/api';
import { useAuth } from '../lib/auth';
import {
  FP_REASON_LABELS,
  SKILL_DOMAIN_LABELS,
  type FpLedgerEntry,
  type FpReasonCategory,
  type RuleAnalyticsRow,
  type SkillDomainCategory,
  type SkillExecutionMode,
} from '../shared/types';
import { PaginationBar, usePagination } from './PaginationBar';
import { formatShortTime } from './StatusText';

interface Props {
  selectedVersion: string;
  mode?: 'false-positives' | 'effectiveness';
  onNotify: (msg: string, isError?: boolean) => void;
  onNavigateConfig?: () => void;
}

const MODE_LABELS: Record<SkillExecutionMode, { label: string; cls: string }> = {
  ENFORCED: { label: '已启用', cls: 'text-emerald-700 font-semibold' },
  SHADOW: { label: '仅观察', cls: 'text-amber-700 font-semibold' },
  DISABLED: { label: '已停用', cls: 'text-slate-400 font-medium' },
};

const FEEDBACK_LAYER_HINTS: Record<FpReasonCategory, string> = {
  macro_contract: 'Layer 1 · sgre 断言宏假设扩充',
  custom_allocator: 'Layer 1 + Layer 2 · 自定义内存池符号契约注册',
  hardware_mmio: 'Layer 1 · sgre 对 hal/drv 物理寄存器路径白名单剪枝',
  unreachable_branch: 'Layer 1 · sgre 结合 compile_commands.json 宏分支裁剪',
  caller_invariant: 'Layer 2 · AI Agent Cross-TU 上下文不变量注入',
  sanitized_upstream: 'Layer 2 · Skill Sanitizer 净化签名负样本记忆',
  other: 'Layer 2 · SKILL.md Prompt Few-Shot 案例增量微调',
};

const DOMAIN_ORDER: SkillDomainCategory[] = [
  'MEMORY_SAFETY',
  'BOUNDS_ARITHMETIC',
  'CONCURRENCY_SIGNAL',
  'INJECTION_CRYPTO',
  'CONTRACT_RESOURCE',
];

const LEGACY_RULE_ALIAS_TO_SKILL: Record<string, string> = {
  'secguard.oob-write': 'out-of-bounds',
  'secguard.oob-read': 'out-of-bounds',
  'oob-write': 'out-of-bounds',
  'oob-read': 'out-of-bounds',
  'secguard.uninit-var': 'uninit',
  'uninit-var': 'uninit',
  'secguard.lock-mismatch': 'deadlock',
  'lock-mismatch': 'deadlock',
  'secguard.cmd-injection': 'injection',
  'cmd-injection': 'injection',
};

function resolveSkillIdFromRule(ruleId: string): string {
  const raw = (ruleId || '').trim().toLowerCase();
  if (!raw) return '';
  if (LEGACY_RULE_ALIAS_TO_SKILL[raw]) return LEGACY_RULE_ALIAS_TO_SKILL[raw];
  const stripped = raw.startsWith('secguard.') ? raw.slice('secguard.'.length) : raw;
  return LEGACY_RULE_ALIAS_TO_SKILL[stripped] || stripped;
}

function buildPerSkillMarkdown(params: {
  skill: RuleAnalyticsRow;
  mode: SkillExecutionMode;
  threshold: number;
  exemptMacros: string[];
  promptHint: string;
  relatedFpEntries: FpLedgerEntry[];
}): string {
  const { skill, mode, threshold, exemptMacros, promptHint, relatedFpEntries } = params;
  const macrosLine =
    exemptMacros.length > 0 ? exemptMacros.map((m) => `\`${m}\``).join('、') : '暂无额外豁免宏';

  const fpLines =
    relatedFpEntries.length > 0
      ? relatedFpEntries.slice(0, 5).map((e) => {
          const catLabel = FP_REASON_LABELS[e.fp_reason_category]?.label || e.fp_reason_category;
          return `- **[${catLabel}]** \`${e.repo_name}\` · \`${e.file_path}\` (\`${e.function_name}()\`): ${e.triage_note || '确认属于静态路径误报，应结合上下文契约排除。'} *(已自动继承拦截 ${e.hit_count} 次)*`;
        })
      : ['- 暂无已沉淀历史误报条目，按默认两层研判策略执行。'];

  return `---
name: ${skill.skill_id}
description: ${skill.skill_name}（${skill.summary}）
metadata:
  sarif_rule_id: ${skill.rule_id}
  domain: ${skill.domain}
  cwe: [${skill.cwe_ids.join(', ')}]
  default_severity: ${skill.default_severity}
  policy_mode: ${mode}
  confidence_threshold: ${threshold.toFixed(2)}
---

# ${skill.skill_id} · ${skill.skill_name}

## 1. Layer 1 · sgre (SecGuard Repository Fact Engine) 前置过滤约定
- **AST 与仓库事实提取**：${skill.treesitter_stage}
- **sgre 前置安全/豁免宏**：${macrosLine}

## 2. Layer 2 · AI Coding Agent 研判兜底契约
- **默认研判要求**：${skill.agent_skill_stage}
- **上报置信度门槛**：仅当 AI 研判真实可达性置信度 >= \`${threshold.toFixed(2)}\` 时输出高可信告警（当前策略状态：\`${mode}\`）。
- **项目级补充研判约束**：
  ${promptHint.trim() || '暂无额外补充约束，沿用默认语义契约。'}

## 3. 从朱雀 ScanOps 误报台账沉淀的负样本排除（False-Positive Exclusions）
> 当候选代码命中以下已确认误报模式或前置不变量时，Agent 应优先结合上下文排除，避免重复误报：

${fpLines.join('\n')}
`;
}

export function RuleAnalyticsView({
  selectedVersion,
  mode = 'effectiveness',
  onNotify,
  onNavigateConfig,
}: Props) {
  const { permissions } = useAuth();
  const [skills, setSkills] = useState<RuleAnalyticsRow[]>([]);
  const [fpLedger, setFpLedger] = useState<FpLedgerEntry[]>([]);
  const [loading, setLoading] = useState(true);

  const [domainFilter, setDomainFilter] = useState<SkillDomainCategory | 'ALL'>('ALL');
  const [modeFilter, setModeFilter] = useState<SkillExecutionMode | 'ALL'>('ALL');
  const [skillSearch, setSkillSearch] = useState('');
  const [fpSearch, setFpSearch] = useState('');

  // Skill Policy + Per-Skill SKILL.md Modal
  const [editingSkill, setEditingSkill] = useState<RuleAnalyticsRow | null>(null);
  const [modalTab, setModalTab] = useState<'policy' | 'skillmd'>('policy');
  const [editMode, setEditMode] = useState<SkillExecutionMode>('ENFORCED');
  const [editThreshold, setEditThreshold] = useState('0.78');
  const [editMacrosText, setEditMacrosText] = useState('');
  const [editPromptHint, setEditPromptHint] = useState('');
  const [savingSkill, setSavingSkill] = useState(false);

  const loadSkillsData = useCallback(async () => {
    setLoading(true);
    try {
      const skillsRes = await api.getSkills(selectedVersion || undefined);
      setSkills(skillsRes.skills);
      setFpLedger(skillsRes.fp_ledger);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : '加载 AI Agent Skills 治理数据失败', true);
    } finally {
      setLoading(false);
    }
  }, [selectedVersion, onNotify]);

  useEffect(() => {
    void loadSkillsData();
  }, [loadSkillsData]);

  const domainCounts = useMemo(() => {
    const map = new Map<SkillDomainCategory, number>();
    for (const d of DOMAIN_ORDER) map.set(d, 0);
    for (const s of skills) {
      map.set(s.domain, (map.get(s.domain) || 0) + 1);
    }
    return map;
  }, [skills]);

  const summaryStats = useMemo(() => {
    const enforced = skills.filter((s) => s.mode === 'ENFORCED').length;
    const shadow = skills.filter((s) => s.mode === 'SHADOW').length;
    const disabled = skills.filter((s) => s.mode === 'DISABLED').length;
    const activeDetecting = skills.filter((s) => s.total_findings > 0).length;
    const totalFindings = skills.reduce((acc, s) => acc + s.total_findings, 0);
    const totalFpInherited = fpLedger.reduce((acc, e) => acc + e.hit_count, 0);
    return {
      totalSkills: skills.length,
      enforced,
      shadow,
      disabled,
      activeDetecting,
      totalFindings,
      totalFpInherited,
    };
  }, [skills, fpLedger]);

  const filteredSkills = useMemo(() => {
    const q = skillSearch.trim().toLowerCase();
    return skills.filter((s) => {
      if (domainFilter !== 'ALL' && s.domain !== domainFilter) return false;
      if (modeFilter !== 'ALL' && s.mode !== modeFilter) return false;
      if (!q) return true;
      return (
        s.skill_id.toLowerCase().includes(q) ||
        s.skill_name.toLowerCase().includes(q) ||
        s.rule_id.toLowerCase().includes(q) ||
        s.cwe_ids.some((c) => c.toLowerCase().includes(q)) ||
        s.summary.toLowerCase().includes(q)
      );
    });
  }, [skills, domainFilter, modeFilter, skillSearch]);

  const fpCategoryStats = useMemo(() => {
    const counts = new Map<FpReasonCategory, number>();
    let total = 0;
    for (const r of skills) {
      for (const b of r.category_breakdown) {
        counts.set(b.category, (counts.get(b.category) || 0) + b.count);
        total += b.count;
      }
    }
    return Array.from(counts.entries())
      .map(([category, count]) => ({
        category,
        count,
        pct: total > 0 ? Math.round((count / total) * 100) : 0,
      }))
      .sort((a, b) => b.count - a.count);
  }, [skills]);

  const filteredLedger = useMemo(() => {
    const q = fpSearch.trim().toLowerCase();
    if (!q) return fpLedger;
    return fpLedger.filter(
      (e) =>
        e.repo_name.toLowerCase().includes(q) ||
        e.rule_id.toLowerCase().includes(q) ||
        e.fingerprint.toLowerCase().includes(q) ||
        e.file_path.toLowerCase().includes(q) ||
        e.fp_reason_category.toLowerCase().includes(q),
    );
  }, [fpLedger, fpSearch]);

  const skillsPag = usePagination(filteredSkills, 15);
  const ledgerPag = usePagination(filteredLedger, 15);

  useEffect(() => {
    skillsPag.resetPage();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [selectedVersion, domainFilter, modeFilter, skillSearch]);

  useEffect(() => {
    ledgerPag.resetPage();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [selectedVersion, fpSearch]);

  const openSkillEditor = (skill: RuleAnalyticsRow, initialTab: 'policy' | 'skillmd' = 'policy') => {
    setEditingSkill(skill);
    setModalTab(initialTab);
    setEditMode(skill.mode);
    setEditThreshold(skill.confidence_threshold.toFixed(2));
    setEditMacrosText(skill.treesitter_exempt_macros.join(', '));
    setEditPromptHint(skill.custom_prompt_hint);
  };

  const generatedSkillMd = useMemo(() => {
    if (!editingSkill) return '';
    const macros = editMacrosText
      .split(/[,，\n]+/)
      .map((m) => m.trim())
      .filter(Boolean);
    const parsedThreshold = Number(editThreshold);
    const threshold =
      !Number.isNaN(parsedThreshold) && parsedThreshold >= 0.5 && parsedThreshold <= 0.99
        ? parsedThreshold
        : editingSkill.confidence_threshold;

    const relatedFpEntries = fpLedger.filter(
      (entry) => resolveSkillIdFromRule(entry.rule_id) === editingSkill.skill_id,
    );

    return buildPerSkillMarkdown({
      skill: editingSkill,
      mode: editMode,
      threshold,
      exemptMacros: macros,
      promptHint: editPromptHint,
      relatedFpEntries,
    });
  }, [editingSkill, editMode, editThreshold, editMacrosText, editPromptHint, fpLedger]);

  const handleSaveSkillPolicy = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!editingSkill) return;
    const thresholdNum = Number(editThreshold);
    if (Number.isNaN(thresholdNum) || thresholdNum < 0.5 || thresholdNum > 0.99) {
      onNotify('置信度阈值必须在 0.50 至 0.99 之间', true);
      return;
    }

    setSavingSkill(true);
    try {
      const macros = editMacrosText
        .split(/[,，\n]+/)
        .map((m) => m.trim())
        .filter(Boolean);

      await api.updateSkillPolicy(editingSkill.skill_id, {
        mode: editMode,
        confidence_threshold: thresholdNum,
        treesitter_exempt_macros: macros,
        custom_prompt_hint: editPromptHint,
      });

      onNotify(`已更新 Skill「${editingSkill.skill_id}」策略并记录审计日志`);
      setEditingSkill(null);
      await loadSkillsData();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : '保存 Skill 策略失败', true);
    } finally {
      setSavingSkill(false);
    }
  };

  const copySkillMd = async () => {
    if (!editingSkill || !generatedSkillMd) return;
    try {
      await navigator.clipboard.writeText(generatedSkillMd);
      onNotify(`已复制 skills/${editingSkill.skill_id}/SKILL.md 内容到剪贴板`);
    } catch {
      onNotify('复制失败，请手动选中复制', true);
    }
  };

  const downloadSkillMd = () => {
    if (!editingSkill || !generatedSkillMd) return;
    const blob = new Blob([generatedSkillMd], { type: 'text/markdown;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${editingSkill.skill_id}-SKILL.md`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-6">
      {/* 1. Skill Catalog & Dual-Layer Policy */}
      {mode === 'effectiveness' && (
        <>
          {/* 4-Column Architectural KPI Strip */}
          <section className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
            <div className="bg-white border border-slate-200 rounded-lg p-4">
              <div className="text-xs font-medium text-slate-500">已纳管 Agent Skills</div>
              <div className="mt-1.5 flex items-baseline gap-2">
                <span className="text-2xl font-semibold font-mono tabular-nums text-slate-900">
                  {summaryStats.totalSkills}
                </span>
                <span className="text-xs text-slate-500">个独立 SKILL.md 目录</span>
              </div>
              <div className="mt-2 text-[11px] text-slate-500 font-mono tabular-nums">
                已启用 {summaryStats.enforced} · 仅观察 {summaryStats.shadow} · 停用{' '}
                {summaryStats.disabled}
              </div>
            </div>

            <div className="bg-white border border-slate-200 rounded-lg p-4">
              <div className="text-xs font-medium text-slate-500">Layer 1 · sgre 过滤引擎</div>
              <div className="mt-1.5 text-sm font-semibold text-slate-900 font-mono">
                SGRE 仓库事实引擎
              </div>
              <div className="mt-2 text-[11px] text-slate-500">
                Go + tree-sitter-c 实现事实提取、断言宏与 MMIO 路径前置剪枝
              </div>
            </div>

            <div className="bg-white border border-slate-200 rounded-lg p-4">
              <div className="text-xs font-medium text-slate-500">Layer 2 · 语义研判兜底</div>
              <div className="mt-1.5 text-sm font-semibold text-slate-900">
                AI Agent SKILL.md 推理
              </div>
              <div className="mt-2 text-[11px] text-slate-500 font-mono tabular-nums">
                当前版本命中 {summaryStats.activeDetecting} 项 Skill · 累计检出{' '}
                {summaryStats.totalFindings} 条
              </div>
            </div>

            <div className="bg-white border border-slate-200 rounded-lg p-4">
              <div className="text-xs font-medium text-slate-500">误报记忆反哺闭环</div>
              <div className="mt-1.5 flex items-baseline gap-2">
                <span className="text-2xl font-semibold font-mono tabular-nums text-emerald-700">
                  {fpLedger.length}
                </span>
                <span className="text-xs text-slate-500">条指纹记忆</span>
              </div>
              <div className="mt-2 text-[11px] text-slate-500 font-mono tabular-nums">
                累计自动继承拦截 {summaryStats.totalFpInherited} 次重复误报
              </div>
            </div>
          </section>

          {/* Skill Catalog Table */}
          <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
            <div className="p-4 border-b border-slate-200 space-y-3">
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div>
                  <h3 className="text-base font-semibold text-slate-900">
                    secguard-clang Skills 目录与双层检测策略
                  </h3>
                  <p className="text-xs text-slate-500 mt-0.5">
                    每个 Skill 对应仓库独立目录 <span className="font-mono text-slate-700">skills/&lt;skill-id&gt;/SKILL.md</span>；平台按「Layer 1 sgre 前置过滤 → Layer 2 SKILL.md 语义研判」聚合误报率，并支持逐 Skill 生成 <span className="font-mono text-slate-700">SKILL.md</span> 负样本排除片段。
                  </p>
                </div>

                <div className="flex flex-wrap items-center gap-2">
                  <select
                    value={modeFilter}
                    onChange={(e) => setModeFilter(e.target.value as SkillExecutionMode | 'ALL')}
                    aria-label="按执行模式筛选"
                    className="text-xs border border-slate-200 rounded-md px-2.5 py-1.5 bg-white text-slate-700"
                  >
                    <option value="ALL">全部策略状态</option>
                    <option value="ENFORCED">已启用 (ENFORCED)</option>
                    <option value="SHADOW">仅观察 (SHADOW)</option>
                    <option value="DISABLED">已停用 (DISABLED)</option>
                  </select>

                  <div className="relative">
                    <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
                    <input
                      type="text"
                      value={skillSearch}
                      onChange={(e) => setSkillSearch(e.target.value)}
                      placeholder="搜索 Skill、CWE 或 rule_id..."
                      className="pl-8 pr-3 py-1.5 text-xs border border-slate-200 rounded-md w-60 focus:outline-none focus:border-blue-600"
                    />
                  </div>

                  {onNavigateConfig && (
                    <button
                      type="button"
                      onClick={onNavigateConfig}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium border border-slate-200 rounded-md bg-white text-slate-800 hover:bg-slate-50 whitespace-nowrap"
                    >
                      <FileCode2 className="w-3.5 h-3.5 text-[#C9372C]" />
                      <span>插件配置 (secguard.toml)</span>
                    </button>
                  )}
                </div>
              </div>

              {/* Domain Segmented Filter Tabs */}
              <div className="flex flex-wrap items-center gap-1 p-1 bg-slate-100 rounded-md w-fit">
                <button
                  type="button"
                  onClick={() => setDomainFilter('ALL')}
                  className={`px-2.5 py-1 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 ${
                    domainFilter === 'ALL'
                      ? 'bg-white text-slate-900 shadow-xs'
                      : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  全部 Skills ({skills.length})
                </button>
                {DOMAIN_ORDER.map((domain) => (
                  <button
                    key={domain}
                    type="button"
                    onClick={() => setDomainFilter(domain)}
                    className={`px-2.5 py-1 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 ${
                      domainFilter === domain
                        ? 'bg-white text-slate-900 shadow-xs'
                        : 'text-slate-600 hover:text-slate-900'
                    }`}
                  >
                    {SKILL_DOMAIN_LABELS[domain].shortLabel} ({domainCounts.get(domain) || 0})
                  </button>
                ))}
              </div>
            </div>

            {loading ? (
              <div className="p-6 space-y-3">
                <div className="h-10 bg-slate-100 rounded animate-pulse" />
                <div className="h-10 bg-slate-100 rounded animate-pulse" />
                <div className="h-10 bg-slate-100 rounded animate-pulse" />
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse">
                  <thead>
                    <tr className="border-b border-slate-200 bg-slate-50/70 text-[11px] font-semibold text-slate-500">
                      <th className="py-2.5 px-4">Skill 目录 / SARIF 映射</th>
                      <th className="py-2.5 px-3">双层检测机制 (sgre 前置过滤 → SKILL.md 研判)</th>
                      <th className="py-2.5 px-3 text-right whitespace-nowrap">检出 / TP / 误报</th>
                      <th className="py-2.5 px-3 whitespace-nowrap">误报率与主要归因</th>
                      <th className="py-2.5 px-3 whitespace-nowrap">执行策略</th>
                      <th className="py-2.5 px-4 text-right whitespace-nowrap">操作</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100 text-xs">
                    {skillsPag.pagedItems.map((r) => {
                      const modeMeta = MODE_LABELS[r.mode] || MODE_LABELS.ENFORCED;
                      const fpTotal = r.confirmed_fp_count + r.inherited_fp_count;
                      return (
                        <tr key={r.skill_id} className="hover:bg-slate-50/80 align-top">
                          <td className="py-3 px-4 min-w-[220px]">
                            <div className="font-mono font-semibold text-slate-900">
                              {r.skill_id}/SKILL.md
                            </div>
                            <div className="text-slate-700 font-medium mt-0.5">{r.skill_name}</div>
                            <div className="text-[11px] text-slate-500 mt-1 font-mono">
                              {SKILL_DOMAIN_LABELS[r.domain]?.shortLabel}
                              {' · '}
                              {r.cwe_ids.join('/') || r.rule_id}
                              {' · '}
                              {r.default_severity}
                            </div>
                          </td>

                          <td className="py-3 px-3 min-w-[300px] max-w-md space-y-1">
                            <div className="text-slate-600 leading-relaxed">
                              <span className="font-mono text-[11px] text-slate-800 font-semibold">
                                L1 sgre:
                              </span>{' '}
                              {r.treesitter_stage}
                            </div>
                            <div className="text-slate-600 leading-relaxed">
                              <span className="font-mono text-[11px] text-slate-800 font-semibold">
                                L2 研判:
                              </span>{' '}
                              {r.agent_skill_stage}
                            </div>
                            {r.treesitter_exempt_macros.length > 0 && (
                              <div className="text-[11px] text-slate-500 font-mono">
                                豁免宏: {r.treesitter_exempt_macros.join(' · ')}
                              </div>
                            )}
                          </td>

                          <td className="py-3 px-3 text-right font-mono tabular-nums whitespace-nowrap">
                            {r.total_findings > 0 ? (
                              <div>
                                <span className="text-slate-900 font-semibold">
                                  {r.total_findings}
                                </span>
                                <span className="text-slate-400"> / </span>
                                <span className="text-red-700 font-medium">
                                  {r.confirmed_tp_count}
                                </span>
                                <span className="text-slate-400"> / </span>
                                <span className="text-emerald-700 font-medium">{fpTotal}</span>
                              </div>
                            ) : (
                              <span className="text-slate-400">0 / 0 / 0</span>
                            )}
                            <div className="text-[11px] text-slate-400 mt-0.5">
                              待确认 {r.open_count}
                            </div>
                          </td>

                          <td className="py-3 px-3 min-w-[180px]">
                            <div className="flex items-center justify-between gap-2 font-mono tabular-nums">
                              <span
                                className={`font-semibold ${
                                  r.fp_rate >= 45
                                    ? 'text-amber-700'
                                    : r.total_findings > 0
                                      ? 'text-slate-800'
                                      : 'text-slate-400'
                                }`}
                              >
                                {r.total_findings > 0 ? `${r.fp_rate}%` : '—'}
                              </span>
                              {r.top_fp_category && (
                                <span className="text-[11px] text-slate-500">
                                  {r.top_fp_category}
                                </span>
                              )}
                            </div>
                            {r.category_breakdown.length > 0 ? (
                              <div className="mt-1.5 space-y-1">
                                {r.category_breakdown.slice(0, 2).map((cat) => (
                                  <div key={cat.category}>
                                    <div className="h-1 bg-slate-100 rounded-full overflow-hidden">
                                      <div
                                        className="h-full bg-slate-800 rounded-full"
                                        style={{ width: `${cat.percentage}%` }}
                                      />
                                    </div>
                                  </div>
                                ))}
                                <div className="text-[11px] text-slate-500 line-clamp-2">
                                  {r.tuning_recommendation}
                                </div>
                              </div>
                            ) : (
                              <div className="text-[11px] text-slate-400 mt-1">
                                {r.tuning_recommendation}
                              </div>
                            )}
                          </td>

                          <td className="py-3 px-3 whitespace-nowrap">
                            <div className={modeMeta.cls}>{modeMeta.label}</div>
                            <div className="text-[11px] text-slate-500 font-mono tabular-nums mt-0.5">
                              阈值 ≥ {r.confidence_threshold.toFixed(2)}
                            </div>
                            <div className="text-[11px] text-slate-400 mt-0.5">{r.rule_id}</div>
                          </td>

                          <td className="py-3 px-4 text-right whitespace-nowrap">
                            <div className="inline-flex items-center gap-1.5">
                              <button
                                type="button"
                                disabled={!permissions.can_manage_skills}
                                title={
                                  permissions.can_manage_skills
                                    ? undefined
                                    : '调整 Skill 双层检测策略需管理员或安全工程师权限'
                                }
                                onClick={() => openSkillEditor(r, 'policy')}
                                className="inline-flex items-center gap-1 px-2.5 py-1 text-xs font-medium border border-slate-200 rounded-md text-slate-700 hover:bg-slate-100 hover:text-slate-900 transition-colors whitespace-nowrap shrink-0 disabled:opacity-40 disabled:cursor-not-allowed"
                              >
                                <SlidersHorizontal className="w-3.5 h-3.5" />
                                <span>策略</span>
                              </button>
                              <button
                                type="button"
                                onClick={() => openSkillEditor(r, 'skillmd')}
                                className="inline-flex items-center gap-1 px-2.5 py-1 text-xs font-medium border border-slate-200 rounded-md text-slate-700 hover:bg-slate-100 hover:text-slate-900 transition-colors whitespace-nowrap shrink-0 font-mono"
                              >
                                <FileCode2 className="w-3.5 h-3.5" />
                                <span>SKILL.md</span>
                              </button>
                            </div>
                          </td>
                        </tr>
                      );
                    })}
                    {filteredSkills.length === 0 && (
                      <tr>
                        <td colSpan={6} className="py-10 text-center text-xs text-slate-500">
                          没有匹配的 secguard-clang Skill，请调整域筛选或搜索关键词。
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>
            )}

            <PaginationBar
              total={skillsPag.total}
              page={skillsPag.page}
              pageSize={skillsPag.pageSize}
              onPageChange={skillsPag.setPage}
              onPageSizeChange={skillsPag.setPageSize}
              pageSizeOptions={[10, 15, 30]}
            />
          </section>
        </>
      )}

      {/* 2. FP Attribution & Context Memory Ledger */}
      {mode === 'false-positives' && (
        <div className="space-y-5">
          <section className="bg-white border border-slate-200 rounded-lg p-5 space-y-3">
            <div>
              <h3 className="text-sm font-semibold text-slate-900">
                误报归因分类与双层反哺映射 ({selectedVersion || '全部版本'})
              </h3>
              <p className="text-xs text-slate-500 mt-0.5">
                人工研判标记的误报归因会同步驱动 Layer 1（sgre 前置过滤与宏/路径剪枝）与 Layer 2（各独立 SKILL.md 负样本排除清单演进）。
              </p>
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-4">
              {fpCategoryStats.map((item) => (
                <div key={item.category} className="border border-slate-200 rounded-md p-3">
                  <div className="flex items-center justify-between text-xs">
                    <span className="font-mono font-semibold text-slate-900">{item.category}</span>
                    <span className="font-mono tabular-nums text-slate-700">
                      {item.count} 条 ({item.pct}%)
                    </span>
                  </div>
                  <div className="text-[11px] text-slate-500 mt-1">
                    {FP_REASON_LABELS[item.category]?.description}
                  </div>
                  <div className="text-[11px] text-slate-700 font-medium mt-1.5">
                    {FEEDBACK_LAYER_HINTS[item.category]}
                  </div>
                  <div className="h-1.5 bg-slate-100 rounded-full overflow-hidden mt-2">
                    <div
                      className="h-full bg-slate-800 rounded-full"
                      style={{ width: `${item.pct}%` }}
                    />
                  </div>
                </div>
              ))}
            </div>
          </section>

          <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
            <div className="px-4 py-3 border-b border-slate-200 flex flex-wrap items-center justify-between gap-3">
              <div>
                <h3 className="text-sm font-semibold text-slate-900">
                  误报指纹记忆台账 (FP Fingerprint Ledger)
                </h3>
                <span className="text-xs text-slate-500 font-mono tabular-nums">
                  共 {filteredLedger.length} 条已沉淀豁免指纹 · 跨版本/跨提交自动继承
                </span>
              </div>
              <div className="relative">
                <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
                <input
                  type="text"
                  value={fpSearch}
                  onChange={(e) => setFpSearch(e.target.value)}
                  placeholder="搜索指纹、仓库、Skill/规则或归因..."
                  className="pl-8 pr-3 py-1.5 text-xs border border-slate-200 rounded-md w-64 focus:outline-none focus:border-blue-600"
                />
              </div>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-slate-200 bg-slate-50/70 text-[11px] font-semibold text-slate-500">
                    <th className="py-2 px-4">语义指纹</th>
                    <th className="py-2 px-3">仓库 / 映射规则</th>
                    <th className="py-2 px-3">位置</th>
                    <th className="py-2 px-3">误报归因</th>
                    <th className="py-2 px-3 text-right">累计继承命中</th>
                    <th className="py-2 px-4 text-right">确认人 / 最近命中</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 text-xs">
                  {ledgerPag.pagedItems.map((entry) => (
                    <tr key={entry.id} className="hover:bg-slate-50/80">
                      <td className="py-2.5 px-4 font-mono text-slate-700">{entry.fingerprint}</td>
                      <td className="py-2.5 px-3">
                        <span className="font-mono font-semibold text-slate-900">
                          {entry.repo_name}
                        </span>
                        <span className="text-slate-400"> · </span>
                        <span className="font-mono text-slate-600">{entry.rule_id}</span>
                      </td>
                      <td className="py-2.5 px-3 font-mono text-slate-600">
                        {entry.file_path} · {entry.function_name}()
                      </td>
                      <td className="py-2.5 px-3 text-slate-700">
                        {FP_REASON_LABELS[entry.fp_reason_category]?.label ||
                          entry.fp_reason_category}
                      </td>
                      <td className="py-2.5 px-3 text-right font-mono tabular-nums font-semibold text-emerald-700">
                        {entry.hit_count} 次
                      </td>
                      <td className="py-2.5 px-4 text-right text-slate-500 whitespace-nowrap">
                        {entry.triaged_by.split(' ')[0]} ·{' '}
                        <span className="font-mono">{formatShortTime(entry.last_inherited_at)}</span>
                      </td>
                    </tr>
                  ))}
                  {filteredLedger.length === 0 && (
                    <tr>
                      <td colSpan={6} className="py-10 text-center text-xs text-slate-500">
                        没有匹配的误报指纹记录。
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
            <PaginationBar
              total={ledgerPag.total}
              page={ledgerPag.page}
              pageSize={ledgerPag.pageSize}
              onPageChange={ledgerPag.setPage}
              onPageSizeChange={ledgerPag.setPageSize}
            />
          </section>
        </div>
      )}

      {/* Per-Skill Dual-Layer Policy & SKILL.md Modal */}
      {editingSkill && (
        <div
          className="fixed inset-0 z-50 bg-slate-900/45 flex items-center justify-center p-4"
          role="dialog"
          aria-modal="true"
          aria-labelledby="skill-tuning-title"
        >
          <div className="bg-white border border-slate-200 rounded-lg max-w-2xl w-full overflow-hidden">
            <div className="px-5 py-4 border-b border-slate-200 flex items-start justify-between gap-4">
              <div>
                <h3 id="skill-tuning-title" className="text-base font-semibold text-slate-900">
                  {editingSkill.skill_name} ·{' '}
                  <span className="font-mono">skills/{editingSkill.skill_id}/SKILL.md</span>
                </h3>
                <p className="text-xs text-slate-500 mt-0.5">
                  {SKILL_DOMAIN_LABELS[editingSkill.domain]?.label} · SARIF 映射{' '}
                  <span className="font-mono">{editingSkill.rule_id}</span>
                </p>
              </div>
              <button
                type="button"
                onClick={() => setEditingSkill(null)}
                aria-label="关闭对话框"
                className="p-1.5 text-slate-400 hover:text-slate-700 rounded-md"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            {/* Modal Sub-Tabs: Policy Tuning vs. SKILL.md Synthesis */}
            <div className="px-5 pt-3 border-b border-slate-200 flex items-center gap-5 bg-slate-50/70">
              <button
                type="button"
                onClick={() => setModalTab('policy')}
                className={`pb-2.5 text-xs border-b-2 transition-colors whitespace-nowrap shrink-0 ${
                  modalTab === 'policy'
                    ? 'border-[#C9372C] text-slate-900 font-semibold'
                    : 'border-transparent text-slate-500 hover:text-slate-800'
                }`}
              >
                双层策略调优
              </button>
              <button
                type="button"
                onClick={() => setModalTab('skillmd')}
                className={`pb-2.5 text-xs border-b-2 transition-colors whitespace-nowrap shrink-0 font-mono ${
                  modalTab === 'skillmd'
                    ? 'border-[#C9372C] text-slate-900 font-semibold'
                    : 'border-transparent text-slate-500 hover:text-slate-800'
                }`}
              >
                SKILL.md 演进片段预览
              </button>
            </div>

            {modalTab === 'policy' ? (
              <form onSubmit={handleSaveSkillPolicy} className="p-5 space-y-4 text-xs">
                <div className="bg-slate-50 border border-slate-200 rounded-md p-3.5 space-y-2">
                  <div>
                    <span className="font-mono font-semibold text-slate-800">
                      Layer 1 · sgre 前置过滤机制：
                    </span>
                    <span className="text-slate-600">{editingSkill.treesitter_stage}</span>
                  </div>
                  <div>
                    <span className="font-mono font-semibold text-slate-800">
                      Layer 2 · AI Agent 语义研判：
                    </span>
                    <span className="text-slate-600">{editingSkill.agent_skill_stage}</span>
                  </div>
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                  <div>
                    <label className="block font-medium text-slate-700 mb-1.5">执行模式</label>
                    <select
                      value={editMode}
                      onChange={(e) => setEditMode(e.target.value as SkillExecutionMode)}
                      className="w-full border border-slate-200 rounded-md px-3 py-2 bg-white text-slate-900"
                    >
                      <option value="ENFORCED">已启用 (ENFORCED · 正常阻断与提单)</option>
                      <option value="SHADOW">仅观察 (SHADOW · 仅记账统计不自动提单)</option>
                      <option value="DISABLED">已停用 (DISABLED · 初筛后跳过 Agent 调用)</option>
                    </select>
                  </div>

                  <div>
                    <label className="block font-medium text-slate-700 mb-1.5">
                      AI Agent 研判置信度阈值 (0.50 - 0.99)
                    </label>
                    <input
                      type="number"
                      min="0.50"
                      max="0.99"
                      step="0.01"
                      value={editThreshold}
                      onChange={(e) => setEditThreshold(e.target.value)}
                      className="w-full font-mono tabular-nums border border-slate-200 rounded-md px-3 py-2 text-slate-900"
                    />
                  </div>
                </div>

                <div>
                  <label className="block font-medium text-slate-700 mb-1.5">
                    Layer 1 · sgre 前置豁免宏/符号（逗号分隔）
                  </label>
                  <input
                    type="text"
                    value={editMacrosText}
                    onChange={(e) => setEditMacrosText(e.target.value)}
                    placeholder="例如：SECGUARD_ASSERT, BUG_ON, RTOS_ASSERT"
                    className="w-full font-mono border border-slate-200 rounded-md px-3 py-2 text-slate-900"
                  />
                  <p className="text-[11px] text-slate-500 mt-1">
                    在 sgre（SecGuard Repository Fact Engine）前置过滤阶段直接剪枝安全前置或不可达保护，减少无效 AI Agent Token 消耗。
                  </p>
                </div>

                <div>
                  <label className="block font-medium text-slate-700 mb-1.5">
                    Layer 2 · SKILL.md 补充研判约束 (Prompt Hint)
                  </label>
                  <textarea
                    rows={3}
                    value={editPromptHint}
                    onChange={(e) => setEditPromptHint(e.target.value)}
                    placeholder="输入面向该 Skill 的项目自定义研判约束、内存池契约或误报排除原则..."
                    className="w-full border border-slate-200 rounded-md px-3 py-2 text-slate-900 leading-relaxed"
                  />
                </div>

                <div className="pt-2 border-t border-slate-200 flex items-center justify-between gap-3">
                  <span className="text-[11px] text-slate-400">
                    最近更新：{editingSkill.updated_by} · {formatShortTime(editingSkill.updated_at)}
                  </span>
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      onClick={() => setModalTab('skillmd')}
                      className="px-3 py-2 text-xs font-medium border border-slate-200 rounded-md text-slate-700 hover:bg-slate-50 whitespace-nowrap"
                    >
                      预览 SKILL.md
                    </button>
                    <button
                      type="button"
                      onClick={() => setEditingSkill(null)}
                      className="px-4 py-2 text-xs font-medium border border-slate-200 rounded-md text-slate-700 hover:bg-slate-50 whitespace-nowrap"
                    >
                      取消
                    </button>
                    <button
                      type="submit"
                      disabled={savingSkill || !permissions.can_manage_skills}
                      className="px-4 py-2 text-xs font-medium bg-[#0F172A] text-white rounded-md hover:bg-slate-800 disabled:opacity-50 disabled:cursor-not-allowed whitespace-nowrap"
                    >
                      {savingSkill ? '保存中...' : '保存策略'}
                    </button>
                  </div>
                </div>
              </form>
            ) : (
              <div className="p-5 space-y-3 text-xs">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <p className="text-slate-600">
                    以下内容由当前策略参数与{' '}
                    <span className="font-mono text-slate-900">{editingSkill.skill_id}</span>{' '}
                    已确认误报台账实时合成，可直接合入{' '}
                    <span className="font-mono text-slate-900">
                      skills/{editingSkill.skill_id}/SKILL.md
                    </span>
                    。
                  </p>
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      onClick={copySkillMd}
                      className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium border border-slate-200 rounded-md text-slate-700 hover:bg-slate-50 whitespace-nowrap"
                    >
                      <Copy className="w-3.5 h-3.5" />
                      <span>复制内容</span>
                    </button>
                    <button
                      type="button"
                      onClick={downloadSkillMd}
                      className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium bg-[#0F172A] text-white rounded-md hover:bg-slate-800 whitespace-nowrap"
                    >
                      <Download className="w-3.5 h-3.5" />
                      <span>下载 SKILL.md</span>
                    </button>
                  </div>
                </div>

                <pre className="p-4 bg-slate-900 text-slate-100 text-xs font-mono rounded-md overflow-x-auto max-h-[360px] leading-relaxed whitespace-pre-wrap">
                  {generatedSkillMd}
                </pre>

                <div className="pt-2 border-t border-slate-200 flex items-center justify-end gap-2">
                  <button
                    type="button"
                    onClick={() => setModalTab('policy')}
                    className="px-4 py-2 text-xs font-medium border border-slate-200 rounded-md text-slate-700 hover:bg-slate-50 whitespace-nowrap"
                  >
                    返回策略配置
                  </button>
                  <button
                    type="button"
                    onClick={() => setEditingSkill(null)}
                    className="px-4 py-2 text-xs font-medium bg-[#0F172A] text-white rounded-md hover:bg-slate-800 whitespace-nowrap"
                  >
                    关闭
                  </button>
                </div>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
