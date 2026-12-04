import {
  AlertTriangle,
  CheckCircle2,
  Code2,
  Copy,
  Download,
  Layers,
  Plus,
  SlidersHorizontal,
  Trash2,
} from 'lucide-react';
import { useMemo, useState } from 'react';
import {
  SECGUARD_DETECTOR_IDS,
  SECGUARD_SKILL_IDS,
  type SecguardTomlPresetId,
  createPresetTomlStructured,
  parseSecguardToml,
  serializeSecguardToml,
  structuredCloneConfig,
} from '../shared/secguardToml';
import type { SecguardTomlScope, SecguardTomlStructured } from '../shared/types';

export type EditorTab = 'visual' | 'raw' | 'merged';

interface Props {
  scopeType: SecguardTomlScope;
  scopeLabel: string;
  targetPath: string;
  structured: SecguardTomlStructured;
  rawToml: string;
  readOnly?: boolean;
  baselineStructured?: SecguardTomlStructured;
  mergedPreview?: {
    effective_toml: string;
    overridden_keys: string[];
  };
  onChange: (next: {
    structured: SecguardTomlStructured;
    rawToml: string;
    syntaxValid: boolean;
    syntaxErrors: string[];
  }) => void;
  onNotify?: (msg: string, isError?: boolean) => void;
}

function splitCsvOrLines(text: string): string[] {
  return text
    .split(/[\n,，]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

function parseIntList(text: string): number[] {
  const nums = text
    .split(/[\s,，]+/)
    .map((s) => Number.parseInt(s.trim(), 10))
    .filter((n) => Number.isInteger(n) && n >= 0 && n <= 32);
  return Array.from(new Set(nums)).sort((a, b) => a - b);
}

export function SecguardTomlEditorPane({
  scopeType,
  scopeLabel,
  targetPath,
  structured,
  rawToml,
  readOnly = false,
  baselineStructured,
  mergedPreview,
  onChange,
  onNotify,
}: Props) {
  const [activeTab, setActiveTab] = useState<EditorTab>('visual');
  const [typeFilter, setTypeFilter] = useState('');

  // Inline add states for map sections
  const [newIterMacro, setNewIterMacro] = useState('');
  const [newIterIndices, setNewIterIndices] = useState('1');
  const [newTruncFunc, setNewTruncFunc] = useState('');
  const [newTruncCapIdx, setNewTruncCapIdx] = useState('1');

  const syntaxCheck = useMemo(() => parseSecguardToml(rawToml), [rawToml]);

  const emitFromStructured = (next: SecguardTomlStructured) => {
    const serialized = serializeSecguardToml(next, { scopeType, scopeLabel });
    onChange({
      structured: next,
      rawToml: serialized,
      syntaxValid: true,
      syntaxErrors: [],
    });
  };

  const handleRawChange = (nextRaw: string) => {
    const parsed = parseSecguardToml(nextRaw);
    onChange({
      structured: parsed.valid ? parsed.structured : structured,
      rawToml: nextRaw,
      syntaxValid: parsed.valid,
      syntaxErrors: parsed.errors,
    });
  };

  const handleTabSwitch = (nextTab: EditorTab) => {
    if (nextTab === 'visual' && activeTab === 'raw') {
      if (!syntaxCheck.valid) {
        onNotify?.(`TOML 语法尚有错误，请先修正：${syntaxCheck.errors[0]}`, true);
        return;
      }
      onChange({
        structured: syntaxCheck.structured,
        rawToml,
        syntaxValid: true,
        syntaxErrors: [],
      });
    } else if (nextTab === 'raw' && activeTab === 'visual') {
      const serialized = serializeSecguardToml(structured, { scopeType, scopeLabel });
      onChange({
        structured,
        rawToml: serialized,
        syntaxValid: true,
        syntaxErrors: [],
      });
    }
    setActiveTab(nextTab);
  };

  const applyPreset = (presetId: SecguardTomlPresetId) => {
    if (readOnly) return;
    const preset = createPresetTomlStructured(presetId);
    emitFromStructured(preset);
    const labelMap: Record<SecguardTomlPresetId, string> = {
      generic: '标准默认基线',
      large_repo_budget: '大仓内存/并发预算 (1700+ 文件)',
      kernel_driver: '内核 / HAL 驱动仓模板',
      net_protocol: '网络协议与加解密栈模板',
    };
    onNotify?.(`已加载「${labelMap[presetId]}」，请点击保存生效`);
  };

  const fillEmptyFromBaseline = () => {
    if (readOnly || !baselineStructured) return;
    const next = structuredCloneConfig(structured);
    const base = baselineStructured;
    if (next.trusted_macros.names.length === 0) next.trusted_macros.names = [...base.trusted_macros.names];
    if (Object.keys(next.iterator_macros.macros).length === 0) {
      next.iterator_macros.macros = { ...base.iterator_macros.macros };
    }
    if (next.banned_functions.names.length === 0) next.banned_functions.names = [...base.banned_functions.names];
    if (next.exclude.paths.length === 0) next.exclude.paths = [...base.exclude.paths];
    if (next.disabled_types.types.length === 0) next.disabled_types.types = [...base.disabled_types.types];
    if (next.allocators.names.length === 0) next.allocators.names = [...base.allocators.names];
    if (next.deallocators.names.length === 0) next.deallocators.names = [...base.deallocators.names];
    if (next.ownership_transfer_calls.names.length === 0) {
      next.ownership_transfer_calls.names = [...base.ownership_transfer_calls.names];
    }
    if (next.nullability.non_null_returns.names.length === 0) {
      next.nullability.non_null_returns.names = [...base.nullability.non_null_returns.names];
    }
    if (Object.keys(next.integer_overflow.truncating_wrappers).length === 0) {
      next.integer_overflow.truncating_wrappers = { ...base.integer_overflow.truncating_wrappers };
    }
    if (next.uninit.initialization_macros.length === 0) {
      next.uninit.initialization_macros = [...base.uninit.initialization_macros];
    }
    if (next.scan.skip_detectors.length === 0) next.scan.skip_detectors = [...base.scan.skip_detectors];
    emitFromStructured(next);
    onNotify?.('已用用户级基线补全当前空白配置章节（防止整文件覆盖时丢失全局契约）');
  };

  const copyToml = async () => {
    const text = activeTab === 'merged' && mergedPreview ? mergedPreview.effective_toml : rawToml;
    try {
      await navigator.clipboard.writeText(text);
      onNotify?.(`已复制 ${targetPath} 内容到剪贴板`);
    } catch {
      onNotify?.('复制失败，请手动全选复制', true);
    }
  };

  const downloadToml = () => {
    const text = activeTab === 'merged' && mergedPreview ? mergedPreview.effective_toml : rawToml;
    const blob = new Blob([text], { type: 'application/toml;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'secguard.toml';
    a.click();
    URL.revokeObjectURL(url);
  };

  const toggleDisabledType = (typeId: string) => {
    if (readOnly) return;
    const next = structuredCloneConfig(structured);
    if (next.disabled_types.types.includes(typeId)) {
      next.disabled_types.types = next.disabled_types.types.filter((t) => t !== typeId);
    } else {
      next.disabled_types.types.push(typeId);
    }
    emitFromStructured(next);
  };

  const toggleSkipDetector = (detId: string) => {
    if (readOnly) return;
    const next = structuredCloneConfig(structured);
    if (next.scan.skip_detectors.includes(detId)) {
      next.scan.skip_detectors = next.scan.skip_detectors.filter((d) => d !== detId);
    } else {
      next.scan.skip_detectors.push(detId);
    }
    emitFromStructured(next);
  };

  const addIteratorMacro = () => {
    if (readOnly) return;
    const name = newIterMacro.trim();
    if (!name || !/^[a-zA-Z_][a-zA-Z0-9_]*$/.test(name)) {
      onNotify?.('请输入合法的 C 宏名称（如 SAMPLE_Scan）', true);
      return;
    }
    const indices = parseIntList(newIterIndices);
    if (indices.length === 0) {
      onNotify?.('请填写 0-based 迭代器参数下标（例如 1 或 0, 1）', true);
      return;
    }
    const next = structuredCloneConfig(structured);
    next.iterator_macros.macros[name] = indices;
    emitFromStructured(next);
    setNewIterMacro('');
    setNewIterIndices('1');
  };

  const removeIteratorMacro = (macroName: string) => {
    if (readOnly) return;
    const next = structuredCloneConfig(structured);
    delete next.iterator_macros.macros[macroName];
    emitFromStructured(next);
  };

  const addTruncatingWrapper = () => {
    if (readOnly) return;
    const fn = newTruncFunc.trim();
    if (!fn || !/^[a-zA-Z_][a-zA-Z0-9_]*$/.test(fn)) {
      onNotify?.('请输入合法的函数名（如 nlog_syslog_add_pri）', true);
      return;
    }
    const capIdx = Number.parseInt(newTruncCapIdx.trim(), 10);
    if (!Number.isInteger(capIdx) || capIdx < 0 || capIdx > 32) {
      onNotify?.('容量实参下标必须为 0 至 32 之间的整数', true);
      return;
    }
    const next = structuredCloneConfig(structured);
    next.integer_overflow.truncating_wrappers[fn] = capIdx;
    emitFromStructured(next);
    setNewTruncFunc('');
    setNewTruncCapIdx('1');
  };

  const removeTruncatingWrapper = (fnName: string) => {
    if (readOnly) return;
    const next = structuredCloneConfig(structured);
    delete next.integer_overflow.truncating_wrappers[fnName];
    emitFromStructured(next);
  };

  const filteredTypes = useMemo(() => {
    const q = typeFilter.trim().toLowerCase();
    if (!q) return SECGUARD_SKILL_IDS;
    return SECGUARD_SKILL_IDS.filter((id) => id.includes(q));
  }, [typeFilter]);

  const iterEntries = Object.entries(structured.iterator_macros.macros);
  const truncEntries = Object.entries(structured.integer_overflow.truncating_wrappers);

  return (
    <div className="space-y-4">
      {/* Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-3 pb-3 border-b border-slate-200">
        <div className="flex items-center gap-1 p-1 bg-slate-100 rounded-md">
          <button
            type="button"
            onClick={() => handleTabSwitch('visual')}
            className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded whitespace-nowrap transition-colors ${
              activeTab === 'visual'
                ? 'bg-white text-slate-900 shadow-xs'
                : 'text-slate-600 hover:text-slate-900'
            }`}
          >
            <SlidersHorizontal className="w-3.5 h-3.5" />
            <span>可视化表单</span>
          </button>
          <button
            type="button"
            onClick={() => handleTabSwitch('raw')}
            className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded whitespace-nowrap transition-colors ${
              activeTab === 'raw'
                ? 'bg-white text-slate-900 shadow-xs'
                : 'text-slate-600 hover:text-slate-900'
            }`}
          >
            <Code2 className="w-3.5 h-3.5" />
            <span>secguard.toml 源码</span>
            {!syntaxCheck.valid && (
              <span className="text-[10px] font-mono text-red-600 font-semibold">ERR</span>
            )}
          </button>
          {mergedPreview && (
            <button
              type="button"
              onClick={() => handleTabSwitch('merged')}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded whitespace-nowrap transition-colors ${
                activeTab === 'merged'
                  ? 'bg-white text-slate-900 shadow-xs'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              <Layers className="w-3.5 h-3.5" />
              <span>容器生效预览</span>
              {mergedPreview.overridden_keys.length > 0 && (
                <span className="text-[10px] font-mono tabular-nums text-[#C9372C] font-semibold">
                  {mergedPreview.overridden_keys.length} 项差异
                </span>
              )}
            </button>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {!readOnly && activeTab !== 'merged' && (
            <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
              <span className="text-slate-400">模板:</span>
              <button
                type="button"
                onClick={() => applyPreset('generic')}
                className="px-2 py-1 border border-slate-200 rounded bg-white text-slate-700 hover:bg-slate-50 whitespace-nowrap"
              >
                标准默认
              </button>
              <button
                type="button"
                onClick={() => applyPreset('large_repo_budget')}
                className="px-2 py-1 border border-slate-200 rounded bg-white text-slate-700 hover:bg-slate-50 whitespace-nowrap"
              >
                大仓内存预算
              </button>
              <button
                type="button"
                onClick={() => applyPreset('kernel_driver')}
                className="px-2 py-1 border border-slate-200 rounded bg-white text-slate-700 hover:bg-slate-50 whitespace-nowrap"
              >
                内核/HAL 驱动
              </button>
              <button
                type="button"
                onClick={() => applyPreset('net_protocol')}
                className="px-2 py-1 border border-slate-200 rounded bg-white text-slate-700 hover:bg-slate-50 whitespace-nowrap"
              >
                网络协议栈
              </button>
              {baselineStructured && scopeType === 'REPO' && (
                <button
                  type="button"
                  onClick={fillEmptyFromBaseline}
                  className="px-2 py-1 border border-blue-200 rounded bg-blue-50/70 text-blue-800 hover:bg-blue-100/70 whitespace-nowrap"
                >
                  从用户基线补全空项
                </button>
              )}
            </div>
          )}

          <button
            type="button"
            onClick={() => void copyToml()}
            className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium border border-slate-200 rounded-md bg-white text-slate-700 hover:bg-slate-50 whitespace-nowrap"
          >
            <Copy className="w-3.5 h-3.5" />
            <span>复制</span>
          </button>
          <button
            type="button"
            onClick={downloadToml}
            className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium border border-slate-200 rounded-md bg-white text-slate-700 hover:bg-slate-50 whitespace-nowrap"
          >
            <Download className="w-3.5 h-3.5" />
            <span>下载 secguard.toml</span>
          </button>
        </div>
      </div>

      {/* Visual Form */}
      {activeTab === 'visual' && (
        <div className="space-y-4">
          {scopeType === 'REPO' && (
            <div className="px-3.5 py-2.5 rounded-md border border-slate-200 bg-slate-50/70 text-[11px] text-slate-600 leading-relaxed">
              遵循 <span className="font-mono text-slate-800">secguard</span> 官方规则：仓库级配置文件采用
              <span className="font-semibold text-slate-900"> 整文件覆盖语义</span>
              （命中后完全替代用户级 <span className="font-mono">~/.codeagent/secguard.toml</span>，不作字段合并）。若需保留个人或全局的宏/排除设置，可点击上方「从用户基线补全空项」。
            </div>
          )}

          {/* Card 1: [exclude] & [banned_functions] & [scan].skip_detectors */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            <div className="border border-slate-200 rounded-lg p-4 bg-white space-y-3">
              <div className="flex items-center justify-between border-b border-slate-100 pb-2">
                <div className="text-xs font-semibold font-mono text-slate-900">
                  [exclude] &amp; [banned_functions]
                </div>
                <span className="text-[11px] text-slate-500">索引排除目录与 CWE-676 禁用扩展</span>
              </div>

              <label className="block space-y-1 text-xs">
                <span className="text-[11px] font-medium text-slate-700">
                  索引阶段排除目录 ([exclude] paths，相对扫描目标解析)
                </span>
                <textarea
                  rows={2}
                  disabled={readOnly}
                  value={structured.exclude.paths.join(', ')}
                  onChange={(e) => {
                    const next = structuredCloneConfig(structured);
                    next.exclude.paths = splitCsvOrLines(e.target.value);
                    emitFromStructured(next);
                  }}
                  placeholder="./svc/src/bak/, src/generated, third_party/**"
                  className="w-full px-2.5 py-1.5 font-mono text-xs border border-slate-200 rounded bg-white disabled:bg-slate-50"
                />
                <span className="block text-[10px] text-slate-400">
                  在建立语义图之前整棵跳过（filepath.SkipDir），不进入检测器与收敛管线。
                </span>
              </label>

              <label className="block space-y-1 text-xs">
                <span className="text-[11px] font-medium text-slate-700">
                  追加企业自定义禁用函数 ([banned_functions] names)
                </span>
                <input
                  type="text"
                  disabled={readOnly}
                  value={structured.banned_functions.names.join(', ')}
                  onChange={(e) => {
                    const next = structuredCloneConfig(structured);
                    next.banned_functions.names = splitCsvOrLines(e.target.value);
                    emitFromStructured(next);
                  }}
                  placeholder="my_legacy_alloc, legacy_strcpy_wrapper"
                  className="w-full px-2.5 py-1.5 font-mono border border-slate-200 rounded bg-white disabled:bg-slate-50"
                />
                <span className="block text-[10px] text-slate-400">
                  追加至内置 CWE-676 分层禁用清单（strcpy / sprintf / gets 等已内建，此处仅追加企业私有函数）。
                </span>
              </label>
            </div>

            <div className="border border-slate-200 rounded-lg p-4 bg-white space-y-3">
              <div className="flex items-center justify-between border-b border-slate-100 pb-2">
                <div className="text-xs font-semibold font-mono text-slate-900">
                  [scan] skip_detectors
                </div>
                <span className="text-[11px] text-slate-500">
                  跳过指定证据检测器 ({structured.scan.skip_detectors.length} 项已跳过)
                </span>
              </div>

              <div className="text-[11px] text-slate-500">
                关闭指定阶段的事件生成，直接节省检测耗时（区别于 [disabled_types] 仅跳过收敛规划）：
              </div>

              <div className="flex flex-wrap gap-1.5 max-h-28 overflow-y-auto py-0.5">
                {SECGUARD_DETECTOR_IDS.map((det) => {
                  const skipped = structured.scan.skip_detectors.includes(det);
                  return (
                    <button
                      key={det}
                      type="button"
                      disabled={readOnly}
                      onClick={() => toggleSkipDetector(det)}
                      className={`px-2 py-1 rounded border text-[11px] font-mono transition-colors disabled:cursor-not-allowed ${
                        skipped
                          ? 'border-amber-300 bg-amber-50 text-amber-900 font-semibold'
                          : 'border-slate-200 bg-slate-50/70 text-slate-600 hover:bg-slate-100'
                      }`}
                    >
                      {skipped ? `跳过: ${det}` : det}
                    </button>
                  );
                })}
              </div>

              <label className="block space-y-1 text-xs">
                <span className="text-[11px] font-medium text-slate-600">
                  手动编辑列表（逗号分隔）
                </span>
                <input
                  type="text"
                  disabled={readOnly}
                  value={structured.scan.skip_detectors.join(', ')}
                  onChange={(e) => {
                    const next = structuredCloneConfig(structured);
                    next.scan.skip_detectors = splitCsvOrLines(e.target.value);
                    emitFromStructured(next);
                  }}
                  placeholder="unchecked_return, memory_leak"
                  className="w-full px-2.5 py-1.5 font-mono border border-slate-200 rounded bg-white disabled:bg-slate-50"
                />
              </label>
            </div>
          </div>

          {/* Card 2: [disabled_types] 29 Vulnerability Types */}
          <div className="border border-slate-200 rounded-lg p-4 bg-white space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-100 pb-2">
              <div>
                <div className="text-xs font-semibold font-mono text-slate-900">
                  [disabled_types] · 29 类 secguard types 扫描源头开关
                </div>
                <div className="text-[11px] text-slate-500 mt-0.5">
                  点击某项将其加入 <span className="font-mono">disabled_types.types</span>：收敛规划阶段跳过该类型、不产出 candidate，AI Agent Skill 自动不触发
                </div>
              </div>

              <div className="flex items-center gap-3 text-[11px] font-mono tabular-nums text-slate-600">
                <span>
                  启用 {SECGUARD_SKILL_IDS.length - structured.disabled_types.types.length}
                </span>
                <span className="text-[#C9372C] font-semibold">
                  关闭 {structured.disabled_types.types.length}
                </span>
                {!readOnly && structured.disabled_types.types.length > 0 && (
                  <button
                    type="button"
                    onClick={() => {
                      const next = structuredCloneConfig(structured);
                      next.disabled_types.types = [];
                      emitFromStructured(next);
                    }}
                    className="font-sans px-2 py-1 border border-slate-200 rounded bg-white hover:bg-slate-50 text-slate-700"
                  >
                    全部开启
                  </button>
                )}
                <input
                  type="text"
                  value={typeFilter}
                  onChange={(e) => setTypeFilter(e.target.value)}
                  placeholder="过滤漏洞类型..."
                  className="font-sans px-2.5 py-1 border border-slate-200 rounded text-xs w-40 focus:outline-none focus:border-slate-500"
                />
              </div>
            </div>

            <div className="grid grid-cols-2 sm:grid-cols-3 md:grid-cols-4 lg:grid-cols-5 gap-2">
              {filteredTypes.map((typeId) => {
                const disabled = structured.disabled_types.types.includes(typeId);
                return (
                  <button
                    key={typeId}
                    type="button"
                    disabled={readOnly}
                    onClick={() => toggleDisabledType(typeId)}
                    className={`flex items-center justify-between gap-1.5 px-2.5 py-1.5 rounded border text-left text-[11px] transition-colors disabled:cursor-not-allowed ${
                      disabled
                        ? 'border-red-200 bg-red-50/70 text-red-800'
                        : 'border-slate-200 bg-slate-50/60 text-slate-700 hover:bg-slate-100'
                    }`}
                  >
                    <span className="font-mono truncate">{typeId}</span>
                    <span className="text-[10px] font-semibold shrink-0">
                      {disabled ? '已关闭' : '开启'}
                    </span>
                  </button>
                );
              })}
            </div>
          </div>

          {/* Card 3: Macros ([trusted_macros], [uninit], [iterator_macros.macros]) */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            <div className="border border-slate-200 rounded-lg p-4 bg-white space-y-3">
              <div className="flex items-center justify-between border-b border-slate-100 pb-2">
                <div className="text-xs font-semibold font-mono text-slate-900">
                  [trusted_macros] &amp; [uninit]
                </div>
                <span className="text-[11px] text-slate-500">树外宏白名单（精度前置优化）</span>
              </div>

              <label className="block space-y-1 text-xs">
                <span className="text-[11px] font-medium text-slate-700">
                  可信访问宏白名单 ([trusted_macros] names)
                </span>
                <input
                  type="text"
                  disabled={readOnly}
                  value={structured.trusted_macros.names.join(', ')}
                  onChange={(e) => {
                    const next = structuredCloneConfig(structured);
                    next.trusted_macros.names = splitCsvOrLines(e.target.value);
                    emitFromStructured(next);
                  }}
                  placeholder="YOUR_ACCESSOR_MACRO, HAL_DEV_EXT"
                  className="w-full px-2.5 py-1.5 font-mono border border-slate-200 rounded bg-white disabled:bg-slate-50"
                />
                <span className="block text-[10px] text-slate-400">
                  适用于定义在扫描树外 SDK 头文件的访问宏，返回指针默认可信，不报 null-deref。
                </span>
              </label>

              <label className="block space-y-1 text-xs">
                <span className="text-[11px] font-medium text-slate-700">
                  树外初始化宏白名单 ([uninit] initialization_macros)
                </span>
                <input
                  type="text"
                  disabled={readOnly}
                  value={structured.uninit.initialization_macros.join(', ')}
                  onChange={(e) => {
                    const next = structuredCloneConfig(structured);
                    next.uninit.initialization_macros = splitCsvOrLines(e.target.value);
                    emitFromStructured(next);
                  }}
                  placeholder="CMD_MSG_INIT, msg_ctx_fill"
                  className="w-full px-2.5 py-1.5 font-mono border border-slate-200 rounded bg-white disabled:bg-slate-50"
                />
                <span className="block text-[10px] text-slate-400">
                  声明后按契约初始化调用前已声明局部变量，消除树外初始化宏导致的 init@none 误报。
                </span>
              </label>
            </div>

            {/* [iterator_macros.macros] */}
            <div className="border border-slate-200 rounded-lg p-4 bg-white space-y-3">
              <div className="flex items-center justify-between border-b border-slate-100 pb-2">
                <div className="text-xs font-semibold font-mono text-slate-900">
                  [iterator_macros.macros]
                </div>
                <span className="text-[11px] text-slate-500">
                  树外自定义链表/池迭代器宏（0-based 参数下标）
                </span>
              </div>

              <div className="space-y-1.5 max-h-36 overflow-y-auto">
                {iterEntries.length === 0 ? (
                  <div className="text-[11px] text-slate-400 py-2">
                    未配置额外迭代器宏（标准 list_for_each_entry 等已内建 apikb.IteratorMacros）。
                  </div>
                ) : (
                  iterEntries.map(([macroName, indices]) => (
                    <div
                      key={macroName}
                      className="flex items-center justify-between gap-2 px-2.5 py-1.5 rounded border border-slate-200 bg-slate-50/70 text-xs font-mono"
                    >
                      <span className="text-slate-900 font-medium">{macroName}</span>
                      <div className="flex items-center gap-2">
                        <span className="text-slate-600 tabular-nums">[{indices.join(', ')}]</span>
                        {!readOnly && (
                          <button
                            type="button"
                            onClick={() => removeIteratorMacro(macroName)}
                            aria-label={`删除 ${macroName}`}
                            className="text-slate-400 hover:text-red-600"
                          >
                            <Trash2 className="w-3.5 h-3.5" />
                          </button>
                        )}
                      </div>
                    </div>
                  ))
                )}
              </div>

              {!readOnly && (
                <div className="flex items-center gap-2 pt-1">
                  <input
                    type="text"
                    value={newIterMacro}
                    onChange={(e) => setNewIterMacro(e.target.value)}
                    placeholder="宏名，如 SAMPLE_Scan"
                    className="flex-1 px-2.5 py-1.5 text-xs font-mono border border-slate-200 rounded bg-white"
                  />
                  <input
                    type="text"
                    value={newIterIndices}
                    onChange={(e) => setNewIterIndices(e.target.value)}
                    placeholder="下标如 0, 1"
                    className="w-24 px-2.5 py-1.5 text-xs font-mono border border-slate-200 rounded bg-white"
                  />
                  <button
                    type="button"
                    onClick={addIteratorMacro}
                    className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium border border-slate-200 rounded bg-white hover:bg-slate-50 text-slate-700 whitespace-nowrap"
                  >
                    <Plus className="w-3.5 h-3.5" />
                    <span>添加</span>
                  </button>
                </div>
              )}
            </div>
          </div>

          {/* Card 4: Function Contracts */}
          <div className="border border-slate-200 rounded-lg p-4 bg-white space-y-3">
            <div className="flex items-center justify-between border-b border-slate-100 pb-2">
              <div className="text-xs font-semibold font-mono text-slate-900">
                树外函数契约：[allocators] · [deallocators] · [ownership_transfer_calls] · [nullability] · [integer_overflow]
              </div>
              <span className="text-[11px] text-slate-500">仅用于定义在扫描树之外的 SDK / 第三方包装函数</span>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
              <label className="block space-y-1">
                <span className="text-[11px] font-medium text-slate-700">
                  项目分配函数 ([allocators] names，等价 malloc)
                </span>
                <input
                  type="text"
                  disabled={readOnly}
                  value={structured.allocators.names.join(', ')}
                  onChange={(e) => {
                    const next = structuredCloneConfig(structured);
                    next.allocators.names = splitCsvOrLines(e.target.value);
                    emitFromStructured(next);
                  }}
                  placeholder="nat_malloc, VOS_MALLOC, VOS_MALLOC_F"
                  className="w-full px-2.5 py-1.5 font-mono border border-slate-200 rounded bg-white disabled:bg-slate-50"
                />
              </label>

              <label className="block space-y-1">
                <span className="text-[11px] font-medium text-slate-700">
                  项目释放函数 ([deallocators] names，等价 free)
                </span>
                <input
                  type="text"
                  disabled={readOnly}
                  value={structured.deallocators.names.join(', ')}
                  onChange={(e) => {
                    const next = structuredCloneConfig(structured);
                    next.deallocators.names = splitCsvOrLines(e.target.value);
                    emitFromStructured(next);
                  }}
                  placeholder="nat_free, VOS_FREE"
                  className="w-full px-2.5 py-1.5 font-mono border border-slate-200 rounded bg-white disabled:bg-slate-50"
                />
              </label>

              <label className="block space-y-1">
                <span className="text-[11px] font-medium text-slate-700">
                  所有权转移函数 ([ownership_transfer_calls] names，抑制泄漏误报)
                </span>
                <input
                  type="text"
                  disabled={readOnly}
                  value={structured.ownership_transfer_calls.names.join(', ')}
                  onChange={(e) => {
                    const next = structuredCloneConfig(structured);
                    next.ownership_transfer_calls.names = splitCsvOrLines(e.target.value);
                    emitFromStructured(next);
                  }}
                  placeholder="list_push_back, dict_set, buffer_append"
                  className="w-full px-2.5 py-1.5 font-mono border border-slate-200 rounded bg-white disabled:bg-slate-50"
                />
              </label>

              <label className="block space-y-1">
                <span className="text-[11px] font-medium text-slate-700">
                  永不返回 NULL 函数 ([nullability.non_null_returns] names)
                </span>
                <input
                  type="text"
                  disabled={readOnly}
                  value={structured.nullability.non_null_returns.names.join(', ')}
                  onChange={(e) => {
                    const next = structuredCloneConfig(structured);
                    next.nullability.non_null_returns.names = splitCsvOrLines(e.target.value);
                    emitFromStructured(next);
                  }}
                  placeholder="xmalloc, g_malloc, g_new, sdsnew"
                  className="w-full px-2.5 py-1.5 font-mono border border-slate-200 rounded bg-white disabled:bg-slate-50"
                />
              </label>
            </div>

            {/* [integer_overflow.truncating_wrappers] */}
            <div className="pt-2 border-t border-slate-100 space-y-2">
              <div className="flex items-center justify-between">
                <span className="text-[11px] font-medium text-slate-700">
                  返回值有界截断包装函数 ([integer_overflow.truncating_wrappers]：返回值 &lt;= 指定容量实参下标)
                </span>
              </div>

              <div className="flex flex-wrap gap-2">
                {truncEntries.length === 0 ? (
                  <span className="text-[11px] text-slate-400">暂无配置</span>
                ) : (
                  truncEntries.map(([fnName, capIdx]) => (
                    <div
                      key={fnName}
                      className="inline-flex items-center gap-2 px-2.5 py-1 rounded border border-slate-200 bg-slate-50 text-xs font-mono"
                    >
                      <span className="text-slate-900">
                        {fnName} = <span className="tabular-nums text-[#C9372C]">{capIdx}</span>
                      </span>
                      {!readOnly && (
                        <button
                          type="button"
                          onClick={() => removeTruncatingWrapper(fnName)}
                          aria-label={`删除 ${fnName}`}
                          className="text-slate-400 hover:text-red-600"
                        >
                          <Trash2 className="w-3 h-3" />
                        </button>
                      )}
                    </div>
                  ))
                )}
              </div>

              {!readOnly && (
                <div className="flex flex-wrap items-center gap-2">
                  <input
                    type="text"
                    value={newTruncFunc}
                    onChange={(e) => setNewTruncFunc(e.target.value)}
                    placeholder="函数名，如 nlog_syslog_add_pri"
                    className="w-64 px-2.5 py-1.5 text-xs font-mono border border-slate-200 rounded bg-white"
                  />
                  <input
                    type="number"
                    min={0}
                    max={32}
                    value={newTruncCapIdx}
                    onChange={(e) => setNewTruncCapIdx(e.target.value)}
                    placeholder="容量实参下标 (0-based)"
                    className="w-28 px-2.5 py-1.5 text-xs font-mono tabular-nums border border-slate-200 rounded bg-white"
                  />
                  <button
                    type="button"
                    onClick={addTruncatingWrapper}
                    className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium border border-slate-200 rounded bg-white hover:bg-slate-50 text-slate-700 whitespace-nowrap"
                  >
                    <Plus className="w-3.5 h-3.5" />
                    <span>添加截断函数</span>
                  </button>
                </div>
              )}
            </div>
          </div>

          {/* Card 5: [scan] Large Repo Memory & Concurrency Budgets (v0.12.1+) */}
          <div className="border border-slate-200 rounded-lg p-4 bg-white space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-100 pb-2">
              <div className="text-xs font-semibold font-mono text-slate-900">
                [scan] 大仓内存回压、AST/CFG 缓存与阶段并发预算 (v0.12.1+)
              </div>
              <label className="inline-flex items-center gap-2 text-xs text-slate-800">
                <input
                  type="checkbox"
                  disabled={readOnly}
                  checked={structured.scan.memory_pressure_enabled}
                  onChange={(e) => {
                    const next = structuredCloneConfig(structured);
                    next.scan.memory_pressure_enabled = e.target.checked;
                    emitFromStructured(next);
                  }}
                />
                <span>启用 cgroup / RSS 内存回压 (memory_pressure_enabled)</span>
              </label>
            </div>

            {structured.scan.memory_high_watermark_mb > 0 &&
              structured.scan.memory_low_watermark_mb > structured.scan.memory_high_watermark_mb && (
                <div className="px-3 py-2 rounded border border-red-200 bg-red-50 text-xs text-red-700">
                  恢复低水位 ({structured.scan.memory_low_watermark_mb} MB) 不能大于回压高水位 ({structured.scan.memory_high_watermark_mb} MB)，否则无法保存生效。
                </div>
              )}

            <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-5 gap-3 text-xs">
              <label className="space-y-1">
                <span className="text-[11px] font-medium text-slate-600">回压高水位 (MB)</span>
                <input
                  type="number"
                  min={0}
                  disabled={readOnly}
                  value={structured.scan.memory_high_watermark_mb}
                  onChange={(e) => {
                    const next = structuredCloneConfig(structured);
                    next.scan.memory_high_watermark_mb = Math.max(0, Number.parseInt(e.target.value || '0', 10) || 0);
                    emitFromStructured(next);
                  }}
                  className="w-full px-2.5 py-1.5 font-mono tabular-nums border border-slate-200 rounded bg-white disabled:bg-slate-50"
                />
              </label>

              <label className="space-y-1">
                <span className="text-[11px] font-medium text-slate-600">恢复低水位 (MB)</span>
                <input
                  type="number"
                  min={0}
                  disabled={readOnly}
                  value={structured.scan.memory_low_watermark_mb}
                  onChange={(e) => {
                    const next = structuredCloneConfig(structured);
                    next.scan.memory_low_watermark_mb = Math.max(0, Number.parseInt(e.target.value || '0', 10) || 0);
                    emitFromStructured(next);
                  }}
                  className="w-full px-2.5 py-1.5 font-mono tabular-nums border border-slate-200 rounded bg-white disabled:bg-slate-50"
                />
              </label>

              <label className="space-y-1">
                <span className="text-[11px] font-medium text-slate-600">AST 缓存条目 (max_cached_trees)</span>
                <input
                  type="number"
                  min={-1}
                  disabled={readOnly}
                  value={structured.scan.max_cached_trees}
                  onChange={(e) => {
                    const next = structuredCloneConfig(structured);
                    const n = Number.parseInt(e.target.value || '4000', 10);
                    next.scan.max_cached_trees = Number.isFinite(n) ? Math.max(-1, n) : 4000;
                    emitFromStructured(next);
                  }}
                  className="w-full px-2.5 py-1.5 font-mono tabular-nums border border-slate-200 rounded bg-white disabled:bg-slate-50"
                />
              </label>

              <label className="space-y-1">
                <span className="text-[11px] font-medium text-slate-600">CFG 缓存条目 (cfg_cache_max_entries)</span>
                <input
                  type="number"
                  min={10}
                  disabled={readOnly}
                  value={structured.scan.cfg_cache_max_entries}
                  onChange={(e) => {
                    const next = structuredCloneConfig(structured);
                    next.scan.cfg_cache_max_entries = Math.max(10, Number.parseInt(e.target.value || '4000', 10) || 4000);
                    emitFromStructured(next);
                  }}
                  className="w-full px-2.5 py-1.5 font-mono tabular-nums border border-slate-200 rounded bg-white disabled:bg-slate-50"
                />
              </label>

              <label className="space-y-1">
                <span className="text-[11px] font-medium text-slate-600">CFG 总节点上限</span>
                <input
                  type="number"
                  min={1000}
                  disabled={readOnly}
                  value={structured.scan.cfg_cache_max_total_nodes}
                  onChange={(e) => {
                    const next = structuredCloneConfig(structured);
                    next.scan.cfg_cache_max_total_nodes = Math.max(1000, Number.parseInt(e.target.value || '400000', 10) || 400000);
                    emitFromStructured(next);
                  }}
                  className="w-full px-2.5 py-1.5 font-mono tabular-nums border border-slate-200 rounded bg-white disabled:bg-slate-50"
                />
              </label>

              <label className="space-y-1">
                <span className="text-[11px] font-medium text-slate-600">Go 软内存 (go_mem_limit_mb)</span>
                <input
                  type="number"
                  min={0}
                  disabled={readOnly}
                  value={structured.scan.go_mem_limit_mb}
                  onChange={(e) => {
                    const next = structuredCloneConfig(structured);
                    next.scan.go_mem_limit_mb = Math.max(0, Number.parseInt(e.target.value || '0', 10) || 0);
                    emitFromStructured(next);
                  }}
                  className="w-full px-2.5 py-1.5 font-mono tabular-nums border border-slate-200 rounded bg-white disabled:bg-slate-50"
                />
              </label>

              <label className="space-y-1">
                <span className="text-[11px] font-medium text-slate-600">GOGC 百分比 (go_gc_percent)</span>
                <input
                  type="number"
                  min={0}
                  disabled={readOnly}
                  value={structured.scan.go_gc_percent}
                  onChange={(e) => {
                    const next = structuredCloneConfig(structured);
                    next.scan.go_gc_percent = Math.max(0, Number.parseInt(e.target.value || '0', 10) || 0);
                    emitFromStructured(next);
                  }}
                  className="w-full px-2.5 py-1.5 font-mono tabular-nums border border-slate-200 rounded bg-white disabled:bg-slate-50"
                />
              </label>

              <label className="space-y-1">
                <span className="text-[11px] font-medium text-slate-600">SQLite Page Cache (MB)</span>
                <input
                  type="number"
                  min={0}
                  disabled={readOnly}
                  value={structured.scan.sqlite_cache_mb}
                  onChange={(e) => {
                    const next = structuredCloneConfig(structured);
                    next.scan.sqlite_cache_mb = Math.max(0, Number.parseInt(e.target.value || '0', 10) || 0);
                    emitFromStructured(next);
                  }}
                  className="w-full px-2.5 py-1.5 font-mono tabular-nums border border-slate-200 rounded bg-white disabled:bg-slate-50"
                />
              </label>

              <label className="space-y-1">
                <span className="text-[11px] font-medium text-slate-600">SQLite mmap (MB)</span>
                <input
                  type="number"
                  min={0}
                  disabled={readOnly}
                  value={structured.scan.sqlite_mmap_mb}
                  onChange={(e) => {
                    const next = structuredCloneConfig(structured);
                    next.scan.sqlite_mmap_mb = Math.max(0, Number.parseInt(e.target.value || '0', 10) || 0);
                    emitFromStructured(next);
                  }}
                  className="w-full px-2.5 py-1.5 font-mono tabular-nums border border-slate-200 rounded bg-white disabled:bg-slate-50"
                />
              </label>

              <div className="grid grid-cols-3 gap-1.5">
                <label className="space-y-1">
                  <span className="text-[10px] font-medium text-slate-600">图构建</span>
                  <input
                    type="number"
                    min={1}
                    max={64}
                    disabled={readOnly}
                    value={structured.scan.graph_builders_concurrency}
                    onChange={(e) => {
                      const next = structuredCloneConfig(structured);
                      next.scan.graph_builders_concurrency = Math.min(64, Math.max(1, Number.parseInt(e.target.value || '7', 10) || 7));
                      emitFromStructured(next);
                    }}
                    className="w-full px-1.5 py-1.5 font-mono tabular-nums border border-slate-200 rounded bg-white disabled:bg-slate-50"
                  />
                </label>
                <label className="space-y-1">
                  <span className="text-[10px] font-medium text-slate-600">检测器</span>
                  <input
                    type="number"
                    min={1}
                    max={64}
                    disabled={readOnly}
                    value={structured.scan.detector_concurrency}
                    onChange={(e) => {
                      const next = structuredCloneConfig(structured);
                      next.scan.detector_concurrency = Math.min(64, Math.max(1, Number.parseInt(e.target.value || '8', 10) || 8));
                      emitFromStructured(next);
                    }}
                    className="w-full px-1.5 py-1.5 font-mono tabular-nums border border-slate-200 rounded bg-white disabled:bg-slate-50"
                  />
                </label>
                <label className="space-y-1">
                  <span className="text-[10px] font-medium text-slate-600">收敛</span>
                  <input
                    type="number"
                    min={1}
                    max={64}
                    disabled={readOnly}
                    value={structured.scan.plan_concurrency}
                    onChange={(e) => {
                      const next = structuredCloneConfig(structured);
                      next.scan.plan_concurrency = Math.min(64, Math.max(1, Number.parseInt(e.target.value || '8', 10) || 8));
                      emitFromStructured(next);
                    }}
                    className="w-full px-1.5 py-1.5 font-mono tabular-nums border border-slate-200 rounded bg-white disabled:bg-slate-50"
                  />
                </label>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Raw TOML Editor */}
      {activeTab === 'raw' && (
        <div className="space-y-2.5">
          <div
            className={`px-3 py-2 rounded-md border text-xs flex items-center justify-between gap-3 ${
              syntaxCheck.valid
                ? 'border-emerald-200 bg-emerald-50/60 text-emerald-900'
                : 'border-red-200 bg-red-50 text-red-900'
            }`}
          >
            <div className="flex items-center gap-2 min-w-0">
              {syntaxCheck.valid ? (
                <CheckCircle2 className="w-4 h-4 text-emerald-700 shrink-0" />
              ) : (
                <AlertTriangle className="w-4 h-4 text-red-700 shrink-0" />
              )}
              <span className="truncate">
                {syntaxCheck.valid
                  ? `TOML 语法校验通过 · 已识别 ${syntaxCheck.presentKeys.length} 个配置键`
                  : syntaxCheck.errors[0]}
              </span>
            </div>
            <span className="font-mono text-[11px] shrink-0 text-slate-500">{targetPath}</span>
          </div>

          <textarea
            rows={24}
            readOnly={readOnly}
            value={rawToml}
            onChange={(e) => handleRawChange(e.target.value)}
            spellCheck={false}
            className="w-full font-mono text-xs leading-relaxed p-4 rounded-lg border border-slate-800 bg-[#0F172A] text-slate-100 focus:outline-none focus:border-[#C9372C]"
          />
        </div>
      )}

      {/* Effective Config Preview */}
      {activeTab === 'merged' && mergedPreview && (
        <div className="space-y-3">
          <div className="border border-slate-200 rounded-lg p-3.5 bg-slate-50/70 space-y-2">
            <div className="text-xs font-semibold text-slate-900">
              读取优先级：--config &gt; SECGUARD_CONFIG &gt; .codeagent/secguard.toml &gt; .codeagent/secguard-clang/secguard.toml &gt; ~/.codeagent/secguard.toml
            </div>
            <div className="text-[11px] text-slate-600">
              仓库级配置生效时采用整文件覆盖语义（不与用户级文件合并），以下为本次扫描容器实际加载的配置文件视图：
            </div>
            {mergedPreview.overridden_keys.length > 0 ? (
              <div className="flex flex-wrap gap-1.5 text-[11px]">
                <span className="text-slate-500">与用户基线差异项:</span>
                {mergedPreview.overridden_keys.map((k) => (
                  <span
                    key={k}
                    className="font-mono px-1.5 py-0.5 rounded bg-white border border-slate-200 text-[#C9372C]"
                  >
                    {k}
                  </span>
                ))}
              </div>
            ) : (
              <div className="text-[11px] text-slate-500">
                当前生效配置与用户级基线完全一致。
              </div>
            )}
          </div>

          <pre className="font-mono text-xs leading-relaxed p-4 rounded-lg border border-slate-800 bg-[#0F172A] text-slate-100 overflow-x-auto max-h-[460px]">
            {mergedPreview.effective_toml}
          </pre>
        </div>
      )}
    </div>
  );
}
