import type { SecguardRepoOverrideMode, SecguardTomlStructured } from './types';

export const SECGUARD_USER_TOML_PATH = '~/.codeagent/secguard.toml';
export const SECGUARD_REPO_TOML_PATH = '.codeagent/secguard-clang/secguard.toml';
export const SECGUARD_REPO_ALT_TOML_PATH = '.codeagent/secguard.toml';

export const SECGUARD_SKILL_IDS: readonly string[] = [
  'argument-type',
  'buffer-overflow',
  'crypto-misuse',
  'dangerous-function',
  'data-representation',
  'deadlock',
  'divide-by-zero',
  'double-free',
  'format-string',
  'hardcoded-secret',
  'implicit-contract',
  'injection',
  'integer-overflow',
  'invalid-free',
  'memory-leak',
  'null-deref',
  'out-of-bounds',
  'path-traversal',
  'race-condition',
  'resource-leak',
  'signal-handler',
  'signed-compare',
  'sizeof-misuse',
  'stack-address-escape',
  'switch-fallthrough',
  'unbounded-length-copy',
  'unchecked-return',
  'uninit',
  'use-after-free',
];

export const SECGUARD_DETECTOR_IDS: readonly string[] = [
  'unchecked_return',
  'memory_leak',
  'resource_leak',
  'null_source',
  'use_after_free',
  'double_free',
  'invalid_free',
  'buffer_overflow',
  'out_of_bounds',
  'integer_overflow',
  'unbounded_length_copy',
  'format_string',
  'dangerous_function',
  'uninit',
  'deadlock',
  'race_condition',
  'divide_by_zero',
  'path_traversal',
  'injection',
  'hardcoded_secret',
  'crypto_misuse',
];

export function createDefaultUserTomlStructured(): SecguardTomlStructured {
  return {
    trusted_macros: {
      names: [],
    },
    iterator_macros: {
      macros: {},
    },
    banned_functions: {
      names: [],
    },
    exclude: {
      paths: ['third_party/**', 'vendor/**'],
    },
    disabled_types: {
      types: [],
    },
    allocators: {
      names: [],
    },
    deallocators: {
      names: [],
    },
    ownership_transfer_calls: {
      names: [],
    },
    nullability: {
      non_null_returns: {
        names: [],
      },
    },
    integer_overflow: {
      truncating_wrappers: {},
    },
    uninit: {
      initialization_macros: [],
    },
    scan: {
      skip_detectors: [],
      memory_pressure_enabled: false,
      memory_high_watermark_mb: 0,
      memory_low_watermark_mb: 0,
      max_cached_trees: 4000,
      cfg_cache_max_entries: 4000,
      cfg_cache_max_total_nodes: 400000,
      go_mem_limit_mb: 0,
      go_gc_percent: 0,
      sqlite_cache_mb: 0,
      sqlite_mmap_mb: 0,
      graph_builders_concurrency: 7,
      detector_concurrency: 8,
      plan_concurrency: 8,
    },
  };
}

export type SecguardTomlPresetId =
  | 'generic'
  | 'large_repo_budget'
  | 'kernel_driver'
  | 'net_protocol';

export function createPresetTomlStructured(
  presetId: SecguardTomlPresetId,
  _base?: SecguardTomlStructured,
): SecguardTomlStructured {
  const seed = createDefaultUserTomlStructured();
  if (presetId === 'large_repo_budget') {
    seed.exclude.paths = ['third_party/**', 'vendor/**', 'build/**', 'src/generated'];
    seed.scan = {
      skip_detectors: ['unchecked_return'],
      memory_pressure_enabled: true,
      memory_high_watermark_mb: 26000,
      memory_low_watermark_mb: 20000,
      max_cached_trees: 1000,
      cfg_cache_max_entries: 1000,
      cfg_cache_max_total_nodes: 200000,
      go_mem_limit_mb: 24000,
      go_gc_percent: 50,
      sqlite_cache_mb: 64,
      sqlite_mmap_mb: 256,
      graph_builders_concurrency: 4,
      detector_concurrency: 4,
      plan_concurrency: 4,
    };
    return seed;
  }
  if (presetId === 'kernel_driver') {
    seed.trusted_macros.names = ['HAL_DEV_EXT', 'REG_FIELD_PTR'];
    seed.iterator_macros.macros = {
      POOL_FOR: [1],
      LIST_FOR_EACH_SAFE: [0, 1],
    };
    seed.banned_functions.names = ['legacy_dma_memcpy'];
    seed.exclude.paths = ['third_party/**', 'build/**', 'scripts/**', './tests/'];
    seed.allocators.names = ['hal_kmalloc', 'VOS_MALLOC', 'VOS_MALLOC_F'];
    seed.deallocators.names = ['hal_kfree', 'VOS_FREE'];
    seed.ownership_transfer_calls.names = ['devm_add_action', 'hal_ring_push'];
    seed.nullability.non_null_returns.names = ['hal_panic_alloc'];
    seed.uninit.initialization_macros = ['CMD_MSG_INIT', 'HAL_DESC_ZERO'];
    seed.scan.max_cached_trees = 2000;
    seed.scan.cfg_cache_max_entries = 2000;
    return seed;
  }
  if (presetId === 'net_protocol') {
    seed.trusted_macros.names = ['PKT_CTX_PTR'];
    seed.iterator_macros.macros = {
      PKT_FRAG_FOR_EACH: [1],
    };
    seed.exclude.paths = ['third_party/**', 'fuzz/**', 'tests/**', 'build/**'];
    seed.allocators.names = ['nat_malloc', 'pkt_buf_alloc'];
    seed.deallocators.names = ['nat_free', 'pkt_buf_free'];
    seed.ownership_transfer_calls.names = ['list_push_back', 'dict_set', 'buffer_append'];
    seed.nullability.non_null_returns.names = ['xmalloc', 'sdsnew'];
    seed.integer_overflow.truncating_wrappers = {
      nlog_syslog_add_pri: 1,
      nlog_syslog_add_hostname: 1,
    };
    seed.uninit.initialization_macros = ['msg_ctx_fill'];
    return seed;
  }
  return seed;
}

export function createDefaultRepoTomlStructured(repoMeta?: {
  repo_name?: string;
  subsystem?: string;
  userBaseline?: SecguardTomlStructured;
}): SecguardTomlStructured {
  const sub = (repoMeta?.subsystem || '').toLowerCase();
  if (sub.includes('驱动') || sub.includes('内核') || sub.includes('hal') || sub.includes('bsp')) {
    return createPresetTomlStructured('kernel_driver');
  }
  if (sub.includes('网络') || sub.includes('隧道') || sub.includes('协议') || sub.includes('加密')) {
    return createPresetTomlStructured('net_protocol');
  }
  return repoMeta?.userBaseline
    ? structuredCloneConfig(repoMeta.userBaseline)
    : createDefaultUserTomlStructured();
}

export function normalizeStructuredConfig(raw: unknown): SecguardTomlStructured {
  const def = createDefaultUserTomlStructured();
  if (!raw || typeof raw !== 'object') return def;
  const obj = raw as Record<string, unknown>;

  const asStrArr = (v: unknown, fallback: string[] = []): string[] => {
    if (!Array.isArray(v)) return [...fallback];
    return v.map((x) => String(x || '').trim()).filter(Boolean);
  };

  const asNestedObj = (parent: Record<string, unknown>, key: string): Record<string, unknown> => {
    const child = parent[key];
    return child && typeof child === 'object' ? (child as Record<string, unknown>) : {};
  };

  // Backward compatibility migration if old fields exist
  const legacySkills = asNestedObj(obj, 'skills');
  const legacyScan = asNestedObj(obj, 'scan');
  const legacyExclude = Array.isArray(legacyScan.exclude_paths)
    ? asStrArr(legacyScan.exclude_paths)
    : null;
  const legacyDisabled = Array.isArray(legacySkills.disabled_skills)
    ? asStrArr(legacySkills.disabled_skills)
    : null;

  const trusted = asNestedObj(obj, 'trusted_macros');
  const iter = asNestedObj(obj, 'iterator_macros');
  const iterMacrosRaw = asNestedObj(iter, 'macros');
  const iterMacros: Record<string, number[]> = {};
  for (const [k, v] of Object.entries(iterMacrosRaw)) {
    const cleanKey = k.trim();
    if (!cleanKey) continue;
    const nums = Array.isArray(v)
      ? v.map((n) => clampInt(Number(n), 0, 32))
      : [clampInt(Number(v), 0, 32)];
    iterMacros[cleanKey] = Array.from(new Set(nums)).sort((a, b) => a - b);
  }

  const banned = asNestedObj(obj, 'banned_functions');
  const exclude = asNestedObj(obj, 'exclude');
  const disabledTypes = asNestedObj(obj, 'disabled_types');
  const allocators = asNestedObj(obj, 'allocators');
  const deallocators = asNestedObj(obj, 'deallocators');
  const ownership = asNestedObj(obj, 'ownership_transfer_calls');
  const nullability = asNestedObj(obj, 'nullability');
  const nonNullReturns = asNestedObj(nullability, 'non_null_returns');
  const intOverflow = asNestedObj(obj, 'integer_overflow');
  const truncWrappersRaw = asNestedObj(intOverflow, 'truncating_wrappers');
  const truncWrappers: Record<string, number> = {};
  for (const [k, v] of Object.entries(truncWrappersRaw)) {
    const cleanKey = k.trim();
    if (!cleanKey) continue;
    truncWrappers[cleanKey] = clampInt(Number(v), 0, 32);
  }
  const uninit = asNestedObj(obj, 'uninit');

  return {
    trusted_macros: {
      names: asStrArr(trusted.names),
    },
    iterator_macros: {
      macros: iterMacros,
    },
    banned_functions: {
      names: asStrArr(banned.names),
    },
    exclude: {
      paths:
        Array.isArray(exclude.paths)
          ? asStrArr(exclude.paths)
          : legacyExclude ?? def.exclude.paths,
    },
    disabled_types: {
      types:
        Array.isArray(disabledTypes.types)
          ? asStrArr(disabledTypes.types)
          : legacyDisabled ?? [],
    },
    allocators: {
      names: asStrArr(allocators.names),
    },
    deallocators: {
      names: asStrArr(deallocators.names),
    },
    ownership_transfer_calls: {
      names: asStrArr(ownership.names),
    },
    nullability: {
      non_null_returns: {
        names: asStrArr(nonNullReturns.names),
      },
    },
    integer_overflow: {
      truncating_wrappers: truncWrappers,
    },
    uninit: {
      initialization_macros: asStrArr(uninit.initialization_macros),
    },
    scan: {
      skip_detectors: asStrArr(legacyScan.skip_detectors),
      memory_pressure_enabled: Boolean(legacyScan.memory_pressure_enabled),
      memory_high_watermark_mb: clampInt(
        Number(legacyScan.memory_high_watermark_mb ?? def.scan.memory_high_watermark_mb),
        0,
        524288,
      ),
      memory_low_watermark_mb: clampInt(
        Number(legacyScan.memory_low_watermark_mb ?? def.scan.memory_low_watermark_mb),
        0,
        524288,
      ),
      max_cached_trees: clampInt(
        Number(legacyScan.max_cached_trees ?? def.scan.max_cached_trees),
        -1,
        100000,
      ),
      cfg_cache_max_entries: clampInt(
        Number(legacyScan.cfg_cache_max_entries ?? def.scan.cfg_cache_max_entries),
        10,
        100000,
      ),
      cfg_cache_max_total_nodes: clampInt(
        Number(legacyScan.cfg_cache_max_total_nodes ?? def.scan.cfg_cache_max_total_nodes),
        1000,
        10000000,
      ),
      go_mem_limit_mb: clampInt(
        Number(legacyScan.go_mem_limit_mb ?? def.scan.go_mem_limit_mb),
        0,
        524288,
      ),
      go_gc_percent: clampInt(
        Number(legacyScan.go_gc_percent ?? def.scan.go_gc_percent),
        0,
        1000,
      ),
      sqlite_cache_mb: clampInt(
        Number(legacyScan.sqlite_cache_mb ?? def.scan.sqlite_cache_mb),
        0,
        32768,
      ),
      sqlite_mmap_mb: clampInt(
        Number(legacyScan.sqlite_mmap_mb ?? def.scan.sqlite_mmap_mb),
        0,
        65536,
      ),
      graph_builders_concurrency: clampInt(
        Number(legacyScan.graph_builders_concurrency ?? def.scan.graph_builders_concurrency),
        1,
        64,
      ),
      detector_concurrency: clampInt(
        Number(legacyScan.detector_concurrency ?? def.scan.detector_concurrency),
        1,
        64,
      ),
      plan_concurrency: clampInt(
        Number(legacyScan.plan_concurrency ?? def.scan.plan_concurrency),
        1,
        64,
      ),
    },
  };
}

export function structuredCloneConfig(cfg: SecguardTomlStructured): SecguardTomlStructured {
  const iterMacros: Record<string, number[]> = {};
  for (const [k, v] of Object.entries(cfg.iterator_macros.macros)) {
    iterMacros[k] = [...v];
  }
  return {
    trusted_macros: { names: [...cfg.trusted_macros.names] },
    iterator_macros: { macros: iterMacros },
    banned_functions: { names: [...cfg.banned_functions.names] },
    exclude: { paths: [...cfg.exclude.paths] },
    disabled_types: { types: [...cfg.disabled_types.types] },
    allocators: { names: [...cfg.allocators.names] },
    deallocators: { names: [...cfg.deallocators.names] },
    ownership_transfer_calls: { names: [...cfg.ownership_transfer_calls.names] },
    nullability: {
      non_null_returns: { names: [...cfg.nullability.non_null_returns.names] },
    },
    integer_overflow: {
      truncating_wrappers: { ...cfg.integer_overflow.truncating_wrappers },
    },
    uninit: {
      initialization_macros: [...cfg.uninit.initialization_macros],
    },
    scan: {
      ...cfg.scan,
      skip_detectors: [...cfg.scan.skip_detectors],
    },
  };
}

function formatTomlString(value: string): string {
  const escaped = value
    .replace(/\\/g, '\\\\')
    .replace(/"/g, '\\"')
    .replace(/\r/g, '\\r')
    .replace(/\t/g, '\\t');
  return `"${escaped}"`;
}

function formatTomlStringArray(values: string[]): string {
  const cleaned = values.map((v) => v.trim()).filter(Boolean);
  if (cleaned.length === 0) return '[]';
  if (cleaned.length <= 3) {
    return `[${cleaned.map((v) => formatTomlString(v)).join(', ')}]`;
  }
  return `[\n${cleaned.map((v) => `  ${formatTomlString(v)},`).join('\n')}\n]`;
}

function formatTomlIntArray(values: number[]): string {
  if (values.length === 0) return '[]';
  return `[${values.join(', ')}]`;
}

export function serializeSecguardToml(
  cfg: SecguardTomlStructured,
  meta?: {
    scopeType?: 'USER' | 'REPO';
    scopeLabel?: string;
  },
): string {
  const scopeDesc =
    meta?.scopeType === 'REPO'
      ? `仓库级整文件覆盖 (${SECGUARD_REPO_TOML_PATH})${meta?.scopeLabel ? ` · ${meta.scopeLabel}` : ''}`
      : `用户级默认配置 (${SECGUARD_USER_TOML_PATH})${meta?.scopeLabel ? ` · ${meta.scopeLabel}` : ''}`;

  const iterEntries = Object.entries(cfg.iterator_macros.macros);
  const truncEntries = Object.entries(cfg.integer_overflow.truncating_wrappers);

  const lines: string[] = [
    `# secguard-clang 配置文件 — ${scopeDesc}`,
    `# 格式规范参考: https://github.com/DannyAn/secguard-clang/blob/main/docs/config.md`,
    '',
    '# 可信访问宏白名单（定义在扫描树外时，直接解引用不报空指针）',
    '[trusted_macros]',
    `names = ${formatTomlStringArray(cfg.trusted_macros.names)}`,
    '',
    '# 项目自定义迭代器宏（键=宏名，值=0-based 迭代器参数下标数组）',
    '[iterator_macros.macros]',
    ...(iterEntries.length > 0
      ? iterEntries.map(([k, v]) => `${k} = ${formatTomlIntArray(v)}`)
      : ['# SAMPLE_Scan = [1]']),
    '',
    '# 企业自定义禁用函数清单（追加到内置 CWE-676 策略清单）',
    '[banned_functions]',
    `names = ${formatTomlStringArray(cfg.banned_functions.names)}`,
    '',
    '# 索引阶段排除目录（相对路径相对于扫描目标解析）',
    '[exclude]',
    `paths = ${formatTomlStringArray(cfg.exclude.paths)}`,
    '',
    '# 漏洞类型开关（kebab-case，关闭后不产出 candidate，Skill 自动跳过）',
    '[disabled_types]',
    `types = ${formatTomlStringArray(cfg.disabled_types.types)}`,
    '',
    '# 树外项目分配 / 释放函数（精确层等价于 malloc / free）',
    '[allocators]',
    `names = ${formatTomlStringArray(cfg.allocators.names)}`,
    '',
    '[deallocators]',
    `names = ${formatTomlStringArray(cfg.deallocators.names)}`,
    '',
    '# 接管指针参数所有权的函数（传入即视为已逃逸）',
    '[ownership_transfer_calls]',
    `names = ${formatTomlStringArray(cfg.ownership_transfer_calls.names)}`,
    '',
    '# 永不返回 NULL 的分配/断言函数',
    '[nullability.non_null_returns]',
    `names = ${formatTomlStringArray(cfg.nullability.non_null_returns.names)}`,
    '',
    '# 返回值有界的截断式包装函数（键=函数名，值=容量实参 0-based 下标）',
    '[integer_overflow.truncating_wrappers]',
    ...(truncEntries.length > 0
      ? truncEntries.map(([k, v]) => `${k} = ${clampInt(v, 0, 32)}`)
      : ['# nlog_syslog_add_pri = 1']),
    '',
    '# 树外初始化宏白名单（抑制 init@none 误报）',
    '[uninit]',
    `initialization_macros = ${formatTomlStringArray(cfg.uninit.initialization_macros)}`,
    '',
    '# 扫描检测器开关与大仓内存/并发预算 (v0.12.1+)',
    '[scan]',
    `skip_detectors = ${formatTomlStringArray(cfg.scan.skip_detectors)}`,
    `memory_pressure_enabled = ${cfg.scan.memory_pressure_enabled ? 'true' : 'false'}`,
    `memory_high_watermark_mb = ${clampInt(cfg.scan.memory_high_watermark_mb, 0, 524288)}`,
    `memory_low_watermark_mb = ${clampInt(cfg.scan.memory_low_watermark_mb, 0, 524288)}`,
    `max_cached_trees = ${clampInt(cfg.scan.max_cached_trees, -1, 100000)}`,
    `cfg_cache_max_entries = ${clampInt(cfg.scan.cfg_cache_max_entries, 10, 100000)}`,
    `cfg_cache_max_total_nodes = ${clampInt(cfg.scan.cfg_cache_max_total_nodes, 1000, 10000000)}`,
    `go_mem_limit_mb = ${clampInt(cfg.scan.go_mem_limit_mb, 0, 524288)}`,
    `go_gc_percent = ${clampInt(cfg.scan.go_gc_percent, 0, 1000)}`,
    `sqlite_cache_mb = ${clampInt(cfg.scan.sqlite_cache_mb, 0, 32768)}`,
    `sqlite_mmap_mb = ${clampInt(cfg.scan.sqlite_mmap_mb, 0, 65536)}`,
    `graph_builders_concurrency = ${clampInt(cfg.scan.graph_builders_concurrency, 1, 64)}`,
    `detector_concurrency = ${clampInt(cfg.scan.detector_concurrency, 1, 64)}`,
    `plan_concurrency = ${clampInt(cfg.scan.plan_concurrency, 1, 64)}`,
    '',
  ];
  return lines.join('\n');
}

function clampInt(val: number, min: number, max: number): number {
  const n = Number(val);
  if (!Number.isFinite(n)) return Math.max(min, 0);
  return Math.max(min, Math.min(max, Math.round(n)));
}

function stripTomlComment(line: string): string {
  let inDouble = false;
  let inSingle = false;
  let escaped = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (escaped) {
      escaped = false;
      continue;
    }
    if (inDouble) {
      if (ch === '\\') escaped = true;
      else if (ch === '"') inDouble = false;
      continue;
    }
    if (inSingle) {
      if (ch === "'") inSingle = false;
      continue;
    }
    if (ch === '"') inDouble = true;
    else if (ch === "'") inSingle = true;
    else if (ch === '#') return line.slice(0, i);
  }
  return line;
}

function unescapeDoubleQuoted(raw: string): string {
  return raw
    .replace(/\\n/g, '\n')
    .replace(/\\r/g, '\r')
    .replace(/\\t/g, '\t')
    .replace(/\\"/g, '"')
    .replace(/\\\\/g, '\\');
}

type ParsedTomlScalar = string | number | boolean;
type ParsedTomlValue = ParsedTomlScalar | ParsedTomlScalar[];

function parseTomlValue(
  rawExpr: string,
  lineNumber: number,
): { ok: true; value: ParsedTomlValue } | { ok: false; error: string } {
  const s = rawExpr.trim();
  if (!s) {
    return { ok: false, error: `第 ${lineNumber} 行缺少赋值内容` };
  }
  if (s === 'true') return { ok: true, value: true };
  if (s === 'false') return { ok: true, value: false };

  if (s.startsWith('"""')) {
    if (!s.endsWith('"""') || s.length < 6) {
      return { ok: false, error: `第 ${lineNumber} 行多行字符串 """ 未正确闭合` };
    }
    const inner = s.slice(3, -3).replace(/^\r?\n/, '').replace(/\r?\n$/, '');
    return { ok: true, value: unescapeDoubleQuoted(inner) };
  }
  if (s.startsWith('"')) {
    if (!s.endsWith('"') || s.length < 2) {
      return { ok: false, error: `第 ${lineNumber} 行字符串双引号未闭合` };
    }
    return { ok: true, value: unescapeDoubleQuoted(s.slice(1, -1)) };
  }
  if (s.startsWith("'")) {
    if (!s.endsWith("'") || s.length < 2) {
      return { ok: false, error: `第 ${lineNumber} 行字符串单引号未闭合` };
    }
    return { ok: true, value: s.slice(1, -1) };
  }
  if (s.startsWith('[')) {
    if (!s.endsWith(']')) {
      return { ok: false, error: `第 ${lineNumber} 行数组未正确闭合 ]` };
    }
    const inner = s.slice(1, -1).trim();
    if (!inner) return { ok: true, value: [] };
    const items: ParsedTomlScalar[] = [];
    let cur = '';
    let inD = false;
    let inS = false;
    let esc = false;
    for (let i = 0; i < inner.length; i++) {
      const ch = inner[i];
      if (esc) {
        cur += ch;
        esc = false;
        continue;
      }
      if (inD) {
        if (ch === '\\') esc = true;
        else if (ch === '"') inD = false;
        cur += ch;
        continue;
      }
      if (inS) {
        if (ch === "'") inS = false;
        cur += ch;
        continue;
      }
      if (ch === '"') {
        inD = true;
        cur += ch;
      } else if (ch === "'") {
        inS = true;
        cur += ch;
      } else if (ch === ',') {
        const tok = cur.trim();
        if (tok) {
          const parsedItem = parseTomlValue(tok, lineNumber);
          if (!parsedItem.ok) return parsedItem;
          if (Array.isArray(parsedItem.value)) {
            return { ok: false, error: `第 ${lineNumber} 行暂不支持嵌套二维数组` };
          }
          items.push(parsedItem.value);
        }
        cur = '';
      } else {
        cur += ch;
      }
    }
    if (inD || inS) {
      return { ok: false, error: `第 ${lineNumber} 行数组元素引号未闭合` };
    }
    const lastTok = cur.trim();
    if (lastTok) {
      const parsedItem = parseTomlValue(lastTok, lineNumber);
      if (!parsedItem.ok) return parsedItem;
      if (Array.isArray(parsedItem.value)) {
        return { ok: false, error: `第 ${lineNumber} 行暂不支持嵌套二维数组` };
      }
      items.push(parsedItem.value);
    }
    return { ok: true, value: items };
  }

  if (/^-?\d+(\.\d+)?$/.test(s)) {
    const num = Number(s);
    if (!Number.isFinite(num)) {
      return { ok: false, error: `第 ${lineNumber} 行数字格式非法: ${s}` };
    }
    return { ok: true, value: num };
  }

  return { ok: false, error: `第 ${lineNumber} 行无法解析的 TOML 值: ${s}` };
}

function isBracketClosed(expr: string): boolean {
  let depth = 0;
  let inD = false;
  let inS = false;
  let esc = false;
  for (let i = 0; i < expr.length; i++) {
    const ch = expr[i];
    if (esc) {
      esc = false;
      continue;
    }
    if (inD) {
      if (ch === '\\') esc = true;
      else if (ch === '"') inD = false;
      continue;
    }
    if (inS) {
      if (ch === "'") inS = false;
      continue;
    }
    if (ch === '"') inD = true;
    else if (ch === "'") inS = true;
    else if (ch === '[') depth++;
    else if (ch === ']') depth--;
  }
  return !inD && !inS && depth <= 0;
}

export interface ParsedSecguardTomlResult {
  valid: boolean;
  errors: string[];
  structured: SecguardTomlStructured;
  presentSections: string[];
  presentKeys: string[];
}

export function parseSecguardToml(
  rawToml: string,
  fallbackBase?: SecguardTomlStructured,
): ParsedSecguardTomlResult {
  // Note: secguard.toml omits sections to imply built-in defaults, so start from clean default unless fallbackBase provided
  const cfg = structuredCloneConfig(fallbackBase || createDefaultUserTomlStructured());
  // Reset map fields when parsing fresh sections so deleted entries disappear
  let clearedIteratorMap = false;
  let clearedTruncWrappers = false;

  const errors: string[] = [];
  const presentSections = new Set<string>();
  const presentKeys = new Set<string>();

  const lines = String(rawToml || '').split(/\r?\n/);
  let currentSection = '';

  const asStrList = (val: ParsedTomlValue): string[] =>
    Array.isArray(val) ? val.map((x) => String(x).trim()).filter(Boolean) : [String(val).trim()].filter(Boolean);

  for (let idx = 0; idx < lines.length; idx++) {
    const lineNo = idx + 1;
    const rawLine = lines[idx];
    const clean = stripTomlComment(rawLine).trim();
    if (!clean) continue;

    if (clean.startsWith('[') && clean.endsWith(']')) {
      const sec = clean.slice(1, -1).trim();
      if (!/^[a-zA-Z0-9_.-]+$/.test(sec)) {
        errors.push(`第 ${lineNo} 行 Section 名称不合法: [${sec}]`);
      } else {
        currentSection = sec;
        presentSections.add(sec);
        if (sec === 'iterator_macros.macros' && !clearedIteratorMap) {
          cfg.iterator_macros.macros = {};
          clearedIteratorMap = true;
        }
        if (sec === 'integer_overflow.truncating_wrappers' && !clearedTruncWrappers) {
          cfg.integer_overflow.truncating_wrappers = {};
          clearedTruncWrappers = true;
        }
      }
      continue;
    }

    const eqIdx = clean.indexOf('=');
    if (eqIdx <= 0) {
      errors.push(`第 ${lineNo} 行语法错误，期望 key = value 格式`);
      continue;
    }

    const key = clean.slice(0, eqIdx).trim();
    if (!/^[a-zA-Z0-9_.-]+$/.test(key)) {
      errors.push(`第 ${lineNo} 行配置键名不合法: ${key}`);
      continue;
    }

    let expr = clean.slice(eqIdx + 1).trim();
    if (expr.startsWith('"""') && !(expr.length >= 6 && expr.endsWith('"""'))) {
      const buf: string[] = [rawLine.slice(rawLine.indexOf('=') + 1).trimStart()];
      let closed = false;
      while (idx + 1 < lines.length) {
        idx++;
        const nextRaw = lines[idx];
        buf.push(nextRaw);
        if (nextRaw.trimEnd().endsWith('"""')) {
          closed = true;
          break;
        }
      }
      if (!closed) {
        errors.push(`第 ${lineNo} 行多行字符串 """ 未闭合`);
        continue;
      }
      expr = buf.join('\n').trim();
    } else if (expr.startsWith('[') && !isBracketClosed(expr)) {
      const buf: string[] = [expr];
      let closed = false;
      while (idx + 1 < lines.length) {
        idx++;
        const nextClean = stripTomlComment(lines[idx]).trim();
        if (nextClean) buf.push(nextClean);
        const joined = buf.join(' ');
        if (isBracketClosed(joined)) {
          expr = joined;
          closed = true;
          break;
        }
      }
      if (!closed) {
        errors.push(`第 ${lineNo} 行多行数组 [ 未闭合`);
        continue;
      }
    }

    const parsed = parseTomlValue(expr, lineNo);
    if (!parsed.ok) {
      errors.push(parsed.error);
      continue;
    }

    const fullKey = currentSection ? `${currentSection}.${key}` : key;
    presentKeys.add(fullKey);
    const val = parsed.value;

    // Map-style sections
    if (currentSection === 'iterator_macros.macros') {
      if (!Array.isArray(val)) {
        errors.push(`第 ${lineNo} 行 [iterator_macros.macros] 期望整数数组，例如 ${key} = [1]`);
      } else {
        const nums: number[] = [];
        for (const item of val) {
          const n = Number(item);
          if (!Number.isInteger(n) || n < 0) {
            errors.push(`第 ${lineNo} 行迭代器参数下标必须为 >= 0 的整数: ${String(item)}`);
          } else {
            nums.push(n);
          }
        }
        cfg.iterator_macros.macros[key] = Array.from(new Set(nums)).sort((a, b) => a - b);
      }
      continue;
    }

    if (currentSection === 'integer_overflow.truncating_wrappers') {
      if (Array.isArray(val) || typeof val !== 'number' || !Number.isInteger(val) || val < 0) {
        errors.push(
          `第 ${lineNo} 行 [integer_overflow.truncating_wrappers] 期望 0-based 非负整数下标，例如 ${key} = 1`,
        );
      } else {
        cfg.integer_overflow.truncating_wrappers[key] = clampInt(val, 0, 32);
      }
      continue;
    }

    switch (fullKey) {
      case 'trusted_macros.names':
        cfg.trusted_macros.names = asStrList(val);
        break;
      case 'banned_functions.names':
        cfg.banned_functions.names = asStrList(val);
        break;
      case 'exclude.paths':
        cfg.exclude.paths = asStrList(val);
        break;
      case 'disabled_types.types':
        cfg.disabled_types.types = asStrList(val);
        break;
      case 'allocators.names':
        cfg.allocators.names = asStrList(val);
        break;
      case 'deallocators.names':
        cfg.deallocators.names = asStrList(val);
        break;
      case 'ownership_transfer_calls.names':
        cfg.ownership_transfer_calls.names = asStrList(val);
        break;
      case 'nullability.non_null_returns.names':
        cfg.nullability.non_null_returns.names = asStrList(val);
        break;
      case 'uninit.initialization_macros':
        cfg.uninit.initialization_macros = asStrList(val);
        break;
      case 'scan.skip_detectors':
        cfg.scan.skip_detectors = asStrList(val);
        break;
      case 'scan.memory_pressure_enabled':
        cfg.scan.memory_pressure_enabled = Boolean(val);
        break;
      case 'scan.memory_high_watermark_mb':
        cfg.scan.memory_high_watermark_mb = clampInt(Number(val), 0, 524288);
        break;
      case 'scan.memory_low_watermark_mb':
        cfg.scan.memory_low_watermark_mb = clampInt(Number(val), 0, 524288);
        break;
      case 'scan.max_cached_trees':
        cfg.scan.max_cached_trees = clampInt(Number(val), -1, 100000);
        break;
      case 'scan.cfg_cache_max_entries':
        cfg.scan.cfg_cache_max_entries = clampInt(Number(val), 10, 100000);
        break;
      case 'scan.cfg_cache_max_total_nodes':
        cfg.scan.cfg_cache_max_total_nodes = clampInt(Number(val), 1000, 10000000);
        break;
      case 'scan.go_mem_limit_mb':
        cfg.scan.go_mem_limit_mb = clampInt(Number(val), 0, 524288);
        break;
      case 'scan.go_gc_percent':
        cfg.scan.go_gc_percent = clampInt(Number(val), 0, 1000);
        break;
      case 'scan.sqlite_cache_mb':
        cfg.scan.sqlite_cache_mb = clampInt(Number(val), 0, 32768);
        break;
      case 'scan.sqlite_mmap_mb':
        cfg.scan.sqlite_mmap_mb = clampInt(Number(val), 0, 65536);
        break;
      case 'scan.graph_builders_concurrency':
        cfg.scan.graph_builders_concurrency = clampInt(Number(val), 1, 64);
        break;
      case 'scan.detector_concurrency':
        cfg.scan.detector_concurrency = clampInt(Number(val), 1, 64);
        break;
      case 'scan.plan_concurrency':
        cfg.scan.plan_concurrency = clampInt(Number(val), 1, 64);
        break;
      default:
        // Allow extra forward-compatible keys
        break;
    }
  }

  return {
    valid: errors.length === 0,
    errors,
    structured: cfg,
    presentSections: Array.from(presentSections),
    presentKeys: Array.from(presentKeys),
  };
}

/**
 * Per docs/config.md, project-level secguard.toml uses whole-file override semantics
 * (it does NOT merge field-by-field with ~/.codeagent/secguard.toml).
 * Still, computing changed keys against user baseline helps admins audit diffs.
 */
export function computeEffectiveRepoPreview(
  userCfg: SecguardTomlStructured,
  repoCfg: SecguardTomlStructured,
  repoCustomized: boolean,
  overrideMode: SecguardRepoOverrideMode,
): { merged: SecguardTomlStructured; overriddenKeys: string[] } {
  const diffKeys: string[] = [];
  const checkDiff = (key: string, a: unknown, b: unknown) => {
    if (JSON.stringify(a) !== JSON.stringify(b)) {
      diffKeys.push(key);
    }
  };

  checkDiff('trusted_macros.names', userCfg.trusted_macros.names, repoCfg.trusted_macros.names);
  checkDiff('iterator_macros.macros', userCfg.iterator_macros.macros, repoCfg.iterator_macros.macros);
  checkDiff('banned_functions.names', userCfg.banned_functions.names, repoCfg.banned_functions.names);
  checkDiff('exclude.paths', userCfg.exclude.paths, repoCfg.exclude.paths);
  checkDiff('disabled_types.types', userCfg.disabled_types.types, repoCfg.disabled_types.types);
  checkDiff('allocators.names', userCfg.allocators.names, repoCfg.allocators.names);
  checkDiff('deallocators.names', userCfg.deallocators.names, repoCfg.deallocators.names);
  checkDiff(
    'ownership_transfer_calls.names',
    userCfg.ownership_transfer_calls.names,
    repoCfg.ownership_transfer_calls.names,
  );
  checkDiff(
    'nullability.non_null_returns.names',
    userCfg.nullability.non_null_returns.names,
    repoCfg.nullability.non_null_returns.names,
  );
  checkDiff(
    'integer_overflow.truncating_wrappers',
    userCfg.integer_overflow.truncating_wrappers,
    repoCfg.integer_overflow.truncating_wrappers,
  );
  checkDiff(
    'uninit.initialization_macros',
    userCfg.uninit.initialization_macros,
    repoCfg.uninit.initialization_macros,
  );
  checkDiff('scan.skip_detectors', userCfg.scan.skip_detectors, repoCfg.scan.skip_detectors);
  checkDiff(
    'scan.memory_pressure_enabled',
    userCfg.scan.memory_pressure_enabled,
    repoCfg.scan.memory_pressure_enabled,
  );
  checkDiff(
    'scan.max_cached_trees',
    userCfg.scan.max_cached_trees,
    repoCfg.scan.max_cached_trees,
  );
  checkDiff(
    'scan.cfg_cache_max_entries',
    userCfg.scan.cfg_cache_max_entries,
    repoCfg.scan.cfg_cache_max_entries,
  );

  if (!repoCustomized || overrideMode === 'DISABLED') {
    return {
      merged: structuredCloneConfig(userCfg),
      overriddenKeys: [],
    };
  }

  return {
    merged: structuredCloneConfig(repoCfg),
    overriddenKeys: diffKeys,
  };
}

export function countSecguardContracts(cfg: SecguardTomlStructured): number {
  return (
    cfg.trusted_macros.names.length +
    Object.keys(cfg.iterator_macros.macros).length +
    cfg.banned_functions.names.length +
    cfg.allocators.names.length +
    cfg.deallocators.names.length +
    cfg.ownership_transfer_calls.names.length +
    cfg.nullability.non_null_returns.names.length +
    Object.keys(cfg.integer_overflow.truncating_wrappers).length +
    cfg.uninit.initialization_macros.length
  );
}
