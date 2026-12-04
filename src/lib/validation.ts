/**
 * Shared frontend parameter validation helpers aligned with backend-java
 * domain constraints (SafeUrlValidator, FiveFieldCronSupport, ComputeAccount,
 * ScanSchedule, SecguardTomlSupport, and AccessControlApplicationService).
 */

export function validateNonEmpty(raw: string | null | undefined, label: string, maxLen = 128): string | null {
  const val = (raw ?? '').trim();
  if (!val) return `${label}不能为空。`;
  if (val.length > maxLen) return `${label}长度不能超过 ${maxLen} 个字符。`;
  return null;
}

export function validateIntRange(
  raw: number | string | null | undefined,
  min: number,
  max: number,
  label: string
): string | null {
  if (raw === '' || raw === null || raw === undefined) {
    return `${label}不能为空。`;
  }
  const num = typeof raw === 'number' ? raw : Number(String(raw).trim());
  if (!Number.isFinite(num) || !Number.isInteger(num)) {
    return `${label}必须为整数。`;
  }
  if (num < min || num > max) {
    return `${label}必须在 ${min} 到 ${max} 之间。`;
  }
  return null;
}

export function validateRepoGitUrl(raw: string | null | undefined): string | null {
  const trimmed = (raw ?? '').trim();
  if (!trimmed) return 'Git 仓库地址 (git_url) 不能为空。';
  if (/\s/.test(trimmed)) return 'Git 仓库地址不能包含空白字符。';
  if (trimmed.startsWith('git@')) {
    const colonIdx = trimmed.indexOf(':');
    if (colonIdx <= 4 || colonIdx >= trimmed.length - 1) {
      return 'SSH Git 地址格式不正确，示例：git@git.internal.corp:group/repo.git';
    }
    const host = trimmed.slice(4, colonIdx).toLowerCase();
    if (host === '169.254.169.254' || host === 'metadata.google.internal') {
      return '禁止配置云元数据保留地址作为 Git 仓库地址。';
    }
    return null;
  }
  try {
    const parsed = new URL(trimmed);
    const scheme = parsed.protocol.replace(':', '').toLowerCase();
    if (!['https', 'http', 'ssh'].includes(scheme)) {
      return '仅支持 https/http/ssh/git@ 协议仓库地址。';
    }
    const host = parsed.hostname.toLowerCase();
    if (!host) {
      return '仓库地址缺少合法主机名。';
    }
    if (host === '169.254.169.254' || host === 'metadata.google.internal') {
      return '禁止配置云元数据保留地址作为 Git 仓库地址。';
    }
    return null;
  } catch {
    return '仓库地址不是有效的 URI（支持 https://、http://、ssh:// 或 git@host:org/repo.git）。';
  }
}

export function validateSafeHttpUrl(
  raw: string | null | undefined,
  label: string,
  required = true
): string | null {
  const trimmed = (raw ?? '').trim();
  if (!trimmed) {
    return required ? `${label}不能为空。` : null;
  }
  if (/\s/.test(trimmed)) {
    return `${label}不能包含空白字符。`;
  }
  try {
    const parsed = new URL(trimmed);
    const scheme = parsed.protocol.replace(':', '').toLowerCase();
    if (!['http', 'https'].includes(scheme)) {
      return `${label}仅支持 http:// 或 https:// 协议。`;
    }
    const host = parsed.hostname.toLowerCase();
    if (!host) {
      return `${label}缺少合法主机名。`;
    }
    if (host === '169.254.169.254' || host === 'metadata.google.internal') {
      return `禁止配置云元数据保留地址作为${label}。`;
    }
    return null;
  } catch {
    return `${label}不是有效的 HTTP/HTTPS 地址。`;
  }
}

export function validateDomainHost(raw: string | null | undefined, label = 'Git 主机域名'): string | null {
  const trimmed = (raw ?? '').trim();
  if (!trimmed) return `${label}不能为空。`;
  if (/^https?:\/\//i.test(trimmed) || trimmed.includes('/')) {
    return `${label}只需填写纯域名或主机（例如 gitlab.internal.corp），不要包含协议或路径。`;
  }
  const lower = trimmed.toLowerCase();
  if (lower === '169.254.169.254' || lower === 'metadata.google.internal') {
    return `禁止配置云元数据保留地址作为${label}。`;
  }
  if (!/^[a-zA-Z0-9][a-zA-Z0-9._:-]{0,253}$/.test(trimmed)) {
    return `${label}格式无效。`;
  }
  return null;
}

export function validateGitBranch(raw: string | null | undefined, label = '目标分支', required = true): string | null {
  const trimmed = (raw ?? '').trim();
  if (!trimmed) return required ? `${label}不能为空。` : null;
  if (trimmed.length > 128) return `${label}长度不能超过 128 个字符。`;
  if (/[\s~^:?*[\]\\]/.test(trimmed) || trimmed.includes('..') || trimmed.startsWith('/') || trimmed.endsWith('/') || trimmed.endsWith('.')) {
    return `${label}包含非法分支名字符（不允许空格、..、~、^、: 等）。`;
  }
  return null;
}

export function validateVersionCode(raw: string | null | undefined, label = '版本线标识', required = true): string | null {
  const trimmed = (raw ?? '').trim();
  if (!trimmed) return required ? `${label}不能为空。` : null;
  if (trimmed.length > 64) return `${label}长度不能超过 64 个字符。`;
  if (/[\s/\\]/.test(trimmed) || trimmed.includes('..')) {
    return `${label}不能包含空格、斜杠或 .. 字符。`;
  }
  return null;
}

const CRON_FIELD_RANGES: Array<{ min: number; max: number; names?: RegExp; label: string }> = [
  { min: 0, max: 59, label: '分钟' },
  { min: 0, max: 23, label: '小时' },
  { min: 1, max: 31, label: '日期' },
  { min: 1, max: 12, names: /^(JAN|FEB|MAR|APR|MAY|JUN|JUL|AUG|SEP|OCT|NOV|DEC)$/i, label: '月份' },
  { min: 0, max: 7, names: /^(SUN|MON|TUE|WED|THU|FRI|SAT)$/i, label: '星期' },
];

function isValidCronAtom(atom: string, min: number, max: number, names?: RegExp): boolean {
  if (/^\d+$/.test(atom)) {
    const n = Number(atom);
    return n >= min && n <= max;
  }
  return Boolean(names && names.test(atom));
}

function isValidCronToken(token: string, min: number, max: number, names?: RegExp): boolean {
  if (!token) return false;
  const segments = token.split(',');
  return segments.every((seg) => {
    const stepParts = seg.split('/');
    if (stepParts.length > 2) return false;
    const [base, stepStr] = stepParts;
    if (stepStr !== undefined) {
      if (!/^\d+$/.test(stepStr) || Number(stepStr) < 1) return false;
    }
    if (base === '*') return true;
    const rangeParts = base.split('-');
    if (rangeParts.length === 1) {
      return isValidCronAtom(rangeParts[0], min, max, names);
    }
    if (rangeParts.length === 2) {
      return (
        isValidCronAtom(rangeParts[0], min, max, names) &&
        isValidCronAtom(rangeParts[1], min, max, names)
      );
    }
    return false;
  });
}

export function validateFiveFieldCron(
  raw: string | null | undefined,
  label = 'Cron 表达式',
  required = true
): string | null {
  const trimmed = (raw ?? '').trim();
  if (!trimmed) return required ? `${label}不能为空。` : null;
  const parts = trimmed.split(/\s+/);
  if (parts.length !== 5) {
    return `${label}仅支持标准 5 段 Unix Cron 表达式（分 时 日 月 周，例如 0 1 * * *）。`;
  }
  for (let i = 0; i < 5; i += 1) {
    const spec = CRON_FIELD_RANGES[i];
    if (!isValidCronToken(parts[i], spec.min, spec.max, spec.names)) {
      return `${label}第 ${i + 1} 段（${spec.label}）语法无效：${parts[i]}`;
    }
  }
  return null;
}

export function validateTimeHHmm(raw: string | null | undefined, label = '执行时间'): string | null {
  const trimmed = (raw ?? '').trim();
  if (!/^\d{2}:\d{2}$/.test(trimmed)) {
    return `${label}格式必须为 HH:mm（例如 01:00）。`;
  }
  const [hh, mm] = trimmed.split(':').map(Number);
  if (hh < 0 || hh > 23 || mm < 0 || mm > 59) {
    return `${label}小时须在 00-23，分钟须在 00-59 之间。`;
  }
  return null;
}

export function validateSshHost(raw: string | null | undefined, required = false): string | null {
  const trimmed = (raw ?? '').trim();
  if (!trimmed) return required ? 'SSH 执行机地址不能为空。' : null;
  const lower = trimmed.toLowerCase();
  if (lower === '169.254.169.254' || lower === 'metadata.google.internal') {
    return '禁止配置云元数据保留地址作为 SSH 执行机。';
  }
  if (!/^[a-zA-Z0-9][a-zA-Z0-9._:-]{0,253}$/.test(trimmed)) {
    return 'SSH 服务器地址格式无效（请输入内网域名或 IP）。';
  }
  return null;
}

export function validateSshUsername(raw: string | null | undefined, required = false): string | null {
  const trimmed = (raw ?? '').trim();
  if (!trimmed) return required ? 'SSH 登录用户名不能为空。' : null;
  if (!/^[a-zA-Z0-9._-]{1,64}$/.test(trimmed)) {
    return 'SSH 用户名仅允许字母、数字及 . _ -（1-64 位）。';
  }
  return null;
}

export function validateAgentSlashCommand(
  raw: string | null | undefined,
  label = 'Agent Slash 扫描指令',
  required = true
): string | null {
  const trimmed = (raw ?? '').trim();
  if (!trimmed) return required ? `${label}不能为空。` : null;
  if (trimmed === '/' || trimmed.includes('..') || !/^\/[a-zA-Z0-9._/@:-]+$/.test(trimmed)) {
    return `${label}必须为以 / 开头的安全指令或路径（如 /secguard-clang/secguard 或 /secguard-clang:secguard）。`;
  }
  return null;
}

export function validatePosixPath(
  raw: string | null | undefined,
  label = '远程工作目录',
  required = true
): string | null {
  const trimmed = (raw ?? '').trim().replace(/\/+$/, '');
  if (!trimmed) return required ? `${label}不能为空。` : null;
  if (trimmed.includes('..') || !/^\/[a-zA-Z0-9._/@-]+$/.test(trimmed)) {
    return `${label}必须为安全的 POSIX 绝对路径（如 /tmp/secguard-runs）。`;
  }
  return null;
}

export function validateUsername(raw: string | null | undefined, label = '账号用户名'): string | null {
  const trimmed = (raw ?? '').trim();
  if (!trimmed) return `${label}不能为空。`;
  if (!/^[a-zA-Z0-9._@-]{2,64}$/.test(trimmed)) {
    return `${label}必须为 2-64 位字母、数字或 . _ @ - 字符。`;
  }
  return null;
}

export function validateEmail(raw: string | null | undefined, required = false): string | null {
  const trimmed = (raw ?? '').trim();
  if (!trimmed) return required ? '邮箱地址不能为空。' : null;
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(trimmed)) {
    return '邮箱地址格式无效。';
  }
  return null;
}

export function validateCommitSha(raw: string | null | undefined, required = false): string | null {
  const trimmed = (raw ?? '').trim();
  if (!trimmed) return required ? 'Commit SHA 不能为空。' : null;
  if (!/^[0-9a-fA-F]{7,40}$/.test(trimmed)) {
    return 'Commit SHA 须为 7 至 40 位十六进制字符（0-9, a-f）。';
  }
  return null;
}

export function validateTomlWatermarks(
  highWatermarkMb: number,
  lowWatermarkMb: number
): string | null {
  if (highWatermarkMb > 0 && lowWatermarkMb > highWatermarkMb) {
    return '低水位恢复阈值 (memory_low_watermark_mb) 不能大于高水位挂起阈值 (memory_high_watermark_mb)。';
  }
  return null;
}
