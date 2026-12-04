import {
  AlertTriangle,
  Ban,
  CheckCircle2,
  Clock,
  GitMerge,
  Layers,
  Play,
  ShieldAlert,
  ShieldCheck,
  Ticket,
  XCircle,
} from 'lucide-react';
import type {
  DtsTicketStatus,
  FindingStatus,
  ScanExecutionMode,
  ScanTaskStatus,
  Severity,
} from '../shared/types';

export function SeverityLabel({ severity }: { severity: Severity }) {
  const map: Record<Severity, { text: string; cls: string }> = {
    CRITICAL: { text: '严重', cls: 'text-red-700 font-semibold' },
    HIGH: { text: '高危', cls: 'text-amber-700 font-semibold' },
    MEDIUM: { text: '中危', cls: 'text-slate-700 font-medium' },
    LOW: { text: '低危', cls: 'text-slate-500 font-normal' },
  };
  const cfg = map[severity];
  return (
    <span className={`inline-flex items-center gap-1.5 text-xs whitespace-nowrap ${cfg.cls}`}>
      {severity === 'CRITICAL' && <ShieldAlert className="w-3.5 h-3.5 shrink-0" />}
      {severity === 'HIGH' && <AlertTriangle className="w-3.5 h-3.5 shrink-0" />}
      <span>{cfg.text}</span>
    </span>
  );
}

export function FindingStatusLabel({ status }: { status: FindingStatus }) {
  const map: Record<FindingStatus, { text: string; cls: string; icon: typeof Clock }> = {
    OPEN: { text: '待确认', cls: 'text-amber-700 font-semibold', icon: Clock },
    CONFIRMED_TP: { text: '确认真实漏洞', cls: 'text-red-700 font-semibold', icon: ShieldAlert },
    CONFIRMED_FP: { text: '研发确认误报', cls: 'text-slate-700 font-medium', icon: ShieldCheck },
    INHERITED_FP: { text: '自动继承误报', cls: 'text-emerald-700 font-medium', icon: GitMerge },
    FIXED: { text: '已修复关闭', cls: 'text-slate-500 font-normal', icon: CheckCircle2 },
  };
  const cfg = map[status];
  const Icon = cfg.icon;
  return (
    <span className={`inline-flex items-center gap-1.5 text-xs whitespace-nowrap ${cfg.cls}`}>
      <Icon className="w-3.5 h-3.5 shrink-0" />
      <span>{cfg.text}</span>
    </span>
  );
}

export function DtsStatusLabel({ status }: { status: DtsTicketStatus }) {
  const map: Record<DtsTicketStatus, { text: string; cls: string }> = {
    OPEN: { text: '待处理', cls: 'text-red-700 font-semibold' },
    IN_PROGRESS: { text: '修复中', cls: 'text-amber-700 font-semibold' },
    RESOLVED: { text: '已解决', cls: 'text-emerald-700 font-medium' },
    CLOSED: { text: '已闭环', cls: 'text-slate-500 font-normal' },
  };
  const cfg = map[status];
  return (
    <span className={`inline-flex items-center gap-1.5 text-xs whitespace-nowrap ${cfg.cls}`}>
      <Ticket className="w-3.5 h-3.5 shrink-0" />
      <span>{cfg.text}</span>
    </span>
  );
}

export function ScanTaskStatusLabel({ status }: { status: ScanTaskStatus }) {
  const map: Record<ScanTaskStatus, { text: string; cls: string; icon: typeof Clock }> = {
    PENDING: { text: '待执行', cls: 'text-slate-600 font-medium', icon: Clock },
    QUEUED: { text: '排队中', cls: 'text-amber-700 font-medium', icon: Layers },
    RUNNING: { text: '执行中', cls: 'text-blue-700 font-semibold', icon: Play },
    SUCCEEDED: { text: '执行成功', cls: 'text-emerald-700 font-semibold', icon: CheckCircle2 },
    PARTIAL_FAILED: { text: '部分失败', cls: 'text-amber-700 font-semibold', icon: AlertTriangle },
    FAILED: { text: '执行失败', cls: 'text-red-700 font-semibold', icon: XCircle },
    CANCELLED: { text: '已取消', cls: 'text-slate-400 font-normal', icon: Ban },
  };
  const cfg = map[status];
  const Icon = cfg.icon;
  return (
    <span className={`inline-flex items-center gap-1.5 text-xs whitespace-nowrap ${cfg.cls}`}>
      <Icon className="w-3.5 h-3.5 shrink-0" />
      <span>{cfg.text}</span>
    </span>
  );
}

export function ExecutionModeLabel({ mode }: { mode: ScanExecutionMode }) {
  const map: Record<ScanExecutionMode, string> = {
    MANUAL: '手工执行',
    BATCH: '批量执行',
    SCHEDULED: '定期执行',
  };
  return <span className="text-xs text-slate-700 whitespace-nowrap">{map[mode]}</span>;
}

export function formatShortTime(iso: string | null): string {
  if (!iso) return '尚未执行';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString('zh-CN', {
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    hour12: false,
  });
}

export function formatDurationMs(ms?: number | null): string {
  if (ms === null || ms === undefined || ms < 0) return '-';
  const totalSec = Math.round(ms / 1000);
  if (totalSec < 60) return `${totalSec}s`;
  const mins = Math.floor(totalSec / 60);
  const secs = totalSec % 60;
  if (mins < 60) return secs > 0 ? `${mins}m ${secs}s` : `${mins}m`;
  const hrs = Math.floor(mins / 60);
  const remMins = mins % 60;
  return `${hrs}h ${remMins}m`;
}
