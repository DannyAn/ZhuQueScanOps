import type { ScheduleFrequency } from '../src/shared/types';

export interface ZonedDateParts {
  year: number;
  month: number; // 1..12
  day: number; // 1..31
  hour: number; // 0..23
  minute: number; // 0..59
  dayOfWeek: number; // 0..6 (0=Sunday)
  slotKeyMinute: string; // YYYY-MM-DDTHH:MM
}

const WEEKDAY_MAP: Record<string, number> = {
  Sun: 0,
  Mon: 1,
  Tue: 2,
  Wed: 3,
  Thu: 4,
  Fri: 5,
  Sat: 6,
};

export function isValidTimeZone(tz: string): boolean {
  try {
    new Intl.DateTimeFormat('en-US', { timeZone: tz }).format(new Date());
    return true;
  } catch {
    return false;
  }
}

export function normalizeTimeZone(tz?: string): string {
  const candidate = (tz || '').trim() || 'Asia/Shanghai';
  return isValidTimeZone(candidate) ? candidate : 'Asia/Shanghai';
}

export function getZonedDateParts(date: Date, timeZone: string): ZonedDateParts {
  const tz = normalizeTimeZone(timeZone);
  const fmt = new Intl.DateTimeFormat('en-US', {
    timeZone: tz,
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    weekday: 'short',
    hourCycle: 'h23',
  });
  const parts = fmt.formatToParts(date);
  const get = (type: string) => parts.find((p) => p.type === type)?.value || '';
  const year = Number(get('year'));
  const month = Number(get('month'));
  const day = Number(get('day'));
  let hour = Number(get('hour'));
  if (hour === 24) hour = 0;
  const minute = Number(get('minute'));
  const dayOfWeek = WEEKDAY_MAP[get('weekday')] ?? date.getDay();
  const pad = (n: number) => String(n).padStart(2, '0');
  const slotKeyMinute = `${year}-${pad(month)}-${pad(day)}T${pad(hour)}:${pad(minute)}@${tz}`;
  return { year, month, day, hour, minute, dayOfWeek, slotKeyMinute };
}

function parseCronField(field: string, min: number, max: number, normalizeSeven = false): Set<number> | null {
  const trimmed = field.trim();
  if (!trimmed) return null;
  const result = new Set<number>();

  for (const part of trimmed.split(',')) {
    const token = part.trim();
    if (!token) return null;

    const [rangePart, stepStr] = token.split('/');
    const step = stepStr !== undefined ? Number(stepStr) : 1;
    if (!Number.isInteger(step) || step <= 0) return null;

    let start = min;
    let end = max;

    if (rangePart !== '*') {
      if (rangePart.includes('-')) {
        const [aStr, bStr] = rangePart.split('-');
        let a = Number(aStr);
        let b = Number(bStr);
        if (normalizeSeven) {
          if (a === 7) a = 0;
          if (b === 7) b = 0;
        }
        if (!Number.isInteger(a) || !Number.isInteger(b) || a < min || b > max || a > b) {
          return null;
        }
        start = a;
        end = b;
      } else {
        let val = Number(rangePart);
        if (normalizeSeven && val === 7) val = 0;
        if (!Number.isInteger(val) || val < min || val > max) return null;
        start = val;
        end = stepStr !== undefined ? max : val;
      }
    }

    for (let v = start; v <= end; v += step) {
      result.add(v);
    }
  }

  return result.size > 0 ? result : null;
}

export interface ParsedCron {
  minutes: Set<number>;
  hours: Set<number>;
  daysOfMonth: Set<number>;
  months: Set<number>;
  daysOfWeek: Set<number>;
  domWildcard: boolean;
  dowWildcard: boolean;
}

export function parseCronExpression(expr: string): ParsedCron | null {
  const fields = expr.trim().split(/\s+/);
  if (fields.length !== 5) return null;
  const minutes = parseCronField(fields[0], 0, 59);
  const hours = parseCronField(fields[1], 0, 23);
  const daysOfMonth = parseCronField(fields[2], 1, 31);
  const months = parseCronField(fields[3], 1, 12);
  const daysOfWeek = parseCronField(fields[4], 0, 6, true);
  if (!minutes || !hours || !daysOfMonth || !months || !daysOfWeek) return null;
  return {
    minutes,
    hours,
    daysOfMonth,
    months,
    daysOfWeek,
    domWildcard: fields[2].trim() === '*',
    dowWildcard: fields[4].trim() === '*',
  };
}

export function matchesZonedParts(parsed: ParsedCron, parts: ZonedDateParts): boolean {
  if (!parsed.months.has(parts.month)) return false;
  if (!parsed.hours.has(parts.hour)) return false;
  if (!parsed.minutes.has(parts.minute)) return false;

  const domMatch = parsed.daysOfMonth.has(parts.day);
  const dowMatch = parsed.daysOfWeek.has(parts.dayOfWeek);

  if (parsed.domWildcard && parsed.dowWildcard) return true;
  if (parsed.domWildcard) return dowMatch;
  if (parsed.dowWildcard) return domMatch;
  return domMatch || dowMatch;
}

export function buildCronForSchedule(
  frequency: ScheduleFrequency,
  runTime: string,
  dayOfWeek = 1,
  customCron?: string,
): string {
  const [hhRaw, mmRaw] = (runTime || '01:00').split(':');
  const hh = Math.min(Math.max(Number(hhRaw) || 0, 0), 23);
  const mm = Math.min(Math.max(Number(mmRaw) || 0, 0), 59);
  const dow = Math.min(Math.max(Number(dayOfWeek) || 0, 0), 6);

  if (frequency === 'CUSTOM_CRON' && customCron?.trim()) {
    return customCron.trim();
  }
  if (frequency === 'WEEKLY') {
    return `${mm} ${hh} * * ${dow}`;
  }
  return `${mm} ${hh} * * *`;
}

export function computeNextRunAtZoned(params: {
  frequency: ScheduleFrequency;
  runTime: string;
  dayOfWeek?: number;
  cronExpression?: string;
  timeZone?: string;
  fromDate?: Date;
}): string {
  const tz = normalizeTimeZone(params.timeZone);
  const expr = buildCronForSchedule(
    params.frequency,
    params.runTime,
    params.dayOfWeek,
    params.cronExpression,
  );
  const parsed = parseCronExpression(expr);
  const base = params.fromDate ? new Date(params.fromDate.getTime()) : new Date();
  // Start searching from next whole minute
  base.setSeconds(0, 0);
  base.setMinutes(base.getMinutes() + 1);

  if (!parsed) {
    return new Date(base.getTime() + 24 * 3600_000).toISOString();
  }

  // Smart stepping: check up to 35 days by skipping non-matching hours/days quickly
  const maxSteps = 35 * 24 * 60;
  let cursorMs = base.getTime();
  for (let i = 0; i < maxSteps; i++) {
    const candidate = new Date(cursorMs);
    const parts = getZonedDateParts(candidate, tz);

    if (!parsed.months.has(parts.month)) {
      cursorMs += (60 - parts.minute) * 60_000;
      continue;
    }

    const domOk = parsed.domWildcard || parsed.daysOfMonth.has(parts.day);
    const dowOk = parsed.dowWildcard || parsed.daysOfWeek.has(parts.dayOfWeek);
    const dayMatches =
      parsed.domWildcard && parsed.dowWildcard
        ? true
        : parsed.domWildcard
          ? dowOk
          : parsed.dowWildcard
            ? domOk
            : domOk || dowOk;

    if (!dayMatches) {
      // Jump 60 minutes ahead when current hour/day does not match
      cursorMs += 60 * 60_000;
      // Align to minute 00 only if we want, or just step safely by 1 hour? Wait: if we jump 60 mins we keep current minute offset!
      // Instead jump to 00 minute of next hour so we never skip a minute!
      cursorMs -= parts.minute * 60_000;
      continue;
    }

    if (!parsed.hours.has(parts.hour)) {
      cursorMs += (60 - parts.minute) * 60_000;
      continue;
    }

    if (parsed.minutes.has(parts.minute)) {
      return candidate.toISOString();
    }

    cursorMs += 60_000;
  }

  return new Date(base.getTime() + 24 * 3600_000).toISOString();
}
