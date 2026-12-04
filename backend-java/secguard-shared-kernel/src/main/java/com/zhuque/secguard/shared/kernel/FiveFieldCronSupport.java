package com.zhuque.secguard.shared.kernel;

import org.springframework.scheduling.support.CronExpression;

import java.time.Instant;
import java.time.ZoneId;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.time.temporal.ChronoUnit;

/**
 * Utility supporting standard 5-field Unix cron expressions ("min hour dom mon dow")
 * with explicit timezone handling (default Asia/Shanghai).
 */
public final class FiveFieldCronSupport {

    private static final DateTimeFormatter SLOT_FORMATTER = DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm");

    private FiveFieldCronSupport() {}

    public static CronExpression parseFiveField(String fiveFieldCron) {
        if (fiveFieldCron == null || fiveFieldCron.isBlank()) {
            throw new IllegalArgumentException("Cron 表达式不能为空。");
        }
        String[] parts = fiveFieldCron.trim().split("\\s+");
        if (parts.length == 6) {
            return CronExpression.parse(fiveFieldCron.trim());
        }
        if (parts.length != 5) {
            throw new IllegalArgumentException("仅支持标准 5 段 Cron 表达式（分 时 日 月 周）。");
        }
        return CronExpression.parse("0 " + String.join(" ", parts));
    }

    public static String buildCronFromFrequency(ScheduleFrequency frequency, String runTime, int dayOfWeek, String customCron) {
        if (frequency == ScheduleFrequency.CUSTOM_CRON) {
            parseFiveField(customCron);
            return customCron.trim();
        }
        String effectiveTime = (runTime == null || !runTime.matches("^\\d{2}:\\d{2}$")) ? "01:00" : runTime;
        String[] hhmm = effectiveTime.split(":");
        int hour = Integer.parseInt(hhmm[0]);
        int minute = Integer.parseInt(hhmm[1]);
        if (hour < 0 || hour > 23 || minute < 0 || minute > 59) {
            throw new IllegalArgumentException("执行时间格式无效，应为 HH:mm。");
        }
        if (frequency == ScheduleFrequency.WEEKLY) {
            int dow = Math.max(0, Math.min(6, dayOfWeek));
            return String.format("%d %d * * %d", minute, hour, dow);
        }
        return String.format("%d %d * * *", minute, hour);
    }

    public static Instant computeNextRun(String fiveFieldCron, String timezone, Instant fromInstant) {
        ZoneId zone = safeZone(timezone);
        CronExpression expr = parseFiveField(fiveFieldCron);
        ZonedDateTime base = ZonedDateTime.ofInstant(fromInstant, zone).truncatedTo(ChronoUnit.MINUTES);
        ZonedDateTime next = expr.next(base);
        return next != null ? next.toInstant() : null;
    }

    public static boolean matchesCurrentMinute(String fiveFieldCron, String timezone, Instant now) {
        ZoneId zone = safeZone(timezone);
        CronExpression expr = parseFiveField(fiveFieldCron);
        ZonedDateTime currentMinute = ZonedDateTime.ofInstant(now, zone).truncatedTo(ChronoUnit.MINUTES);
        ZonedDateTime nextFromPrev = expr.next(currentMinute.minusSeconds(1));
        return nextFromPrev != null && nextFromPrev.truncatedTo(ChronoUnit.MINUTES).equals(currentMinute);
    }

    public static String slotKey(String timezone, Instant now) {
        ZoneId zone = safeZone(timezone);
        ZonedDateTime zdt = ZonedDateTime.ofInstant(now, zone).truncatedTo(ChronoUnit.MINUTES);
        return SLOT_FORMATTER.format(zdt) + "@" + zone.getId();
    }

    public static ZoneId safeZone(String timezone) {
        if (timezone == null || timezone.isBlank()) {
            return ZoneId.of("Asia/Shanghai");
        }
        try {
            return ZoneId.of(timezone.trim());
        } catch (Exception e) {
            throw new IllegalArgumentException("不支持的时区标识: " + timezone);
        }
    }
}
