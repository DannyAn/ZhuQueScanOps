package com.zhuque.secguard.orchestration.domain.model.schedule;

import com.zhuque.secguard.shared.domain.AggregateRoot;
import com.zhuque.secguard.shared.domain.DomainException;
import com.zhuque.secguard.shared.domain.IdGenerator;
import com.zhuque.secguard.shared.kernel.FiveFieldCronSupport;
import com.zhuque.secguard.shared.kernel.OverlapPolicy;
import com.zhuque.secguard.shared.kernel.ScheduleFrequency;

import java.time.Instant;

public class ScanSchedule extends AggregateRoot<String> {

    public enum ScopeType {
        SINGLE_REPO,
        VERSION_ALL
    }

    private final String id;
    private String name;
    private ScopeType scopeType;
    private String versionCode;
    private String repoBranchId;
    private String repoName;
    private String targetBranch;
    private ScheduleFrequency frequency;
    private String cronExpression;
    private String runTime;
    private int dayOfWeek;
    private String timezone;
    private boolean enabled;
    private int concurrencyLimit;
    private int timeoutMinutes;
    private int staggerSeconds;
    private OverlapPolicy overlapPolicy;
    private int maxRetries;
    private Instant lastRunAt;
    private Instant nextRunAt;
    private String lastTaskId;
    private String lastTriggeredSlot;
    private final String createdBy;
    private final Instant createdAt;
    private Instant updatedAt;

    public ScanSchedule(
            String id, String name, ScopeType scopeType, String versionCode, String repoBranchId,
            String repoName, String targetBranch, ScheduleFrequency frequency, String cronExpression,
            String runTime, int dayOfWeek, String timezone, boolean enabled, int concurrencyLimit,
            int timeoutMinutes, int staggerSeconds, OverlapPolicy overlapPolicy, int maxRetries,
            Instant lastRunAt, Instant nextRunAt, String lastTaskId, String lastTriggeredSlot,
            String createdBy, Instant createdAt, Instant updatedAt
    ) {
        this.id = id;
        this.name = name;
        this.scopeType = scopeType;
        this.versionCode = versionCode;
        this.repoBranchId = repoBranchId;
        this.repoName = repoName;
        this.targetBranch = targetBranch;
        this.frequency = frequency;
        this.cronExpression = cronExpression;
        this.runTime = runTime;
        this.dayOfWeek = dayOfWeek;
        this.timezone = timezone;
        this.enabled = enabled;
        this.concurrencyLimit = concurrencyLimit;
        this.timeoutMinutes = timeoutMinutes;
        this.staggerSeconds = staggerSeconds;
        this.overlapPolicy = overlapPolicy;
        this.maxRetries = maxRetries;
        this.lastRunAt = lastRunAt;
        this.nextRunAt = nextRunAt;
        this.lastTaskId = lastTaskId;
        this.lastTriggeredSlot = lastTriggeredSlot;
        this.createdBy = createdBy;
        this.createdAt = createdAt;
        this.updatedAt = updatedAt;
    }

    public static ScanSchedule create(
            String name,
            ScopeType scopeType,
            String versionCode,
            String repoBranchId,
            String repoName,
            String targetBranch,
            ScheduleFrequency frequency,
            String customCron,
            String runTime,
            Integer dayOfWeek,
            String timezone,
            Integer concurrencyLimit,
            Integer timeoutMinutes,
            Integer staggerSeconds,
            OverlapPolicy overlapPolicy,
            Integer maxRetries,
            boolean enabled,
            String createdBy,
            Instant now
    ) {
        if (name == null || name.isBlank()) {
            throw new DomainException("扫描计划名称不能为空。");
        }
        if (versionCode == null || versionCode.isBlank()) {
            throw new DomainException("目标版本不能为空。");
        }
        if (scopeType == ScopeType.SINGLE_REPO && (repoBranchId == null || repoBranchId.isBlank())) {
            throw new DomainException("单仓库定时扫描计划必须指定目标仓库分支。");
        }
        String effectiveTz = (timezone == null || timezone.isBlank()) ? "Asia/Shanghai" : timezone.trim();
        FiveFieldCronSupport.safeZone(effectiveTz);

        ScheduleFrequency freq = frequency != null ? frequency : ScheduleFrequency.DAILY;
        String effectiveTime = (runTime == null || runTime.isBlank()) ? "01:00" : runTime.trim();
        int dow = dayOfWeek != null ? dayOfWeek : 1;
        String cron = FiveFieldCronSupport.buildCronFromFrequency(freq, effectiveTime, dow, customCron);
        Instant next = enabled ? FiveFieldCronSupport.computeNextRun(cron, effectiveTz, now) : null;

        return new ScanSchedule(
                IdGenerator.nextId("sched"),
                name.trim(),
                scopeType != null ? scopeType : ScopeType.VERSION_ALL,
                versionCode.trim(),
                repoBranchId,
                repoName,
                targetBranch,
                freq,
                cron,
                effectiveTime,
                dow,
                effectiveTz,
                enabled,
                concurrencyLimit != null ? Math.max(1, concurrencyLimit) : 3,
                timeoutMinutes != null ? Math.max(5, timeoutMinutes) : 30,
                staggerSeconds != null ? Math.max(0, staggerSeconds) : 0,
                overlapPolicy != null ? overlapPolicy : OverlapPolicy.SKIP_IF_RUNNING,
                maxRetries != null ? Math.max(0, maxRetries) : 2,
                null,
                next,
                null,
                null,
                (createdBy == null || createdBy.isBlank()) ? "安全治理管理员" : createdBy.trim(),
                now,
                now
        );
    }

    public void updateConfiguration(
            String name,
            ScopeType scopeType,
            String versionCode,
            String repoBranchId,
            String repoName,
            String targetBranch,
            Boolean enabled,
            ScheduleFrequency frequency,
            String customCron,
            String runTime,
            Integer dayOfWeek,
            String timezone,
            Integer concurrencyLimit,
            Integer timeoutMinutes,
            Integer staggerSeconds,
            OverlapPolicy overlapPolicy,
            Integer maxRetries,
            Instant now
    ) {
        if (name != null && !name.isBlank()) this.name = name.trim();
        if (scopeType != null) this.scopeType = scopeType;
        if (versionCode != null && !versionCode.isBlank()) this.versionCode = versionCode.trim();
        if (repoBranchId != null || this.scopeType == ScopeType.VERSION_ALL) {
            this.repoBranchId = this.scopeType == ScopeType.VERSION_ALL ? null : repoBranchId;
            this.repoName = this.scopeType == ScopeType.VERSION_ALL ? null : repoName;
            this.targetBranch = this.scopeType == ScopeType.VERSION_ALL ? null : targetBranch;
        }
        if (enabled != null) this.enabled = enabled;
        if (frequency != null) this.frequency = frequency;
        if (runTime != null && !runTime.isBlank()) this.runTime = runTime.trim();
        if (dayOfWeek != null) this.dayOfWeek = dayOfWeek;
        if (timezone != null && !timezone.isBlank()) {
            FiveFieldCronSupport.safeZone(timezone.trim());
            this.timezone = timezone.trim();
        }
        if (concurrencyLimit != null) this.concurrencyLimit = Math.max(1, concurrencyLimit);
        if (timeoutMinutes != null) this.timeoutMinutes = Math.max(5, timeoutMinutes);
        if (staggerSeconds != null) this.staggerSeconds = Math.max(0, staggerSeconds);
        if (overlapPolicy != null) this.overlapPolicy = overlapPolicy;
        if (maxRetries != null) this.maxRetries = Math.max(0, maxRetries);

        String effectiveCronInput = (customCron != null && !customCron.isBlank()) ? customCron : this.cronExpression;
        this.cronExpression = FiveFieldCronSupport.buildCronFromFrequency(
                this.frequency, this.runTime, this.dayOfWeek, effectiveCronInput
        );
        this.nextRunAt = this.enabled ? FiveFieldCronSupport.computeNextRun(this.cronExpression, this.timezone, now) : null;
        this.updatedAt = now;
    }

    public boolean isDueForSlot(Instant now, String slotKey) {
        if (!this.enabled) {
            return false;
        }
        if (slotKey.equals(this.lastTriggeredSlot)) {
            return false;
        }
        return FiveFieldCronSupport.matchesCurrentMinute(this.cronExpression, this.timezone, now);
    }

    public Instant computeNextRunAfter(Instant fromInstant) {
        return this.enabled ? FiveFieldCronSupport.computeNextRun(this.cronExpression, this.timezone, fromInstant) : null;
    }

    public void recordTriggered(String taskId, String slotKey, Instant now) {
        this.lastRunAt = now;
        this.lastTaskId = taskId;
        if (slotKey != null) {
            this.lastTriggeredSlot = slotKey;
        }
        this.nextRunAt = computeNextRunAfter(now.plusSeconds(60));
        this.updatedAt = now;
    }

    @Override
    public String getId() { return id; }
    public String getName() { return name; }
    public ScopeType getScopeType() { return scopeType; }
    public String getVersionCode() { return versionCode; }
    public String getRepoBranchId() { return repoBranchId; }
    public String getRepoName() { return repoName; }
    public String getTargetBranch() { return targetBranch; }
    public ScheduleFrequency getFrequency() { return frequency; }
    public String getCronExpression() { return cronExpression; }
    public String getRunTime() { return runTime; }
    public int getDayOfWeek() { return dayOfWeek; }
    public String getTimezone() { return timezone; }
    public boolean isEnabled() { return enabled; }
    public int getConcurrencyLimit() { return concurrencyLimit; }
    public int getTimeoutMinutes() { return timeoutMinutes; }
    public int getStaggerSeconds() { return staggerSeconds; }
    public OverlapPolicy getOverlapPolicy() { return overlapPolicy; }
    public int getMaxRetries() { return maxRetries; }
    public Instant getLastRunAt() { return lastRunAt; }
    public Instant getNextRunAt() { return nextRunAt; }
    public String getLastTaskId() { return lastTaskId; }
    public String getLastTriggeredSlot() { return lastTriggeredSlot; }
    public String getCreatedBy() { return createdBy; }
    public Instant getCreatedAt() { return createdAt; }
    public Instant getUpdatedAt() { return updatedAt; }
}
