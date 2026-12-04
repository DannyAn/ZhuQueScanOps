package com.zhuque.secguard.orchestration.infrastructure.persistence.entity;

import com.zhuque.secguard.orchestration.domain.model.schedule.ScanSchedule;
import com.zhuque.secguard.shared.kernel.OverlapPolicy;
import com.zhuque.secguard.shared.kernel.ScheduleFrequency;
import jakarta.persistence.*;

import java.time.Instant;

@Entity
@Table(name = "scan_schedules")
public class ScanScheduleJpaEntity {

    @Id
    @Column(length = 32)
    private String id;

    @Column(nullable = false, length = 255)
    private String name;

    @Enumerated(EnumType.STRING)
    @Column(name = "scope_type", nullable = false, length = 24)
    private ScanSchedule.ScopeType scopeType;

    @Column(name = "version_code", nullable = false, length = 64)
    private String versionCode;

    @Column(name = "repo_branch_id", length = 32)
    private String repoBranchId;

    @Column(name = "repo_name", length = 128)
    private String repoName;

    @Column(name = "target_branch", length = 128)
    private String targetBranch;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 24)
    private ScheduleFrequency frequency;

    @Column(name = "cron_expression", nullable = false, length = 64)
    private String cronExpression;

    @Column(name = "run_time", nullable = false, length = 16)
    private String runTime;

    @Column(name = "day_of_week", nullable = false)
    private int dayOfWeek;

    @Column(nullable = false, length = 64)
    private String timezone;

    @Column(nullable = false)
    private boolean enabled;

    @Column(name = "concurrency_limit", nullable = false)
    private int concurrencyLimit;

    @Column(name = "timeout_minutes", nullable = false)
    private int timeoutMinutes;

    @Column(name = "stagger_seconds", nullable = false)
    private int staggerSeconds;

    @Enumerated(EnumType.STRING)
    @Column(name = "overlap_policy", nullable = false, length = 32)
    private OverlapPolicy overlapPolicy;

    @Column(name = "max_retries", nullable = false)
    private int maxRetries;

    @Column(name = "last_run_at")
    private Instant lastRunAt;

    @Column(name = "next_run_at")
    private Instant nextRunAt;

    @Column(name = "last_task_id", length = 32)
    private String lastTaskId;

    @Column(name = "last_triggered_slot", length = 32)
    private String lastTriggeredSlot;

    @Column(name = "created_by", nullable = false, length = 128)
    private String createdBy;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt;

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt;

    public String getId() { return id; }
    public void setId(String id) { this.id = id; }
    public String getName() { return name; }
    public void setName(String name) { this.name = name; }
    public ScanSchedule.ScopeType getScopeType() { return scopeType; }
    public void setScopeType(ScanSchedule.ScopeType scopeType) { this.scopeType = scopeType; }
    public String getVersionCode() { return versionCode; }
    public void setVersionCode(String versionCode) { this.versionCode = versionCode; }
    public String getRepoBranchId() { return repoBranchId; }
    public void setRepoBranchId(String repoBranchId) { this.repoBranchId = repoBranchId; }
    public String getRepoName() { return repoName; }
    public void setRepoName(String repoName) { this.repoName = repoName; }
    public String getTargetBranch() { return targetBranch; }
    public void setTargetBranch(String targetBranch) { this.targetBranch = targetBranch; }
    public ScheduleFrequency getFrequency() { return frequency; }
    public void setFrequency(ScheduleFrequency frequency) { this.frequency = frequency; }
    public String getCronExpression() { return cronExpression; }
    public void setCronExpression(String cronExpression) { this.cronExpression = cronExpression; }
    public String getRunTime() { return runTime; }
    public void setRunTime(String runTime) { this.runTime = runTime; }
    public int getDayOfWeek() { return dayOfWeek; }
    public void setDayOfWeek(int dayOfWeek) { this.dayOfWeek = dayOfWeek; }
    public String getTimezone() { return timezone; }
    public void setTimezone(String timezone) { this.timezone = timezone; }
    public boolean isEnabled() { return enabled; }
    public void setEnabled(boolean enabled) { this.enabled = enabled; }
    public int getConcurrencyLimit() { return concurrencyLimit; }
    public void setConcurrencyLimit(int concurrencyLimit) { this.concurrencyLimit = concurrencyLimit; }
    public int getTimeoutMinutes() { return timeoutMinutes; }
    public void setTimeoutMinutes(int timeoutMinutes) { this.timeoutMinutes = timeoutMinutes; }
    public int getStaggerSeconds() { return staggerSeconds; }
    public void setStaggerSeconds(int staggerSeconds) { this.staggerSeconds = staggerSeconds; }
    public OverlapPolicy getOverlapPolicy() { return overlapPolicy; }
    public void setOverlapPolicy(OverlapPolicy overlapPolicy) { this.overlapPolicy = overlapPolicy; }
    public int getMaxRetries() { return maxRetries; }
    public void setMaxRetries(int maxRetries) { this.maxRetries = maxRetries; }
    public Instant getLastRunAt() { return lastRunAt; }
    public void setLastRunAt(Instant lastRunAt) { this.lastRunAt = lastRunAt; }
    public Instant getNextRunAt() { return nextRunAt; }
    public void setNextRunAt(Instant nextRunAt) { this.nextRunAt = nextRunAt; }
    public String getLastTaskId() { return lastTaskId; }
    public void setLastTaskId(String lastTaskId) { this.lastTaskId = lastTaskId; }
    public String getLastTriggeredSlot() { return lastTriggeredSlot; }
    public void setLastTriggeredSlot(String lastTriggeredSlot) { this.lastTriggeredSlot = lastTriggeredSlot; }
    public String getCreatedBy() { return createdBy; }
    public void setCreatedBy(String createdBy) { this.createdBy = createdBy; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
    public Instant getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(Instant updatedAt) { this.updatedAt = updatedAt; }
}
