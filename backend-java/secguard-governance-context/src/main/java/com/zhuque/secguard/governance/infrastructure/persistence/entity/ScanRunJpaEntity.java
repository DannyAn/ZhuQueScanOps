package com.zhuque.secguard.governance.infrastructure.persistence.entity;

import com.zhuque.secguard.shared.kernel.ScanRunStatus;
import com.zhuque.secguard.shared.kernel.ScanTriggerMode;
import jakarta.persistence.*;

import java.time.Instant;

@Entity
@Table(name = "scan_runs")
public class ScanRunJpaEntity {

    @Id
    @Column(length = 32)
    private String id;

    @Column(name = "repo_branch_id", nullable = false, length = 32)
    private String repoBranchId;

    @Column(name = "repo_name", nullable = false, length = 128)
    private String repoName;

    @Column(nullable = false, length = 128)
    private String branch;

    @Column(name = "version_code", nullable = false, length = 64)
    private String versionCode;

    @Column(name = "commit_sha", nullable = false, length = 64)
    private String commitSha;

    @Column(name = "previous_commit_sha", length = 64)
    private String previousCommitSha;

    @Enumerated(EnumType.STRING)
    @Column(name = "trigger_mode", nullable = false, length = 32)
    private ScanTriggerMode triggerMode;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 32)
    private ScanRunStatus status;

    @Column(name = "total_reported", nullable = false)
    private int totalReported;

    @Column(name = "new_open_count", nullable = false)
    private int newOpenCount;

    @Column(name = "inherited_fp_count", nullable = false)
    private int inheritedFpCount;

    @Column(name = "fixed_count", nullable = false)
    private int fixedCount;

    @Column(name = "auto_dts_count", nullable = false)
    private int autoDtsCount;

    @Column(name = "duration_ms", nullable = false)
    private long durationMs;

    @Column(name = "summary_note", nullable = false, columnDefinition = "TEXT")
    private String summaryNote;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt;

    public String getId() { return id; }
    public void setId(String id) { this.id = id; }
    public String getRepoBranchId() { return repoBranchId; }
    public void setRepoBranchId(String repoBranchId) { this.repoBranchId = repoBranchId; }
    public String getRepoName() { return repoName; }
    public void setRepoName(String repoName) { this.repoName = repoName; }
    public String getBranch() { return branch; }
    public void setBranch(String branch) { this.branch = branch; }
    public String getVersionCode() { return versionCode; }
    public void setVersionCode(String versionCode) { this.versionCode = versionCode; }
    public String getCommitSha() { return commitSha; }
    public void setCommitSha(String commitSha) { this.commitSha = commitSha; }
    public String getPreviousCommitSha() { return previousCommitSha; }
    public void setPreviousCommitSha(String previousCommitSha) { this.previousCommitSha = previousCommitSha; }
    public ScanTriggerMode getTriggerMode() { return triggerMode; }
    public void setTriggerMode(ScanTriggerMode triggerMode) { this.triggerMode = triggerMode; }
    public ScanRunStatus getStatus() { return status; }
    public void setStatus(ScanRunStatus status) { this.status = status; }
    public int getTotalReported() { return totalReported; }
    public void setTotalReported(int totalReported) { this.totalReported = totalReported; }
    public int getNewOpenCount() { return newOpenCount; }
    public void setNewOpenCount(int newOpenCount) { this.newOpenCount = newOpenCount; }
    public int getInheritedFpCount() { return inheritedFpCount; }
    public void setInheritedFpCount(int inheritedFpCount) { this.inheritedFpCount = inheritedFpCount; }
    public int getFixedCount() { return fixedCount; }
    public void setFixedCount(int fixedCount) { this.fixedCount = fixedCount; }
    public int getAutoDtsCount() { return autoDtsCount; }
    public void setAutoDtsCount(int autoDtsCount) { this.autoDtsCount = autoDtsCount; }
    public long getDurationMs() { return durationMs; }
    public void setDurationMs(long durationMs) { this.durationMs = durationMs; }
    public String getSummaryNote() { return summaryNote; }
    public void setSummaryNote(String summaryNote) { this.summaryNote = summaryNote; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
}
