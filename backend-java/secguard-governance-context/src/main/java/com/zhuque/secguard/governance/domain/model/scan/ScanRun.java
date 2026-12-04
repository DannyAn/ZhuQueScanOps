package com.zhuque.secguard.governance.domain.model.scan;

import com.zhuque.secguard.shared.domain.AggregateRoot;
import com.zhuque.secguard.shared.domain.IdGenerator;
import com.zhuque.secguard.shared.kernel.ScanRunStatus;
import com.zhuque.secguard.shared.kernel.ScanTriggerMode;

import java.time.Instant;

public class ScanRun extends AggregateRoot<String> {

    private final String id;
    private final String repoBranchId;
    private final String repoName;
    private final String branch;
    private final String versionCode;
    private final String commitSha;
    private final String previousCommitSha;
    private final ScanTriggerMode triggerMode;
    private final ScanRunStatus status;
    private final int totalReported;
    private final int newOpenCount;
    private final int inheritedFpCount;
    private final int fixedCount;
    private final int autoDtsCount;
    private final long durationMs;
    private final String summaryNote;
    private final Instant createdAt;

    public ScanRun(
            String id, String repoBranchId, String repoName, String branch, String versionCode,
            String commitSha, String previousCommitSha, ScanTriggerMode triggerMode, ScanRunStatus status,
            int totalReported, int newOpenCount, int inheritedFpCount, int fixedCount, int autoDtsCount,
            long durationMs, String summaryNote, Instant createdAt
    ) {
        this.id = id;
        this.repoBranchId = repoBranchId;
        this.repoName = repoName;
        this.branch = branch;
        this.versionCode = versionCode;
        this.commitSha = commitSha;
        this.previousCommitSha = previousCommitSha;
        this.triggerMode = triggerMode;
        this.status = status;
        this.totalReported = totalReported;
        this.newOpenCount = newOpenCount;
        this.inheritedFpCount = inheritedFpCount;
        this.fixedCount = fixedCount;
        this.autoDtsCount = autoDtsCount;
        this.durationMs = durationMs;
        this.summaryNote = summaryNote;
        this.createdAt = createdAt;
    }

    public static ScanRun completed(
            String repoBranchId, String repoName, String branch, String versionCode,
            String commitSha, String previousCommitSha, ScanTriggerMode triggerMode,
            int totalReported, int newOpenCount, int inheritedFpCount, int fixedCount,
            int autoDtsCount, long durationMs, String summaryNote, Instant now
    ) {
        return new ScanRun(
                IdGenerator.nextId("scan"), repoBranchId, repoName, branch, versionCode,
                commitSha, previousCommitSha, triggerMode, ScanRunStatus.COMPLETED,
                totalReported, newOpenCount, inheritedFpCount, fixedCount, autoDtsCount,
                durationMs, summaryNote, now
        );
    }

    public static ScanRun skippedUnchanged(
            String repoBranchId, String repoName, String branch, String versionCode,
            String commitSha, long durationMs, String summaryNote, Instant now
    ) {
        return new ScanRun(
                IdGenerator.nextId("scan"), repoBranchId, repoName, branch, versionCode,
                commitSha, commitSha, ScanTriggerMode.PRECHECK_SKIP, ScanRunStatus.SKIPPED_UNCHANGED,
                0, 0, 0, 0, 0, durationMs, summaryNote, now
        );
    }

    @Override
    public String getId() { return id; }
    public String getRepoBranchId() { return repoBranchId; }
    public String getRepoName() { return repoName; }
    public String getBranch() { return branch; }
    public String getVersionCode() { return versionCode; }
    public String getCommitSha() { return commitSha; }
    public String getPreviousCommitSha() { return previousCommitSha; }
    public ScanTriggerMode getTriggerMode() { return triggerMode; }
    public ScanRunStatus getStatus() { return status; }
    public int getTotalReported() { return totalReported; }
    public int getNewOpenCount() { return newOpenCount; }
    public int getInheritedFpCount() { return inheritedFpCount; }
    public int getFixedCount() { return fixedCount; }
    public int getAutoDtsCount() { return autoDtsCount; }
    public long getDurationMs() { return durationMs; }
    public String getSummaryNote() { return summaryNote; }
    public Instant getCreatedAt() { return createdAt; }
}
