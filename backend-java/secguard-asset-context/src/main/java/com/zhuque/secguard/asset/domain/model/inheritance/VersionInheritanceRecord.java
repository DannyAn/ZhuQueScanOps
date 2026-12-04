package com.zhuque.secguard.asset.domain.model.inheritance;

import com.zhuque.secguard.shared.domain.AggregateRoot;
import com.zhuque.secguard.shared.domain.IdGenerator;

import java.time.Instant;
import java.util.List;

public class VersionInheritanceRecord extends AggregateRoot<String> {

    public enum Status {
        COMPLETED,
        PARTIAL_FAILED,
        FAILED
    }

    public record ResultItem(
            String repoName,
            String gitUrl,
            String sourceBranch,
            String targetBranch,
            String sourceRepoBranchId,
            String newRepoBranchId,
            String status, // CREATED | FAILED
            String reason
    ) {}

    private final String id;
    private final String sourceVersion;
    private final String targetVersion;
    private final int totalRequested;
    private final int createdCount;
    private final int failedCount;
    private final Status status;
    private final String createdBy;
    private final Instant createdAt;
    private final List<ResultItem> results;

    public VersionInheritanceRecord(
            String id,
            String sourceVersion,
            String targetVersion,
            int totalRequested,
            int createdCount,
            int failedCount,
            Status status,
            String createdBy,
            Instant createdAt,
            List<ResultItem> results
    ) {
        this.id = id;
        this.sourceVersion = sourceVersion;
        this.targetVersion = targetVersion;
        this.totalRequested = totalRequested;
        this.createdCount = createdCount;
        this.failedCount = failedCount;
        this.status = status;
        this.createdBy = createdBy;
        this.createdAt = createdAt;
        this.results = List.copyOf(results);
    }

    public static VersionInheritanceRecord create(
            String sourceVersion,
            String targetVersion,
            String createdBy,
            List<ResultItem> results,
            Instant now
    ) {
        int created = (int) results.stream().filter(r -> "CREATED".equals(r.status())).count();
        int failed = results.size() - created;
        Status computedStatus;
        if (created == 0 && failed > 0) {
            computedStatus = Status.FAILED;
        } else if (failed > 0) {
            computedStatus = Status.PARTIAL_FAILED;
        } else {
            computedStatus = Status.COMPLETED;
        }
        return new VersionInheritanceRecord(
                IdGenerator.nextId("inh"),
                sourceVersion,
                targetVersion,
                results.size(),
                created,
                failed,
                computedStatus,
                (createdBy == null || createdBy.isBlank()) ? "安全治理管理员" : createdBy.trim(),
                now,
                results
        );
    }

    @Override
    public String getId() { return id; }
    public String getSourceVersion() { return sourceVersion; }
    public String getTargetVersion() { return targetVersion; }
    public int getTotalRequested() { return totalRequested; }
    public int getCreatedCount() { return createdCount; }
    public int getFailedCount() { return failedCount; }
    public Status getStatus() { return status; }
    public String getCreatedBy() { return createdBy; }
    public Instant getCreatedAt() { return createdAt; }
    public List<ResultItem> getResults() { return results; }
}
