package com.zhuque.secguard.asset.infrastructure.persistence.entity;

import com.zhuque.secguard.asset.domain.model.inheritance.VersionInheritanceRecord;
import jakarta.persistence.*;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;

import java.time.Instant;
import java.util.List;

@Entity
@Table(name = "version_inheritance_records")
public class VersionInheritanceJpaEntity {

    @Id
    @Column(length = 32)
    private String id;

    @Column(name = "source_version", nullable = false, length = 64)
    private String sourceVersion;

    @Column(name = "target_version", nullable = false, length = 64)
    private String targetVersion;

    @Column(name = "total_requested", nullable = false)
    private int totalRequested;

    @Column(name = "created_count", nullable = false)
    private int createdCount;

    @Column(name = "failed_count", nullable = false)
    private int failedCount;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 32)
    private VersionInheritanceRecord.Status status;

    @Column(name = "created_by", nullable = false, length = 128)
    private String createdBy;

    @JdbcTypeCode(SqlTypes.JSON)
    @Column(nullable = false, columnDefinition = "json")
    private List<VersionInheritanceRecord.ResultItem> results;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt;

    public String getId() { return id; }
    public void setId(String id) { this.id = id; }
    public String getSourceVersion() { return sourceVersion; }
    public void setSourceVersion(String sourceVersion) { this.sourceVersion = sourceVersion; }
    public String getTargetVersion() { return targetVersion; }
    public void setTargetVersion(String targetVersion) { this.targetVersion = targetVersion; }
    public int getTotalRequested() { return totalRequested; }
    public void setTotalRequested(int totalRequested) { this.totalRequested = totalRequested; }
    public int getCreatedCount() { return createdCount; }
    public void setCreatedCount(int createdCount) { this.createdCount = createdCount; }
    public int getFailedCount() { return failedCount; }
    public void setFailedCount(int failedCount) { this.failedCount = failedCount; }
    public VersionInheritanceRecord.Status getStatus() { return status; }
    public void setStatus(VersionInheritanceRecord.Status status) { this.status = status; }
    public String getCreatedBy() { return createdBy; }
    public void setCreatedBy(String createdBy) { this.createdBy = createdBy; }
    public List<VersionInheritanceRecord.ResultItem> getResults() { return results; }
    public void setResults(List<VersionInheritanceRecord.ResultItem> results) { this.results = results; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
}
