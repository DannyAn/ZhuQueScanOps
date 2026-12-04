package com.zhuque.secguard.governance.infrastructure.persistence.entity;

import jakarta.persistence.*;

import java.time.Instant;

@Entity
@Table(
        name = "fp_ledger_entries",
        uniqueConstraints = @UniqueConstraint(
                name = "uk_fp_repo_fingerprint",
                columnNames = {"repo_name", "fingerprint"}
        )
)
public class FpLedgerJpaEntity {

    @Id
    @Column(length = 32)
    private String id;

    @Column(name = "repo_name", nullable = false, length = 128)
    private String repoName;

    @Column(nullable = false, length = 128)
    private String branch;

    @Column(nullable = false, length = 128)
    private String fingerprint;

    @Column(name = "rule_id", nullable = false, length = 128)
    private String ruleId;

    @Column(name = "file_path", nullable = false, length = 512)
    private String filePath;

    @Column(name = "function_name", nullable = false, length = 255)
    private String functionName;

    @Column(name = "fp_reason_category", nullable = false, length = 32)
    private String fpReasonCategory;

    @Column(name = "triage_note", nullable = false, columnDefinition = "TEXT")
    private String triageNote;

    @Column(name = "triaged_by", nullable = false, length = 128)
    private String triagedBy;

    @Column(name = "source_scan_id", nullable = false, length = 32)
    private String sourceScanId;

    @Column(name = "hit_count", nullable = false)
    private int hitCount;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt;

    @Column(name = "last_inherited_at")
    private Instant lastInheritedAt;

    public String getId() { return id; }
    public void setId(String id) { this.id = id; }
    public String getRepoName() { return repoName; }
    public void setRepoName(String repoName) { this.repoName = repoName; }
    public String getBranch() { return branch; }
    public void setBranch(String branch) { this.branch = branch; }
    public String getFingerprint() { return fingerprint; }
    public void setFingerprint(String fingerprint) { this.fingerprint = fingerprint; }
    public String getRuleId() { return ruleId; }
    public void setRuleId(String ruleId) { this.ruleId = ruleId; }
    public String getFilePath() { return filePath; }
    public void setFilePath(String filePath) { this.filePath = filePath; }
    public String getFunctionName() { return functionName; }
    public void setFunctionName(String functionName) { this.functionName = functionName; }
    public String getFpReasonCategory() { return fpReasonCategory; }
    public void setFpReasonCategory(String fpReasonCategory) { this.fpReasonCategory = fpReasonCategory; }
    public String getTriageNote() { return triageNote; }
    public void setTriageNote(String triageNote) { this.triageNote = triageNote; }
    public String getTriagedBy() { return triagedBy; }
    public void setTriagedBy(String triagedBy) { this.triagedBy = triagedBy; }
    public String getSourceScanId() { return sourceScanId; }
    public void setSourceScanId(String sourceScanId) { this.sourceScanId = sourceScanId; }
    public int getHitCount() { return hitCount; }
    public void setHitCount(int hitCount) { this.hitCount = hitCount; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
    public Instant getLastInheritedAt() { return lastInheritedAt; }
    public void setLastInheritedAt(Instant lastInheritedAt) { this.lastInheritedAt = lastInheritedAt; }
}
