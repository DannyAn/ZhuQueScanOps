package com.zhuque.secguard.governance.domain.model.finding;

import com.zhuque.secguard.shared.domain.AggregateRoot;
import com.zhuque.secguard.shared.domain.IdGenerator;
import com.zhuque.secguard.shared.kernel.FpReasonCategory;

import java.time.Instant;

/**
 * Semantic False-Positive Ledger keyed by (repoName, fingerprint) so FP decisions
 * carry forward automatically across line shifts, subsequent scans, and inherited branches.
 */
public class FpLedgerEntry extends AggregateRoot<String> {

    private final String id;
    private final String repoName;
    private final String branch;
    private final String fingerprint;
    private final String ruleId;
    private final String filePath;
    private final String functionName;
    private FpReasonCategory fpReasonCategory;
    private String triageNote;
    private String triagedBy;
    private String sourceScanId;
    private int hitCount;
    private final Instant createdAt;
    private Instant lastInheritedAt;

    public FpLedgerEntry(
            String id, String repoName, String branch, String fingerprint, String ruleId,
            String filePath, String functionName, FpReasonCategory fpReasonCategory,
            String triageNote, String triagedBy, String sourceScanId, int hitCount,
            Instant createdAt, Instant lastInheritedAt
    ) {
        this.id = id;
        this.repoName = repoName;
        this.branch = branch;
        this.fingerprint = fingerprint;
        this.ruleId = ruleId;
        this.filePath = filePath;
        this.functionName = functionName;
        this.fpReasonCategory = fpReasonCategory;
        this.triageNote = triageNote;
        this.triagedBy = triagedBy;
        this.sourceScanId = sourceScanId;
        this.hitCount = hitCount;
        this.createdAt = createdAt;
        this.lastInheritedAt = lastInheritedAt;
    }

    public static FpLedgerEntry fromFinding(Finding finding, Instant now) {
        return new FpLedgerEntry(
                IdGenerator.nextId("fpl"),
                finding.getRepoName(),
                finding.getBranch(),
                finding.getFingerprint(),
                finding.getRuleId(),
                finding.getFilePath(),
                finding.getFunctionName(),
                finding.getFpReasonCategory() != null ? finding.getFpReasonCategory() : FpReasonCategory.OTHER,
                finding.getTriageNote(),
                finding.getTriagedBy() != null ? finding.getTriagedBy() : "研发研判人",
                finding.getLastSeenScanId(),
                0,
                now,
                null
        );
    }

    public void updateFromTriage(FpReasonCategory category, String note, String actor, String scanId) {
        this.fpReasonCategory = category != null ? category : FpReasonCategory.OTHER;
        this.triageNote = note == null ? "" : note.trim();
        this.triagedBy = (actor == null || actor.isBlank()) ? this.triagedBy : actor.trim();
        this.sourceScanId = scanId;
    }

    public void recordInheritanceHit(Instant now) {
        this.hitCount++;
        this.lastInheritedAt = now;
    }

    @Override
    public String getId() { return id; }
    public String getRepoName() { return repoName; }
    public String getBranch() { return branch; }
    public String getFingerprint() { return fingerprint; }
    public String getRuleId() { return ruleId; }
    public String getFilePath() { return filePath; }
    public String getFunctionName() { return functionName; }
    public FpReasonCategory getFpReasonCategory() { return fpReasonCategory; }
    public String getTriageNote() { return triageNote; }
    public String getTriagedBy() { return triagedBy; }
    public String getSourceScanId() { return sourceScanId; }
    public int getHitCount() { return hitCount; }
    public Instant getCreatedAt() { return createdAt; }
    public Instant getLastInheritedAt() { return lastInheritedAt; }
}
