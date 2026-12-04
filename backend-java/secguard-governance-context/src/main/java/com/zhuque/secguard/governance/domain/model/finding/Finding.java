package com.zhuque.secguard.governance.domain.model.finding;

import com.zhuque.secguard.shared.domain.AggregateRoot;
import com.zhuque.secguard.shared.domain.IdGenerator;
import com.zhuque.secguard.shared.kernel.FindingStatus;
import com.zhuque.secguard.shared.kernel.FpReasonCategory;
import com.zhuque.secguard.shared.kernel.Severity;

import java.time.Instant;

public class Finding extends AggregateRoot<String> {

    private final String id;
    private final String repoBranchId;
    private final String repoName;
    private final String branch;
    private final String versionCode;
    private final String fingerprint;
    private final String ruleId;
    private Severity severity;
    private String filePath;
    private int startLine;
    private int endLine;
    private String functionName;
    private String message;
    private String codeSnippet;
    private String agentReasoning;
    private FindingStatus status;
    private FpReasonCategory fpReasonCategory;
    private String triageNote;
    private String triagedBy;
    private Instant triagedAt;
    private String inheritedFromScanId;
    private final String firstSeenScanId;
    private String lastSeenScanId;
    private String dtsTicketId;
    private final Instant createdAt;
    private Instant updatedAt;

    public Finding(
            String id, String repoBranchId, String repoName, String branch, String versionCode,
            String fingerprint, String ruleId, Severity severity, String filePath,
            int startLine, int endLine, String functionName, String message, String codeSnippet,
            String agentReasoning, FindingStatus status, FpReasonCategory fpReasonCategory,
            String triageNote, String triagedBy, Instant triagedAt, String inheritedFromScanId,
            String firstSeenScanId, String lastSeenScanId, String dtsTicketId,
            Instant createdAt, Instant updatedAt
    ) {
        this.id = id;
        this.repoBranchId = repoBranchId;
        this.repoName = repoName;
        this.branch = branch;
        this.versionCode = versionCode;
        this.fingerprint = fingerprint;
        this.ruleId = ruleId;
        this.severity = severity;
        this.filePath = filePath;
        this.startLine = startLine;
        this.endLine = endLine;
        this.functionName = functionName;
        this.message = message;
        this.codeSnippet = codeSnippet;
        this.agentReasoning = agentReasoning;
        this.status = status;
        this.fpReasonCategory = fpReasonCategory;
        this.triageNote = triageNote;
        this.triagedBy = triagedBy;
        this.triagedAt = triagedAt;
        this.inheritedFromScanId = inheritedFromScanId;
        this.firstSeenScanId = firstSeenScanId;
        this.lastSeenScanId = lastSeenScanId;
        this.dtsTicketId = dtsTicketId;
        this.createdAt = createdAt;
        this.updatedAt = updatedAt;
    }

    public static Finding createNew(
            String repoBranchId, String repoName, String branch, String versionCode,
            String fingerprint, String ruleId, Severity severity, String filePath,
            int startLine, int endLine, String functionName, String message,
            String codeSnippet, String agentReasoning, String scanId, Instant now
    ) {
        return new Finding(
                IdGenerator.nextId("fnd"),
                repoBranchId, repoName, branch, versionCode, fingerprint, ruleId,
                severity, filePath, startLine, endLine, functionName, message,
                codeSnippet, agentReasoning,
                FindingStatus.OPEN, null, "", null, null, null,
                scanId, scanId, null, now, now
        );
    }

    public void confirmTruePositive(String note, String actor, Instant now) {
        this.status = FindingStatus.CONFIRMED_TP;
        this.fpReasonCategory = null;
        this.inheritedFromScanId = null;
        this.triageNote = note == null ? "" : note.trim();
        this.triagedBy = (actor == null || actor.isBlank()) ? "研发研判人" : actor.trim();
        this.triagedAt = now;
        this.updatedAt = now;
    }

    public void markFalsePositive(FpReasonCategory category, String note, String actor, Instant now) {
        this.status = FindingStatus.CONFIRMED_FP;
        this.fpReasonCategory = category != null ? category : FpReasonCategory.OTHER;
        this.triageNote = note == null ? "" : note.trim();
        this.triagedBy = (actor == null || actor.isBlank()) ? "研发研判人" : actor.trim();
        this.triagedAt = now;
        this.updatedAt = now;
    }

    public void reopen(String note, String actor, Instant now) {
        this.status = FindingStatus.OPEN;
        this.fpReasonCategory = null;
        this.inheritedFromScanId = null;
        if (note != null && !note.isBlank()) {
            this.triageNote = note.trim();
        }
        this.triagedBy = (actor == null || actor.isBlank()) ? "安全研判人" : actor.trim();
        this.triagedAt = now;
        this.updatedAt = now;
    }

    public void applyInheritedFalsePositive(FpLedgerEntry ledger, String scanId, Instant now) {
        this.status = FindingStatus.INHERITED_FP;
        this.fpReasonCategory = ledger.getFpReasonCategory();
        this.triageNote = ledger.getTriageNote();
        this.triagedBy = ledger.getTriagedBy();
        this.inheritedFromScanId = ledger.getSourceScanId();
        this.lastSeenScanId = scanId;
        this.updatedAt = now;
    }

    public void refreshLocationAndReopenIfFixed(
            Severity severity, String filePath, int startLine, int endLine,
            String functionName, String message, String codeSnippet,
            String agentReasoning, String scanId, Instant now
    ) {
        this.severity = severity;
        this.filePath = filePath;
        this.startLine = startLine;
        this.endLine = endLine;
        this.functionName = functionName;
        this.message = message;
        if (codeSnippet != null && !codeSnippet.isBlank()) this.codeSnippet = codeSnippet;
        if (agentReasoning != null && !agentReasoning.isBlank()) this.agentReasoning = agentReasoning;
        this.lastSeenScanId = scanId;
        if (this.status == FindingStatus.FIXED) {
            this.status = FindingStatus.OPEN; // regression re-introduced
        }
        this.updatedAt = now;
    }

    public void markFixed(Instant now) {
        if (this.status == FindingStatus.OPEN || this.status == FindingStatus.CONFIRMED_TP) {
            this.status = FindingStatus.FIXED;
            this.updatedAt = now;
        }
    }

    public void attachDtsTicket(String ticketId, Instant now) {
        this.dtsTicketId = ticketId;
        if (this.status == FindingStatus.OPEN) {
            this.status = FindingStatus.CONFIRMED_TP;
        }
        this.updatedAt = now;
    }

    @Override
    public String getId() { return id; }
    public String getRepoBranchId() { return repoBranchId; }
    public String getRepoName() { return repoName; }
    public String getBranch() { return branch; }
    public String getVersionCode() { return versionCode; }
    public String getFingerprint() { return fingerprint; }
    public String getRuleId() { return ruleId; }
    public Severity getSeverity() { return severity; }
    public String getFilePath() { return filePath; }
    public int getStartLine() { return startLine; }
    public int getEndLine() { return endLine; }
    public String getFunctionName() { return functionName; }
    public String getMessage() { return message; }
    public String getCodeSnippet() { return codeSnippet; }
    public String getAgentReasoning() { return agentReasoning; }
    public FindingStatus getStatus() { return status; }
    public FpReasonCategory getFpReasonCategory() { return fpReasonCategory; }
    public String getTriageNote() { return triageNote; }
    public String getTriagedBy() { return triagedBy; }
    public Instant getTriagedAt() { return triagedAt; }
    public String getInheritedFromScanId() { return inheritedFromScanId; }
    public String getFirstSeenScanId() { return firstSeenScanId; }
    public String getLastSeenScanId() { return lastSeenScanId; }
    public String getDtsTicketId() { return dtsTicketId; }
    public Instant getCreatedAt() { return createdAt; }
    public Instant getUpdatedAt() { return updatedAt; }
}
