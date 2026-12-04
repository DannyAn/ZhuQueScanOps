package com.zhuque.secguard.governance.infrastructure.persistence.entity;

import com.zhuque.secguard.shared.kernel.FindingStatus;
import com.zhuque.secguard.shared.kernel.Severity;
import jakarta.persistence.*;

import java.time.Instant;

@Entity
@Table(
        name = "findings",
        uniqueConstraints = @UniqueConstraint(
                name = "uk_finding_rb_fp",
                columnNames = {"repo_branch_id", "fingerprint"}
        )
)
public class FindingJpaEntity {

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

    @Column(nullable = false, length = 128)
    private String fingerprint;

    @Column(name = "rule_id", nullable = false, length = 128)
    private String ruleId;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 16)
    private Severity severity;

    @Column(name = "file_path", nullable = false, length = 512)
    private String filePath;

    @Column(name = "start_line", nullable = false)
    private int startLine;

    @Column(name = "end_line", nullable = false)
    private int endLine;

    @Column(name = "function_name", nullable = false, length = 255)
    private String functionName;

    @Column(nullable = false, columnDefinition = "TEXT")
    private String message;

    @Column(name = "code_snippet", nullable = false, columnDefinition = "LONGTEXT")
    private String codeSnippet;

    @Column(name = "agent_reasoning", nullable = false, columnDefinition = "LONGTEXT")
    private String agentReasoning;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 24)
    private FindingStatus status;

    @Column(name = "fp_reason_category", length = 32)
    private String fpReasonCategory;

    @Column(name = "triage_note", nullable = false, columnDefinition = "TEXT")
    private String triageNote;

    @Column(name = "triaged_by", length = 128)
    private String triagedBy;

    @Column(name = "triaged_at")
    private Instant triagedAt;

    @Column(name = "inherited_from_scan_id", length = 32)
    private String inheritedFromScanId;

    @Column(name = "first_seen_scan_id", nullable = false, length = 32)
    private String firstSeenScanId;

    @Column(name = "last_seen_scan_id", nullable = false, length = 32)
    private String lastSeenScanId;

    @Column(name = "dts_ticket_id", length = 32)
    private String dtsTicketId;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt;

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt;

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
    public String getFingerprint() { return fingerprint; }
    public void setFingerprint(String fingerprint) { this.fingerprint = fingerprint; }
    public String getRuleId() { return ruleId; }
    public void setRuleId(String ruleId) { this.ruleId = ruleId; }
    public Severity getSeverity() { return severity; }
    public void setSeverity(Severity severity) { this.severity = severity; }
    public String getFilePath() { return filePath; }
    public void setFilePath(String filePath) { this.filePath = filePath; }
    public int getStartLine() { return startLine; }
    public void setStartLine(int startLine) { this.startLine = startLine; }
    public int getEndLine() { return endLine; }
    public void setEndLine(int endLine) { this.endLine = endLine; }
    public String getFunctionName() { return functionName; }
    public void setFunctionName(String functionName) { this.functionName = functionName; }
    public String getMessage() { return message; }
    public void setMessage(String message) { this.message = message; }
    public String getCodeSnippet() { return codeSnippet; }
    public void setCodeSnippet(String codeSnippet) { this.codeSnippet = codeSnippet; }
    public String getAgentReasoning() { return agentReasoning; }
    public void setAgentReasoning(String agentReasoning) { this.agentReasoning = agentReasoning; }
    public FindingStatus getStatus() { return status; }
    public void setStatus(FindingStatus status) { this.status = status; }
    public String getFpReasonCategory() { return fpReasonCategory; }
    public void setFpReasonCategory(String fpReasonCategory) { this.fpReasonCategory = fpReasonCategory; }
    public String getTriageNote() { return triageNote; }
    public void setTriageNote(String triageNote) { this.triageNote = triageNote; }
    public String getTriagedBy() { return triagedBy; }
    public void setTriagedBy(String triagedBy) { this.triagedBy = triagedBy; }
    public Instant getTriagedAt() { return triagedAt; }
    public void setTriagedAt(Instant triagedAt) { this.triagedAt = triagedAt; }
    public String getInheritedFromScanId() { return inheritedFromScanId; }
    public void setInheritedFromScanId(String inheritedFromScanId) { this.inheritedFromScanId = inheritedFromScanId; }
    public String getFirstSeenScanId() { return firstSeenScanId; }
    public void setFirstSeenScanId(String firstSeenScanId) { this.firstSeenScanId = firstSeenScanId; }
    public String getLastSeenScanId() { return lastSeenScanId; }
    public void setLastSeenScanId(String lastSeenScanId) { this.lastSeenScanId = lastSeenScanId; }
    public String getDtsTicketId() { return dtsTicketId; }
    public void setDtsTicketId(String dtsTicketId) { this.dtsTicketId = dtsTicketId; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
    public Instant getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(Instant updatedAt) { this.updatedAt = updatedAt; }
}
