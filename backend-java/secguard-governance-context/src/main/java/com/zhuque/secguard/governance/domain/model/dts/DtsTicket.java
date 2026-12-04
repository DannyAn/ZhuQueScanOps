package com.zhuque.secguard.governance.domain.model.dts;

import com.zhuque.secguard.governance.domain.model.finding.Finding;
import com.zhuque.secguard.shared.domain.AggregateRoot;
import com.zhuque.secguard.shared.domain.IdGenerator;
import com.zhuque.secguard.shared.kernel.DtsTicketStatus;
import com.zhuque.secguard.shared.kernel.Severity;

import java.time.Instant;
import java.util.UUID;

public class DtsTicket extends AggregateRoot<String> {

    private final String id;
    private final String ticketKey;
    private final String findingId;
    private final String repoBranchId;
    private final String repoName;
    private final String branch;
    private final String versionCode;
    private final String projectKey;
    private String assignee;
    private final String reporter;
    private final String priority; // P0 | P1 | P2 | P3
    private DtsTicketStatus status;
    private final String title;
    private final String description;
    private final String ruleId;
    private final String filePath;
    private final int startLine;
    private final Instant createdAt;
    private Instant updatedAt;

    public DtsTicket(
            String id, String ticketKey, String findingId, String repoBranchId,
            String repoName, String branch, String versionCode, String projectKey,
            String assignee, String reporter, String priority, DtsTicketStatus status,
            String title, String description, String ruleId, String filePath,
            int startLine, Instant createdAt, Instant updatedAt
    ) {
        this.id = id;
        this.ticketKey = ticketKey;
        this.findingId = findingId;
        this.repoBranchId = repoBranchId;
        this.repoName = repoName;
        this.branch = branch;
        this.versionCode = versionCode;
        this.projectKey = projectKey;
        this.assignee = assignee;
        this.reporter = reporter;
        this.priority = priority;
        this.status = status;
        this.title = title;
        this.description = description;
        this.ruleId = ruleId;
        this.filePath = filePath;
        this.startLine = startLine;
        this.createdAt = createdAt;
        this.updatedAt = updatedAt;
    }

    public static DtsTicket createForFinding(
            Finding finding,
            String projectKey,
            String assignee,
            String reporter,
            String priority,
            String title,
            String description,
            Instant now
    ) {
        String effPriority = (priority != null && !priority.isBlank()) ? priority : mapSeverityToPriority(finding.getSeverity());
        String keySuffix = UUID.randomUUID().toString().replace("-", "").substring(0, 6).toUpperCase();
        String effTitle = (title != null && !title.isBlank())
                ? title.trim()
                : String.format("[%s] %s in %s:%d", finding.getRuleId(), finding.getRepoName(), finding.getFilePath(), finding.getStartLine());
        String effDesc = (description != null && !description.isBlank())
                ? description.trim()
                : finding.getMessage() + "\n\nAI Agent 分析依据:\n" + finding.getAgentReasoning();

        return new DtsTicket(
                IdGenerator.nextId("dts"),
                projectKey + "-" + keySuffix,
                finding.getId(),
                finding.getRepoBranchId(),
                finding.getRepoName(),
                finding.getBranch(),
                finding.getVersionCode(),
                projectKey,
                assignee,
                (reporter == null || reporter.isBlank()) ? "朱雀安全治理中枢" : reporter.trim(),
                effPriority,
                DtsTicketStatus.OPEN,
                effTitle,
                effDesc,
                finding.getRuleId(),
                finding.getFilePath(),
                finding.getStartLine(),
                now,
                now
        );
    }

    public void update(DtsTicketStatus status, String assignee, Instant now) {
        if (status != null) {
            this.status = status;
        }
        if (assignee != null && !assignee.isBlank()) {
            this.assignee = assignee.trim();
        }
        this.updatedAt = now;
    }

    private static String mapSeverityToPriority(Severity sev) {
        if (sev == null) return "P2";
        return switch (sev) {
            case CRITICAL -> "P0";
            case HIGH -> "P1";
            case MEDIUM -> "P2";
            case LOW -> "P3";
        };
    }

    @Override
    public String getId() { return id; }
    public String getTicketKey() { return ticketKey; }
    public String getFindingId() { return findingId; }
    public String getRepoBranchId() { return repoBranchId; }
    public String getRepoName() { return repoName; }
    public String getBranch() { return branch; }
    public String getVersionCode() { return versionCode; }
    public String getProjectKey() { return projectKey; }
    public String getAssignee() { return assignee; }
    public String getReporter() { return reporter; }
    public String getPriority() { return priority; }
    public DtsTicketStatus getStatus() { return status; }
    public String getTitle() { return title; }
    public String getDescription() { return description; }
    public String getRuleId() { return ruleId; }
    public String getFilePath() { return filePath; }
    public int getStartLine() { return startLine; }
    public Instant getCreatedAt() { return createdAt; }
    public Instant getUpdatedAt() { return updatedAt; }
}
