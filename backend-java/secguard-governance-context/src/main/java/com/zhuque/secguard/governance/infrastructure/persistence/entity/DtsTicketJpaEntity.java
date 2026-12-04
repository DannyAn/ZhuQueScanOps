package com.zhuque.secguard.governance.infrastructure.persistence.entity;

import com.zhuque.secguard.shared.kernel.DtsTicketStatus;
import jakarta.persistence.*;

import java.time.Instant;

@Entity
@Table(name = "dts_tickets")
public class DtsTicketJpaEntity {

    @Id
    @Column(length = 32)
    private String id;

    @Column(name = "ticket_key", nullable = false, unique = true, length = 64)
    private String ticketKey;

    @Column(name = "finding_id", nullable = false, length = 32)
    private String findingId;

    @Column(name = "repo_branch_id", nullable = false, length = 32)
    private String repoBranchId;

    @Column(name = "repo_name", nullable = false, length = 128)
    private String repoName;

    @Column(nullable = false, length = 128)
    private String branch;

    @Column(name = "version_code", nullable = false, length = 64)
    private String versionCode;

    @Column(name = "project_key", nullable = false, length = 64)
    private String projectKey;

    @Column(nullable = false, length = 128)
    private String assignee;

    @Column(nullable = false, length = 128)
    private String reporter;

    @Column(nullable = false, length = 8)
    private String priority;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 24)
    private DtsTicketStatus status;

    @Column(nullable = false, length = 512)
    private String title;

    @Column(nullable = false, columnDefinition = "LONGTEXT")
    private String description;

    @Column(name = "rule_id", nullable = false, length = 128)
    private String ruleId;

    @Column(name = "file_path", nullable = false, length = 512)
    private String filePath;

    @Column(name = "start_line", nullable = false)
    private int startLine;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt;

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt;

    public String getId() { return id; }
    public void setId(String id) { this.id = id; }
    public String getTicketKey() { return ticketKey; }
    public void setTicketKey(String ticketKey) { this.ticketKey = ticketKey; }
    public String getFindingId() { return findingId; }
    public void setFindingId(String findingId) { this.findingId = findingId; }
    public String getRepoBranchId() { return repoBranchId; }
    public void setRepoBranchId(String repoBranchId) { this.repoBranchId = repoBranchId; }
    public String getRepoName() { return repoName; }
    public void setRepoName(String repoName) { this.repoName = repoName; }
    public String getBranch() { return branch; }
    public void setBranch(String branch) { this.branch = branch; }
    public String getVersionCode() { return versionCode; }
    public void setVersionCode(String versionCode) { this.versionCode = versionCode; }
    public String getProjectKey() { return projectKey; }
    public void setProjectKey(String projectKey) { this.projectKey = projectKey; }
    public String getAssignee() { return assignee; }
    public void setAssignee(String assignee) { this.assignee = assignee; }
    public String getReporter() { return reporter; }
    public void setReporter(String reporter) { this.reporter = reporter; }
    public String getPriority() { return priority; }
    public void setPriority(String priority) { this.priority = priority; }
    public DtsTicketStatus getStatus() { return status; }
    public void setStatus(DtsTicketStatus status) { this.status = status; }
    public String getTitle() { return title; }
    public void setTitle(String title) { this.title = title; }
    public String getDescription() { return description; }
    public void setDescription(String description) { this.description = description; }
    public String getRuleId() { return ruleId; }
    public void setRuleId(String ruleId) { this.ruleId = ruleId; }
    public String getFilePath() { return filePath; }
    public void setFilePath(String filePath) { this.filePath = filePath; }
    public int getStartLine() { return startLine; }
    public void setStartLine(int startLine) { this.startLine = startLine; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
    public Instant getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(Instant updatedAt) { this.updatedAt = updatedAt; }
}
