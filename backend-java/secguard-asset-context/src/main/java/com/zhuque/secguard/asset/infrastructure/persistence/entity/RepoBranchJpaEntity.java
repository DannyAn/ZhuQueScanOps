package com.zhuque.secguard.asset.infrastructure.persistence.entity;

import com.zhuque.secguard.shared.kernel.ScanRunStatus;
import com.zhuque.secguard.shared.kernel.Severity;
import jakarta.persistence.*;

import java.time.Instant;

@Entity
@Table(
        name = "repo_branches",
        uniqueConstraints = @UniqueConstraint(
                name = "uk_repo_branch_version",
                columnNames = {"repo_name", "branch", "version_code"}
        )
)
public class RepoBranchJpaEntity {

    @Id
    @Column(length = 32)
    private String id;

    @Column(name = "repo_name", nullable = false, length = 128)
    private String repoName;

    @Column(nullable = false, length = 128)
    private String subsystem;

    @Column(name = "git_url", nullable = false, length = 512)
    private String gitUrl;

    @Column(nullable = false, length = 128)
    private String branch;

    @Column(name = "version_code", nullable = false, length = 64)
    private String versionCode;

    @Column(name = "dev_owner", nullable = false, length = 128)
    private String devOwner;

    @Column(name = "security_owner", nullable = false, length = 128)
    private String securityOwner;

    @Column(name = "dts_project_key", nullable = false, length = 64)
    private String dtsProjectKey;

    @Column(name = "dts_default_assignee", nullable = false, length = 128)
    private String dtsDefaultAssignee;

    @Column(name = "token_id", length = 32)
    private String tokenId;

    @Column(name = "compute_account_id", length = 32)
    private String computeAccountId;

    @Column(name = "auto_dts_enabled", nullable = false)
    private boolean autoDtsEnabled;

    @Enumerated(EnumType.STRING)
    @Column(name = "auto_dts_min_severity", nullable = false, length = 16)
    private Severity autoDtsMinSeverity;

    @Column(name = "scan_cron", nullable = false, length = 64)
    private String scanCron;

    @Column(name = "last_commit_sha", nullable = false, length = 64)
    private String lastCommitSha;

    @Column(name = "last_scan_id", length = 32)
    private String lastScanId;

    @Column(name = "last_scan_at")
    private Instant lastScanAt;

    @Enumerated(EnumType.STRING)
    @Column(name = "last_scan_status", length = 32)
    private ScanRunStatus lastScanStatus;

    @Column(name = "ci_push_enabled", nullable = false)
    private boolean ciPushEnabled;

    @Column(name = "inherited_from_version", length = 64)
    private String inheritedFromVersion;

    @Column(name = "inherited_from_repo_branch_id", length = 32)
    private String inheritedFromRepoBranchId;

    @Column(name = "inherited_at")
    private Instant inheritedAt;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt;

    public String getId() { return id; }
    public void setId(String id) { this.id = id; }
    public String getRepoName() { return repoName; }
    public void setRepoName(String repoName) { this.repoName = repoName; }
    public String getSubsystem() { return subsystem; }
    public void setSubsystem(String subsystem) { this.subsystem = subsystem; }
    public String getGitUrl() { return gitUrl; }
    public void setGitUrl(String gitUrl) { this.gitUrl = gitUrl; }
    public String getBranch() { return branch; }
    public void setBranch(String branch) { this.branch = branch; }
    public String getVersionCode() { return versionCode; }
    public void setVersionCode(String versionCode) { this.versionCode = versionCode; }
    public String getDevOwner() { return devOwner; }
    public void setDevOwner(String devOwner) { this.devOwner = devOwner; }
    public String getSecurityOwner() { return securityOwner; }
    public void setSecurityOwner(String securityOwner) { this.securityOwner = securityOwner; }
    public String getDtsProjectKey() { return dtsProjectKey; }
    public void setDtsProjectKey(String dtsProjectKey) { this.dtsProjectKey = dtsProjectKey; }
    public String getDtsDefaultAssignee() { return dtsDefaultAssignee; }
    public void setDtsDefaultAssignee(String dtsDefaultAssignee) { this.dtsDefaultAssignee = dtsDefaultAssignee; }
    public String getTokenId() { return tokenId; }
    public void setTokenId(String tokenId) { this.tokenId = tokenId; }
    public String getComputeAccountId() { return computeAccountId; }
    public void setComputeAccountId(String computeAccountId) { this.computeAccountId = computeAccountId; }
    public boolean isAutoDtsEnabled() { return autoDtsEnabled; }
    public void setAutoDtsEnabled(boolean autoDtsEnabled) { this.autoDtsEnabled = autoDtsEnabled; }
    public Severity getAutoDtsMinSeverity() { return autoDtsMinSeverity; }
    public void setAutoDtsMinSeverity(Severity autoDtsMinSeverity) { this.autoDtsMinSeverity = autoDtsMinSeverity; }
    public String getScanCron() { return scanCron; }
    public void setScanCron(String scanCron) { this.scanCron = scanCron; }
    public String getLastCommitSha() { return lastCommitSha; }
    public void setLastCommitSha(String lastCommitSha) { this.lastCommitSha = lastCommitSha; }
    public String getLastScanId() { return lastScanId; }
    public void setLastScanId(String lastScanId) { this.lastScanId = lastScanId; }
    public Instant getLastScanAt() { return lastScanAt; }
    public void setLastScanAt(Instant lastScanAt) { this.lastScanAt = lastScanAt; }
    public ScanRunStatus getLastScanStatus() { return lastScanStatus; }
    public void setLastScanStatus(ScanRunStatus lastScanStatus) { this.lastScanStatus = lastScanStatus; }
    public boolean isCiPushEnabled() { return ciPushEnabled; }
    public void setCiPushEnabled(boolean ciPushEnabled) { this.ciPushEnabled = ciPushEnabled; }
    public String getInheritedFromVersion() { return inheritedFromVersion; }
    public void setInheritedFromVersion(String inheritedFromVersion) { this.inheritedFromVersion = inheritedFromVersion; }
    public String getInheritedFromRepoBranchId() { return inheritedFromRepoBranchId; }
    public void setInheritedFromRepoBranchId(String inheritedFromRepoBranchId) { this.inheritedFromRepoBranchId = inheritedFromRepoBranchId; }
    public Instant getInheritedAt() { return inheritedAt; }
    public void setInheritedAt(Instant inheritedAt) { this.inheritedAt = inheritedAt; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
}
