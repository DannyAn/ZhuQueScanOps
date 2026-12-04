package com.zhuque.secguard.asset.domain.model.repo;

import com.zhuque.secguard.shared.domain.AggregateRoot;
import com.zhuque.secguard.shared.domain.DomainException;
import com.zhuque.secguard.shared.domain.IdGenerator;
import com.zhuque.secguard.shared.kernel.ScanRunStatus;
import com.zhuque.secguard.shared.kernel.Severity;
import com.zhuque.secguard.shared.security.SafeUrlValidator;

import java.time.Instant;

/**
 * RepoBranch Aggregate Root: binds a Git repository + branch to a release version,
 * ownership metadata, credential reference, and DTS routing policy.
 */
public class RepoBranch extends AggregateRoot<String> {

    private static final String ZERO_SHA = "0000000000000000000000000000000000000000";

    private final String id;
    private final String repoName;
    private String subsystem;
    private String gitUrl;
    private final String branch;
    private final String versionCode;
    private String devOwner;
    private String securityOwner;
    private String dtsProjectKey;
    private String dtsDefaultAssignee;
    private String tokenId;
    private String computeAccountId;
    private boolean autoDtsEnabled;
    private Severity autoDtsMinSeverity;
    private String scanCron;
    private String lastCommitSha;
    private String lastScanId;
    private Instant lastScanAt;
    private ScanRunStatus lastScanStatus;
    private boolean ciPushEnabled;
    private final String inheritedFromVersion;
    private final String inheritedFromRepoBranchId;
    private final Instant inheritedAt;
    private final Instant createdAt;

    public RepoBranch(
            String id,
            String repoName,
            String subsystem,
            String gitUrl,
            String branch,
            String versionCode,
            String devOwner,
            String securityOwner,
            String dtsProjectKey,
            String dtsDefaultAssignee,
            String tokenId,
            String computeAccountId,
            boolean autoDtsEnabled,
            Severity autoDtsMinSeverity,
            String scanCron,
            String lastCommitSha,
            String lastScanId,
            Instant lastScanAt,
            ScanRunStatus lastScanStatus,
            boolean ciPushEnabled,
            String inheritedFromVersion,
            String inheritedFromRepoBranchId,
            Instant inheritedAt,
            Instant createdAt
    ) {
        this.id = id;
        this.repoName = repoName;
        this.subsystem = subsystem;
        this.gitUrl = gitUrl;
        this.branch = branch;
        this.versionCode = versionCode;
        this.devOwner = devOwner;
        this.securityOwner = securityOwner;
        this.dtsProjectKey = dtsProjectKey;
        this.dtsDefaultAssignee = dtsDefaultAssignee;
        this.tokenId = tokenId;
        this.computeAccountId = computeAccountId;
        this.autoDtsEnabled = autoDtsEnabled;
        this.autoDtsMinSeverity = autoDtsMinSeverity;
        this.scanCron = scanCron;
        this.lastCommitSha = lastCommitSha;
        this.lastScanId = lastScanId;
        this.lastScanAt = lastScanAt;
        this.lastScanStatus = lastScanStatus;
        this.ciPushEnabled = ciPushEnabled;
        this.inheritedFromVersion = inheritedFromVersion;
        this.inheritedFromRepoBranchId = inheritedFromRepoBranchId;
        this.inheritedAt = inheritedAt;
        this.createdAt = createdAt;
    }

    public static RepoBranch create(
            String repoName,
            String subsystem,
            String gitUrl,
            String branch,
            String versionCode,
            String devOwner,
            String securityOwner,
            String dtsProjectKey,
            String dtsDefaultAssignee,
            String tokenId,
            String computeAccountId,
            boolean autoDtsEnabled,
            Severity autoDtsMinSeverity,
            String scanCron,
            String initialCommitSha,
            boolean ciPushEnabled,
            Instant now
    ) {
        if (isBlank(repoName) || isBlank(gitUrl) || isBlank(branch) || isBlank(versionCode)) {
            throw new DomainException("repo_name、git_url、branch 与 version_code 均为必填项。");
        }
        SafeUrlValidator.ValidationResult urlCheck = SafeUrlValidator.validateRepoUrl(gitUrl.trim());
        if (!urlCheck.valid()) {
            throw new DomainException(urlCheck.reason());
        }
        String effectiveDev = isBlank(devOwner) ? "待指定" : devOwner.trim();
        return new RepoBranch(
                IdGenerator.nextId("rb"),
                repoName.trim(),
                isBlank(subsystem) ? "通用模块" : subsystem.trim(),
                gitUrl.trim(),
                branch.trim(),
                versionCode.trim(),
                effectiveDev,
                isBlank(securityOwner) ? "安全团队" : securityOwner.trim(),
                isBlank(dtsProjectKey) ? "DTS-PLAT-OS" : dtsProjectKey.trim(),
                isBlank(dtsDefaultAssignee) ? effectiveDev : dtsDefaultAssignee.trim(),
                isBlank(tokenId) ? null : tokenId.trim(),
                isBlank(computeAccountId) ? null : computeAccountId.trim(),
                autoDtsEnabled,
                autoDtsMinSeverity != null ? autoDtsMinSeverity : Severity.CRITICAL,
                isBlank(scanCron) ? "0 2 * * *" : scanCron.trim(),
                isBlank(initialCommitSha) ? ZERO_SHA : initialCommitSha.trim(),
                null,
                null,
                null,
                ciPushEnabled,
                null,
                null,
                null,
                now
        );
    }

    /**
     * Domain factory creating a clean repository-branch asset in a new target version
     * without mutating the source version or copying stale scan runs.
     */
    public RepoBranch inheritTo(
            String targetVersionCode,
            String targetBranch,
            String overrideSubsystem,
            String overrideDevOwner,
            String overrideSecurityOwner,
            String overrideDtsProjectKey,
            String overrideDtsDefaultAssignee,
            String overrideScanCron,
            Instant now
    ) {
        if (isBlank(targetVersionCode) || isBlank(targetBranch)) {
            throw new DomainException("继承目标版本和目标分支不能为空。");
        }
        SafeUrlValidator.ValidationResult urlCheck = SafeUrlValidator.validateRepoUrl(this.gitUrl);
        if (!urlCheck.valid()) {
            throw new DomainException(urlCheck.reason());
        }
        String effectiveDev = isBlank(overrideDevOwner) ? this.devOwner : overrideDevOwner.trim();
        return new RepoBranch(
                IdGenerator.nextId("rb"),
                this.repoName,
                isBlank(overrideSubsystem) ? this.subsystem : overrideSubsystem.trim(),
                this.gitUrl,
                targetBranch.trim(),
                targetVersionCode.trim(),
                effectiveDev,
                isBlank(overrideSecurityOwner) ? this.securityOwner : overrideSecurityOwner.trim(),
                isBlank(overrideDtsProjectKey) ? this.dtsProjectKey : overrideDtsProjectKey.trim(),
                isBlank(overrideDtsDefaultAssignee) ? effectiveDev : overrideDtsDefaultAssignee.trim(),
                this.tokenId,
                this.computeAccountId,
                this.autoDtsEnabled,
                this.autoDtsMinSeverity,
                isBlank(overrideScanCron) ? this.scanCron : overrideScanCron.trim(),
                ZERO_SHA,
                null,
                null,
                null,
                this.ciPushEnabled,
                this.versionCode,
                this.id,
                now,
                now
        );
    }

    public void updateConfiguration(
            String gitUrl,
            String subsystem,
            String devOwner,
            String securityOwner,
            String dtsProjectKey,
            String dtsDefaultAssignee,
            String tokenId,
            boolean updateTokenId,
            String computeAccountId,
            boolean updateComputeAccountId,
            Boolean autoDtsEnabled,
            Severity autoDtsMinSeverity,
            String scanCron,
            Boolean ciPushEnabled
    ) {
        if (!isBlank(gitUrl)) {
            SafeUrlValidator.ValidationResult urlCheck = SafeUrlValidator.validateRepoUrl(gitUrl.trim());
            if (!urlCheck.valid()) {
                throw new DomainException(urlCheck.reason());
            }
            this.gitUrl = gitUrl.trim();
        }
        if (subsystem != null) this.subsystem = subsystem.trim();
        if (devOwner != null) this.devOwner = devOwner.trim();
        if (securityOwner != null) this.securityOwner = securityOwner.trim();
        if (dtsProjectKey != null) this.dtsProjectKey = dtsProjectKey.trim();
        if (dtsDefaultAssignee != null) this.dtsDefaultAssignee = dtsDefaultAssignee.trim();
        if (updateTokenId) this.tokenId = isBlank(tokenId) ? null : tokenId.trim();
        if (updateComputeAccountId) this.computeAccountId = isBlank(computeAccountId) ? null : computeAccountId.trim();
        if (autoDtsEnabled != null) this.autoDtsEnabled = autoDtsEnabled;
        if (autoDtsMinSeverity != null) this.autoDtsMinSeverity = autoDtsMinSeverity;
        if (scanCron != null) this.scanCron = scanCron.trim();
        if (ciPushEnabled != null) this.ciPushEnabled = ciPushEnabled;
    }

    public void assignComputeAccount(String computeAccountId) {
        this.computeAccountId = isBlank(computeAccountId) ? null : computeAccountId.trim();
    }

    public void recordScanExecution(String commitSha, String scanRunId, ScanRunStatus status, Instant scannedAt) {
        if (!isBlank(commitSha)) {
            this.lastCommitSha = commitSha.trim();
        }
        this.lastScanId = scanRunId;
        this.lastScanAt = scannedAt;
        this.lastScanStatus = status;
    }

    public void updateCommitBaseline(String commitSha) {
        if (!isBlank(commitSha)) {
            this.lastCommitSha = commitSha.trim();
        }
    }

    private static boolean isBlank(String val) {
        return val == null || val.isBlank();
    }

    @Override
    public String getId() { return id; }
    public String getRepoName() { return repoName; }
    public String getSubsystem() { return subsystem; }
    public String getGitUrl() { return gitUrl; }
    public String getBranch() { return branch; }
    public String getVersionCode() { return versionCode; }
    public String getDevOwner() { return devOwner; }
    public String getSecurityOwner() { return securityOwner; }
    public String getDtsProjectKey() { return dtsProjectKey; }
    public String getDtsDefaultAssignee() { return dtsDefaultAssignee; }
    public String getTokenId() { return tokenId; }
    public String getComputeAccountId() { return computeAccountId; }
    public boolean isAutoDtsEnabled() { return autoDtsEnabled; }
    public Severity getAutoDtsMinSeverity() { return autoDtsMinSeverity; }
    public String getScanCron() { return scanCron; }
    public String getLastCommitSha() { return lastCommitSha; }
    public String getLastScanId() { return lastScanId; }
    public Instant getLastScanAt() { return lastScanAt; }
    public ScanRunStatus getLastScanStatus() { return lastScanStatus; }
    public boolean isCiPushEnabled() { return ciPushEnabled; }
    public String getInheritedFromVersion() { return inheritedFromVersion; }
    public String getInheritedFromRepoBranchId() { return inheritedFromRepoBranchId; }
    public Instant getInheritedAt() { return inheritedAt; }
    public Instant getCreatedAt() { return createdAt; }
}
