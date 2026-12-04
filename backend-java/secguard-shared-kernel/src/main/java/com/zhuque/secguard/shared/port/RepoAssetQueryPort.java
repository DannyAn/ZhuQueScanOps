package com.zhuque.secguard.shared.port;

import com.zhuque.secguard.shared.kernel.ComputeAccountTier;
import com.zhuque.secguard.shared.kernel.ComputeResolveMode;
import com.zhuque.secguard.shared.kernel.ScanRunStatus;
import com.zhuque.secguard.shared.kernel.Severity;
import com.zhuque.secguard.shared.ssh.SshContainerClient;

import java.time.Instant;
import java.util.List;
import java.util.Optional;

/**
 * Cross-context Published Language port exposing immutable repository branch views
 * and ephemeral credential leases without leaking Asset Context JPA entities.
 */
public interface RepoAssetQueryPort {

    record RepoAssetSnapshot(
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
            String tokenName,
            String computeAccountId,
            String computeAccountName,
            String effectiveComputeAccountId,
            String effectiveComputeAccountName,
            String effectiveComputeOwner,
            ComputeResolveMode computeResolveMode,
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
    ) {}

    record GitCredentialLease(
            String tokenId,
            String tokenName,
            String hostDomain,
            String username,
            String plaintextSecret,
            String scope
    ) {}

    record ComputeResolutionSnapshot(
            String computeAccountId,
            String accountName,
            String ownerName,
            ComputeAccountTier accountTier,
            ComputeResolveMode resolveMode
    ) {}

    record ComputeCredentialLease(
            String computeAccountId,
            String accountName,
            ComputeAccountTier accountTier,
            ComputeResolveMode resolveMode,
            String provider,
            String modelName,
            String apiBaseUrl,
            String apiKey,
            int remainingDailyQuota
    ) {}

    record SshDispatchAccount(
            String computeAccountId,
            String accountName,
            int maxConcurrency,
            SshContainerClient.ComputeSshConfig sshConfig
    ) {}

    Optional<RepoAssetSnapshot> findById(String repoBranchId);

    Optional<RepoAssetSnapshot> findByRepoAndBranch(String repoName, String branch);

    Optional<RepoAssetSnapshot> findFirstByRepoName(String repoName);

    List<RepoAssetSnapshot> findByVersion(String versionCode);

    List<RepoAssetSnapshot> findAll();

    Optional<GitCredentialLease> decryptGitCredential(String tokenId);

    Optional<ComputeResolutionSnapshot> resolveEffectiveCompute(String repoBranchId, boolean emitAlertOnFallback);

    Optional<ComputeCredentialLease> resolveAndLeaseComputeCredential(String repoBranchId);

    Optional<SshContainerClient.ComputeSshConfig> getDecryptedComputeSshConfig(String computeAccountId);

    Optional<SshDispatchAccount> resolveSshDispatchAccountForRepo(String repoBranchId);

    void recordComputeQuotaUsage(String computeAccountId, String repoBranchId);

    long countSshReadyAccounts();

    void recordScanExecution(String repoBranchId, String commitSha, String scanRunId, ScanRunStatus status, Instant scannedAt);

    long countTokens();
}
