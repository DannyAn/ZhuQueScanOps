package com.zhuque.secguard.asset.application;

import com.zhuque.secguard.asset.domain.model.compute.ComputeAccount;
import com.zhuque.secguard.asset.domain.model.repo.RepoBranch;
import com.zhuque.secguard.asset.domain.model.token.GitToken;
import com.zhuque.secguard.asset.domain.repository.ComputeAccountRepository;
import com.zhuque.secguard.asset.domain.repository.GitTokenRepository;
import com.zhuque.secguard.asset.domain.repository.RepoBranchRepository;
import com.zhuque.secguard.shared.kernel.AlertNotificationCategory;
import com.zhuque.secguard.shared.kernel.AlertNotificationSeverity;
import com.zhuque.secguard.shared.kernel.ComputeAccountStatus;
import com.zhuque.secguard.shared.kernel.ComputeAccountTier;
import com.zhuque.secguard.shared.kernel.ComputeResolveMode;
import com.zhuque.secguard.shared.kernel.ScanRunStatus;
import com.zhuque.secguard.shared.port.AlertNotificationPort;
import com.zhuque.secguard.shared.port.RepoAssetQueryPort;
import com.zhuque.secguard.shared.security.SecretCipher;
import com.zhuque.secguard.shared.ssh.SshContainerClient;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.stream.Collectors;

/**
 * Dedicated ACL adapter implementing RepoAssetQueryPort for other bounded contexts.
 * Depends strictly on Asset repositories and shared-kernel ports (keeping Spring bean graph acyclic).
 */
@Service
public class RepoAssetQueryAdapter implements RepoAssetQueryPort {

    private final RepoBranchRepository repoBranchRepository;
    private final GitTokenRepository gitTokenRepository;
    private final ComputeAccountRepository computeAccountRepository;
    private final AlertNotificationPort alertNotificationPort;
    private final SecretCipher secretCipher;

    public RepoAssetQueryAdapter(
            RepoBranchRepository repoBranchRepository,
            GitTokenRepository gitTokenRepository,
            ComputeAccountRepository computeAccountRepository,
            AlertNotificationPort alertNotificationPort,
            SecretCipher secretCipher
    ) {
        this.repoBranchRepository = repoBranchRepository;
        this.gitTokenRepository = gitTokenRepository;
        this.computeAccountRepository = computeAccountRepository;
        this.alertNotificationPort = alertNotificationPort;
        this.secretCipher = secretCipher;
    }

    @Override
    @Transactional(readOnly = true)
    public Optional<RepoAssetSnapshot> findById(String repoBranchId) {
        Map<String, String> tokenNames = tokenNameMap();
        List<ComputeAccount> accounts = computeAccountRepository.findAllOrderByCreatedDesc();
        return repoBranchRepository.findById(repoBranchId).map(rb -> toSnapshot(rb, tokenNames, accounts));
    }

    @Override
    @Transactional(readOnly = true)
    public Optional<RepoAssetSnapshot> findByRepoAndBranch(String repoName, String branch) {
        Map<String, String> tokenNames = tokenNameMap();
        List<ComputeAccount> accounts = computeAccountRepository.findAllOrderByCreatedDesc();
        return repoBranchRepository.findByRepoAndBranch(repoName, branch).map(rb -> toSnapshot(rb, tokenNames, accounts));
    }

    @Override
    @Transactional(readOnly = true)
    public Optional<RepoAssetSnapshot> findFirstByRepoName(String repoName) {
        Map<String, String> tokenNames = tokenNameMap();
        List<ComputeAccount> accounts = computeAccountRepository.findAllOrderByCreatedDesc();
        return repoBranchRepository.findFirstByRepoName(repoName).map(rb -> toSnapshot(rb, tokenNames, accounts));
    }

    @Override
    @Transactional(readOnly = true)
    public List<RepoAssetSnapshot> findByVersion(String versionCode) {
        Map<String, String> tokenNames = tokenNameMap();
        List<ComputeAccount> accounts = computeAccountRepository.findAllOrderByCreatedDesc();
        return repoBranchRepository.findByVersionCode(versionCode).stream()
                .map(rb -> toSnapshot(rb, tokenNames, accounts))
                .toList();
    }

    @Override
    @Transactional(readOnly = true)
    public List<RepoAssetSnapshot> findAll() {
        Map<String, String> tokenNames = tokenNameMap();
        List<ComputeAccount> accounts = computeAccountRepository.findAllOrderByCreatedDesc();
        return repoBranchRepository.findAllOrderByCreatedDesc().stream()
                .map(rb -> toSnapshot(rb, tokenNames, accounts))
                .toList();
    }

    @Override
    @Transactional
    public Optional<GitCredentialLease> decryptGitCredential(String tokenId) {
        if (tokenId == null || tokenId.isBlank()) {
            return Optional.empty();
        }
        return gitTokenRepository.findById(tokenId).map(token -> {
            String plaintext = token.decryptForLease(secretCipher, Instant.now());
            gitTokenRepository.save(token);
            return new GitCredentialLease(
                    token.getId(),
                    token.getName(),
                    token.getHostDomain(),
                    token.getUsername(),
                    plaintext,
                    token.getScope()
            );
        });
    }

    @Override
    @Transactional
    public Optional<ComputeResolutionSnapshot> resolveEffectiveCompute(String repoBranchId, boolean emitAlertOnFallback) {
        if (repoBranchId == null || repoBranchId.isBlank()) {
            return Optional.empty();
        }
        return repoBranchRepository.findById(repoBranchId).map(rb -> {
            ResolvedPair pair = resolveAccount(rb, emitAlertOnFallback);
            if (pair.account() == null) {
                return new ComputeResolutionSnapshot(null, null, null, null, pair.mode());
            }
            ComputeAccount acc = pair.account();
            return new ComputeResolutionSnapshot(
                    acc.getId(),
                    acc.getName(),
                    acc.getOwnerName(),
                    acc.getAccountTier(),
                    pair.mode()
            );
        });
    }

    @Override
    @Transactional
    public Optional<ComputeCredentialLease> resolveAndLeaseComputeCredential(String repoBranchId) {
        if (repoBranchId == null || repoBranchId.isBlank()) {
            return Optional.empty();
        }
        Optional<RepoBranch> rbOpt = repoBranchRepository.findById(repoBranchId);
        if (rbOpt.isEmpty()) {
            return Optional.empty();
        }
        RepoBranch rb = rbOpt.get();
        ResolvedPair resolved = resolveAccount(rb, true);
        if (resolved.account() == null) {
            return Optional.empty();
        }
        ComputeAccount locked = computeAccountRepository.findByIdForUpdate(resolved.account().getId())
                .orElse(resolved.account());
        Instant now = Instant.now();
        String apiKey = locked.leaseAndDecrypt(secretCipher, now);
        ComputeAccount saved = computeAccountRepository.save(locked);

        if (saved.getStatus() == ComputeAccountStatus.QUOTA_EXHAUSTED) {
            alertNotificationPort.emit(new AlertNotificationPort.AlertEmitCommand(
                    AlertNotificationCategory.CREDENTIAL_ALERT,
                    AlertNotificationSeverity.HIGH,
                    "算力账号今日配额已耗尽：" + saved.getName(),
                    "账号 " + saved.getOwnerName() + " (" + saved.getModelName() + ") 今日已使用 "
                            + saved.getUsedToday() + "/" + saved.getDailyQuotaLimit()
                            + " 次，后续仓库扫描将自动降级至团队共享池或全局默认账号",
                    "COMPUTE_ACCOUNT",
                    saved.getId(),
                    rb.getVersionCode(),
                    rb.getId(),
                    "compute-pool",
                    "compute-exhausted:" + saved.getId()
            ));
        }

        return Optional.of(new ComputeCredentialLease(
                saved.getId(),
                saved.getName(),
                saved.getAccountTier(),
                resolved.mode(),
                saved.getProvider(),
                saved.getModelName(),
                saved.getApiBaseUrl(),
                apiKey,
                saved.getRemainingDailyQuota()
        ));
    }

    @Override
    @Transactional(readOnly = true)
    public Optional<SshContainerClient.ComputeSshConfig> getDecryptedComputeSshConfig(String computeAccountId) {
        if (computeAccountId == null || computeAccountId.isBlank()) {
            return Optional.empty();
        }
        return computeAccountRepository.findById(computeAccountId)
                .filter(acc -> acc.getSshHost() != null && !acc.getSshHost().isBlank())
                .map(this::toSshConfig);
    }

    @Override
    @Transactional(readOnly = true)
    public Optional<SshDispatchAccount> resolveSshDispatchAccountForRepo(String repoBranchId) {
        if (repoBranchId == null || repoBranchId.isBlank()) {
            return Optional.empty();
        }
        Optional<RepoBranch> rbOpt = repoBranchRepository.findById(repoBranchId);
        if (rbOpt.isEmpty()) {
            return Optional.empty();
        }
        ResolvedPair pair = resolveAccount(rbOpt.get(), false);
        ComputeAccount acc = pair.account();
        if (acc == null || acc.getStatus() != ComputeAccountStatus.ACTIVE
                || acc.getSshHost() == null || acc.getSshHost().isBlank()) {
            return Optional.empty();
        }
        return Optional.of(new SshDispatchAccount(
                acc.getId(),
                acc.getName(),
                Math.max(1, acc.getMaxConcurrency()),
                toSshConfig(acc)
        ));
    }

    @Override
    @Transactional
    public void recordComputeQuotaUsage(String computeAccountId, String repoBranchId) {
        if (computeAccountId == null || computeAccountId.isBlank()) {
            return;
        }
        ComputeAccount acc = computeAccountRepository.findByIdForUpdate(computeAccountId).orElse(null);
        if (acc == null) {
            return;
        }
        acc.leaseAndDecrypt(secretCipher, Instant.now());
        ComputeAccount saved = computeAccountRepository.save(acc);
        if (saved.getStatus() == ComputeAccountStatus.QUOTA_EXHAUSTED) {
            String versionCode = repoBranchId != null
                    ? repoBranchRepository.findById(repoBranchId).map(RepoBranch::getVersionCode).orElse(null)
                    : null;
            alertNotificationPort.emit(new AlertNotificationPort.AlertEmitCommand(
                    AlertNotificationCategory.CREDENTIAL_ALERT,
                    AlertNotificationSeverity.HIGH,
                    "算力账号今日配额已耗尽：" + saved.getName(),
                    "账号 " + saved.getOwnerName() + " (" + saved.getModelName() + ") 今日已使用 "
                            + saved.getUsedToday() + "/" + saved.getDailyQuotaLimit()
                            + " 次，后续仓库扫描将自动降级至团队共享池或全局默认账号",
                    "COMPUTE_ACCOUNT",
                    saved.getId(),
                    versionCode,
                    repoBranchId,
                    "compute-pool",
                    "compute-exhausted:" + saved.getId()
            ));
        }
    }

    @Override
    @Transactional(readOnly = true)
    public long countSshReadyAccounts() {
        return computeAccountRepository.findAllOrderByCreatedDesc().stream()
                .filter(a -> a.getStatus() == ComputeAccountStatus.ACTIVE
                        && a.getSshHost() != null
                        && !a.getSshHost().isBlank())
                .count();
    }

    @Override
    @Transactional
    public void recordScanExecution(
            String repoBranchId,
            String commitSha,
            String scanRunId,
            ScanRunStatus status,
            Instant scannedAt
    ) {
        repoBranchRepository.findById(repoBranchId).ifPresent(rb -> {
            rb.recordScanExecution(commitSha, scanRunId, status, scannedAt);
            repoBranchRepository.save(rb);
        });
    }

    @Override
    @Transactional(readOnly = true)
    public long countTokens() {
        return gitTokenRepository.count();
    }

    private SshContainerClient.ComputeSshConfig toSshConfig(ComputeAccount acc) {
        String sshPwd = (acc.getEncryptedSshPassword() != null && !acc.getEncryptedSshPassword().isBlank())
                ? secretCipher.decrypt(acc.getEncryptedSshPassword())
                : "";
        String apiKey = (acc.getEncryptedSecret() != null && !acc.getEncryptedSecret().isBlank())
                ? secretCipher.decrypt(acc.getEncryptedSecret())
                : "";
        return new SshContainerClient.ComputeSshConfig(
                acc.getId(),
                acc.getName(),
                acc.getSshHost().trim(),
                acc.getSshPort(),
                acc.getSshUsername(),
                sshPwd,
                acc.getAgentCli(),
                acc.getSecguardBin(),
                acc.getSshWorkDir(),
                acc.getProvider(),
                acc.getModelName(),
                acc.getApiBaseUrl(),
                apiKey
        );
    }

    private record ResolvedPair(ComputeAccount account, ComputeResolveMode mode) {}

    private ResolvedPair resolveAccount(RepoBranch rb, boolean emitAlertOnFallback) {
        return resolveAccount(rb, computeAccountRepository.findAllOrderByCreatedDesc(), emitAlertOnFallback);
    }

    private ResolvedPair resolveAccount(RepoBranch rb, List<ComputeAccount> accounts, boolean emitAlertOnFallback) {
        if (rb.getComputeAccountId() != null && !rb.getComputeAccountId().isBlank()) {
            ComputeAccount bound = accounts.stream()
                    .filter(a -> rb.getComputeAccountId().equals(a.getId()))
                    .findFirst()
                    .orElse(null);
            if (bound != null && bound.getStatus() == ComputeAccountStatus.ACTIVE) {
                return new ResolvedPair(bound, ComputeResolveMode.REPO_BOUND);
            }
            if (bound != null && emitAlertOnFallback) {
                alertNotificationPort.emit(new AlertNotificationPort.AlertEmitCommand(
                        AlertNotificationCategory.CREDENTIAL_ALERT,
                        AlertNotificationSeverity.MEDIUM,
                        "仓库 " + rb.getRepoName() + " 绑定的算力账号不可用 (" + bound.getStatus().name() + ")，已自动降级",
                        "原绑定账号「" + bound.getName() + "」处于 " + bound.getStatus().name() + " 状态，系统已按团队共享池/全局默认账号策略降级调度",
                        "COMPUTE_ACCOUNT",
                        bound.getId(),
                        rb.getVersionCode(),
                        rb.getId(),
                        "compute-pool",
                        "compute-fallback:" + rb.getId() + ":" + bound.getId()
                ));
            }
        }

        ComputeAccount teamMatch = accounts.stream()
                .filter(a -> a.getAccountTier() == ComputeAccountTier.TEAM_SHARED
                        && a.getStatus() == ComputeAccountStatus.ACTIVE
                        && a.matchesSubsystem(rb.getSubsystem()))
                .findFirst()
                .orElse(null);
        if (teamMatch != null) {
            return new ResolvedPair(teamMatch, ComputeResolveMode.TEAM_POOL);
        }

        ComputeAccount defaultAcc = accounts.stream()
                .filter(a -> a.isDefault() && a.getStatus() == ComputeAccountStatus.ACTIVE)
                .findFirst()
                .orElseGet(() -> accounts.stream()
                        .filter(a -> a.getAccountTier() == ComputeAccountTier.DEV_DEFAULT
                                && a.getStatus() == ComputeAccountStatus.ACTIVE)
                        .findFirst()
                        .orElse(null));
        if (defaultAcc != null) {
            return new ResolvedPair(defaultAcc, ComputeResolveMode.GLOBAL_DEFAULT);
        }
        return new ResolvedPair(null, ComputeResolveMode.UNCONFIGURED);
    }

    private Map<String, String> tokenNameMap() {
        return gitTokenRepository.findAllOrderByCreatedDesc().stream()
                .collect(Collectors.toMap(GitToken::getId, GitToken::getName, (a, b) -> a));
    }

    private RepoAssetSnapshot toSnapshot(
            RepoBranch rb,
            Map<String, String> tokenNames,
            List<ComputeAccount> accounts
    ) {
        ComputeAccount boundAcc = (rb.getComputeAccountId() != null && !rb.getComputeAccountId().isBlank())
                ? accounts.stream().filter(a -> rb.getComputeAccountId().equals(a.getId())).findFirst().orElse(null)
                : null;
        ResolvedPair resolved = resolveAccount(rb, accounts, false);
        return new RepoAssetSnapshot(
                rb.getId(),
                rb.getRepoName(),
                rb.getSubsystem(),
                rb.getGitUrl(),
                rb.getBranch(),
                rb.getVersionCode(),
                rb.getDevOwner(),
                rb.getSecurityOwner(),
                rb.getDtsProjectKey(),
                rb.getDtsDefaultAssignee(),
                rb.getTokenId(),
                rb.getTokenId() != null ? tokenNames.get(rb.getTokenId()) : null,
                rb.getComputeAccountId(),
                boundAcc != null ? boundAcc.getName() : null,
                resolved.account() != null ? resolved.account().getId() : null,
                resolved.account() != null ? resolved.account().getName() : null,
                resolved.account() != null ? resolved.account().getOwnerName() : null,
                resolved.mode(),
                rb.isAutoDtsEnabled(),
                rb.getAutoDtsMinSeverity(),
                rb.getScanCron(),
                rb.getLastCommitSha(),
                rb.getLastScanId(),
                rb.getLastScanAt(),
                rb.getLastScanStatus(),
                rb.isCiPushEnabled(),
                rb.getInheritedFromVersion(),
                rb.getInheritedFromRepoBranchId(),
                rb.getInheritedAt(),
                rb.getCreatedAt()
        );
    }
}
