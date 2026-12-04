package com.zhuque.secguard.asset.application;

import com.fasterxml.jackson.annotation.JsonProperty;
import com.zhuque.secguard.asset.domain.model.compute.ComputeAccount;
import com.zhuque.secguard.asset.domain.model.repo.RepoBranch;
import com.zhuque.secguard.asset.domain.repository.ComputeAccountRepository;
import com.zhuque.secguard.asset.domain.repository.RepoBranchRepository;
import com.zhuque.secguard.shared.domain.DomainException;
import com.zhuque.secguard.shared.domain.ForbiddenException;
import com.zhuque.secguard.shared.domain.ResourceNotFoundException;
import com.zhuque.secguard.shared.kernel.AlertNotificationCategory;
import com.zhuque.secguard.shared.kernel.AlertNotificationSeverity;
import com.zhuque.secguard.shared.kernel.AuditModule;
import com.zhuque.secguard.shared.kernel.ComputeAccountStatus;
import com.zhuque.secguard.shared.kernel.ComputeAccountTier;
import com.zhuque.secguard.shared.kernel.ComputeResolveMode;
import com.zhuque.secguard.shared.port.AlertNotificationPort;
import com.zhuque.secguard.shared.port.AuditLogPort;
import com.zhuque.secguard.shared.port.ScanTaskQueryPort;
import com.zhuque.secguard.shared.security.GovernanceRole;
import com.zhuque.secguard.shared.security.SecretCipher;
import com.zhuque.secguard.shared.security.UserContextHolder;
import com.zhuque.secguard.shared.ssh.SshContainerClient;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.*;

@Service
public class ComputePoolApplicationService {

    private final ComputeAccountRepository computeAccountRepository;
    private final RepoBranchRepository repoBranchRepository;
    private final ScanTaskQueryPort scanTaskQueryPort;
    private final AlertNotificationPort alertNotificationPort;
    private final AuditLogPort auditLogPort;
    private final SecretCipher secretCipher;

    public ComputePoolApplicationService(
            ComputeAccountRepository computeAccountRepository,
            RepoBranchRepository repoBranchRepository,
            ScanTaskQueryPort scanTaskQueryPort,
            AlertNotificationPort alertNotificationPort,
            AuditLogPort auditLogPort,
            SecretCipher secretCipher
    ) {
        this.computeAccountRepository = computeAccountRepository;
        this.repoBranchRepository = repoBranchRepository;
        this.scanTaskQueryPort = scanTaskQueryPort;
        this.alertNotificationPort = alertNotificationPort;
        this.auditLogPort = auditLogPort;
        this.secretCipher = secretCipher;
    }

    public record ComputeAccountPublicDto(
            String id,
            String name,
            ComputeAccountTier accountTier,
            String provider,
            String modelName,
            String apiBaseUrl,
            String ownerName,
            String teamName,
            String maskedApiKey,
            int maxConcurrency,
            int activeSlots,
            int dailyQuotaLimit,
            int usedToday,
            ComputeAccountStatus status,
            @JsonProperty("is_default") boolean isDefault,
            int boundRepoCount,
            String note,
            String sshHost,
            int sshPort,
            String sshUsername,
            String maskedSshPassword,
            String agentCli,
            String secguardBin,
            String sshWorkDir,
            Instant sshVerifiedAt,
            String sshProbeSummary,
            Instant lastUsedAt,
            Instant createdAt
    ) {
        public static ComputeAccountPublicDto from(ComputeAccount acc, int activeSlots, int boundRepoCount) {
            return new ComputeAccountPublicDto(
                    acc.getId(),
                    acc.getName(),
                    acc.getAccountTier(),
                    acc.getProvider(),
                    acc.getModelName(),
                    acc.getApiBaseUrl(),
                    acc.getOwnerName(),
                    acc.getTeamName(),
                    acc.getMaskedApiKey(),
                    acc.getMaxConcurrency(),
                    activeSlots,
                    acc.getDailyQuotaLimit(),
                    acc.getUsedToday(),
                    acc.getStatus(),
                    acc.isDefault(),
                    boundRepoCount,
                    acc.getNote(),
                    acc.getSshHost(),
                    acc.getSshPort(),
                    acc.getSshUsername(),
                    acc.getMaskedSshPassword(),
                    acc.getAgentCli(),
                    acc.getSecguardBin(),
                    acc.getSshWorkDir(),
                    acc.getSshVerifiedAt(),
                    acc.getSshProbeSummary(),
                    acc.getLastUsedAt(),
                    acc.getCreatedAt()
            );
        }
    }

    public record ComputeResolutionResult(ComputeAccount account, ComputeResolveMode resolveMode) {}

    public record BatchAssignItemDto(
            String repoBranchId,
            String repoName,
            String branch,
            String versionCode,
            String computeAccountId,
            String effectiveAccountName,
            ComputeResolveMode resolveMode
    ) {}

    public record BatchAssignResultDto(
            String mode,
            int updatedCount,
            List<BatchAssignItemDto> assignments
    ) {}

    @Transactional(readOnly = true)
    public Map<String, Object> listAccounts(String tierRaw, String statusRaw, String search) {
        List<ComputeAccount> all = computeAccountRepository.findAllOrderByCreatedDesc();
        List<RepoBranch> allRepos = repoBranchRepository.findAllOrderByCreatedDesc();
        Map<String, Integer> activeSlotMap = scanTaskQueryPort.countRunningTasksByComputeAccount();

        Map<String, Integer> boundRepoMap = new HashMap<>();
        int boundRepoCount = 0;
        int unboundRepoCount = 0;
        for (RepoBranch rb : allRepos) {
            if (rb.getComputeAccountId() != null && !rb.getComputeAccountId().isBlank()) {
                boundRepoMap.merge(rb.getComputeAccountId(), 1, Integer::sum);
                boundRepoCount++;
            } else {
                unboundRepoCount++;
            }
        }

        ComputeAccount defaultAcc = all.stream()
                .filter(a -> a.isDefault() && a.getStatus() == ComputeAccountStatus.ACTIVE)
                .findFirst()
                .orElseGet(() -> all.stream().filter(ComputeAccount::isDefault).findFirst().orElse(null));

        Map<String, Object> summary = new LinkedHashMap<>();
        summary.put("total_accounts", all.size());
        summary.put("active_accounts", all.stream().filter(a -> a.getStatus() == ComputeAccountStatus.ACTIVE).count());
        summary.put("dev_default_count", all.stream().filter(a -> a.getAccountTier() == ComputeAccountTier.DEV_DEFAULT).count());
        summary.put("team_shared_count", all.stream().filter(a -> a.getAccountTier() == ComputeAccountTier.TEAM_SHARED).count());
        summary.put("dedicated_count", all.stream().filter(a -> a.getAccountTier() == ComputeAccountTier.DEDICATED).count());
        summary.put("exhausted_count", all.stream().filter(a -> a.getStatus() == ComputeAccountStatus.QUOTA_EXHAUSTED).count());
        summary.put("disabled_count", all.stream().filter(a -> a.getStatus() == ComputeAccountStatus.DISABLED).count());
        summary.put("total_concurrency", all.stream().filter(a -> a.getStatus() == ComputeAccountStatus.ACTIVE).mapToInt(ComputeAccount::getMaxConcurrency).sum());
        summary.put("active_slots", activeSlotMap.values().stream().mapToInt(Integer::intValue).sum());
        summary.put("total_daily_quota", all.stream().filter(a -> a.getStatus() != ComputeAccountStatus.DISABLED).mapToInt(ComputeAccount::getDailyQuotaLimit).sum());
        summary.put("used_today", all.stream().mapToInt(ComputeAccount::getUsedToday).sum());
        summary.put("bound_repo_count", boundRepoCount);
        summary.put("unbound_repo_count", unboundRepoCount);
        summary.put("default_account_id", defaultAcc != null ? defaultAcc.getId() : null);
        summary.put("default_account_name", defaultAcc != null ? defaultAcc.getName() : null);

        ComputeAccountTier tierFilter = parseTier(tierRaw);
        ComputeAccountStatus statusFilter = parseStatus(statusRaw);
        String q = (search == null || search.isBlank()) ? null : search.trim().toLowerCase(Locale.ROOT);

        List<ComputeAccountPublicDto> accounts = all.stream()
                .filter(a -> tierFilter == null || a.getAccountTier() == tierFilter)
                .filter(a -> statusFilter == null || a.getStatus() == statusFilter)
                .filter(a -> q == null
                        || a.getName().toLowerCase(Locale.ROOT).contains(q)
                        || a.getOwnerName().toLowerCase(Locale.ROOT).contains(q)
                        || a.getTeamName().toLowerCase(Locale.ROOT).contains(q)
                        || a.getProvider().toLowerCase(Locale.ROOT).contains(q)
                        || a.getModelName().toLowerCase(Locale.ROOT).contains(q)
                        || a.getId().toLowerCase(Locale.ROOT).contains(q))
                .sorted(Comparator
                        .comparing(ComputeAccount::isDefault).reversed()
                        .thenComparingInt(a -> tierRank(a.getAccountTier()))
                        .thenComparing(ComputeAccount::getCreatedAt, Comparator.reverseOrder()))
                .map(a -> ComputeAccountPublicDto.from(
                        a,
                        activeSlotMap.getOrDefault(a.getId(), 0),
                        boundRepoMap.getOrDefault(a.getId(), 0)
                ))
                .toList();

        Map<String, Object> resp = new LinkedHashMap<>();
        resp.put("accounts", accounts);
        resp.put("summary", summary);
        resp.put("resolution_policy", List.of(
                "1. 优先使用仓库显式绑定的独立/指定算力账号 (REPO_BOUND)",
                "2. 未绑定或绑定账号配额耗尽/停用时，按仓库所属子系统自动匹配对应团队共享资源池 (TEAM_POOL)",
                "3. 新接入或联调阶段无团队共享池匹配时，自动回退至全局默认研发调试账号 (GLOBAL_DEFAULT)"
        ));
        return resp;
    }

    @Transactional
    public ComputeAccountPublicDto createAccount(
            String name,
            ComputeAccountTier accountTier,
            String provider,
            String modelName,
            String apiBaseUrl,
            String ownerName,
            String teamName,
            String rawApiKey,
            Integer maxConcurrency,
            Integer dailyQuotaLimit,
            boolean isDefault,
            String note,
            String sshHost,
            Integer sshPort,
            String sshUsername,
            String rawSshPassword,
            String agentCli,
            String secguardBin,
            String sshWorkDir
    ) {
        requireAdmin("COMPUTE_ACCOUNT_CREATE_DENIED", "越权新增算力账号", "COMPUTE_ACCOUNT", name);
        if (isDefault) {
            computeAccountRepository.clearDefaultFlagForAll();
        }
        ComputeAccount acc = ComputeAccount.create(
                name, accountTier, provider, modelName, apiBaseUrl,
                ownerName, teamName, rawApiKey, maxConcurrency, dailyQuotaLimit,
                isDefault, note, sshHost, sshPort, sshUsername, rawSshPassword,
                agentCli, secguardBin, sshWorkDir, secretCipher, Instant.now()
        );
        ComputeAccount saved = computeAccountRepository.save(acc);

        auditLogPort.record(AuditLogPort.AuditRecordCommand.success(
                "COMPUTE_ACCOUNT_CREATE",
                "新增算力池账号",
                AuditModule.CREDENTIAL,
                "COMPUTE_ACCOUNT",
                saved.getId(),
                saved.getName(),
                "在算力池新增「" + saved.getName() + "」（层级：" + saved.getAccountTier().name() + "，模型：" + saved.getModelName() + "，执行机：" + (saved.getSshHost().isBlank() ? "未绑定" : saved.getSshHost()) + "）",
                null,
                Map.of(
                        "account_tier", saved.getAccountTier().name(),
                        "provider", saved.getProvider(),
                        "model_name", saved.getModelName(),
                        "owner_name", saved.getOwnerName(),
                        "is_default", saved.isDefault(),
                        "ssh_host", saved.getSshHost(),
                        "agent_cli", saved.getAgentCli()
                )
        ));
        return ComputeAccountPublicDto.from(saved, 0, 0);
    }

    @Transactional
    public ComputeAccountPublicDto updateAccount(
            String id,
            String name,
            ComputeAccountTier accountTier,
            String provider,
            String modelName,
            String apiBaseUrl,
            String ownerName,
            String teamName,
            String rawApiKey,
            Integer maxConcurrency,
            Integer dailyQuotaLimit,
            ComputeAccountStatus status,
            Boolean isDefault,
            String note,
            String sshHost,
            Integer sshPort,
            String sshUsername,
            String rawSshPassword,
            String agentCli,
            String secguardBin,
            String sshWorkDir
    ) {
        requireAdmin("COMPUTE_ACCOUNT_UPDATE_DENIED", "越权更新算力账号", "COMPUTE_ACCOUNT", id);
        ComputeAccount acc = computeAccountRepository.findById(id)
                .orElseThrow(() -> new ResourceNotFoundException("算力账号不存在。"));

        Map<String, Object> beforeState = new LinkedHashMap<>();
        beforeState.put("name", acc.getName());
        beforeState.put("account_tier", acc.getAccountTier().name());
        beforeState.put("status", acc.getStatus().name());
        beforeState.put("max_concurrency", acc.getMaxConcurrency());
        beforeState.put("daily_quota_limit", acc.getDailyQuotaLimit());
        beforeState.put("is_default", acc.isDefault());
        beforeState.put("ssh_host", acc.getSshHost());

        if (Boolean.TRUE.equals(isDefault)) {
            if (status == ComputeAccountStatus.DISABLED || (status == null && acc.getStatus() == ComputeAccountStatus.DISABLED)) {
                throw new DomainException("已停用的算力账号不能设为全局默认账号，请先恢复启用。");
            }
            computeAccountRepository.clearDefaultFlagForAll();
        }

        acc.updateConfiguration(
                name, accountTier, provider, modelName, apiBaseUrl,
                ownerName, teamName, rawApiKey, maxConcurrency, dailyQuotaLimit,
                status, isDefault, note, sshHost, sshPort, sshUsername, rawSshPassword,
                agentCli, secguardBin, sshWorkDir, secretCipher
        );
        ComputeAccount saved = computeAccountRepository.save(acc);

        List<RepoBranch> allRepos = repoBranchRepository.findAllOrderByCreatedDesc();
        int boundCount = (int) allRepos.stream()
                .filter(r -> saved.getId().equals(r.getComputeAccountId()))
                .count();
        if (saved.getStatus() != ComputeAccountStatus.ACTIVE && boundCount > 0) {
            alertNotificationPort.emit(new AlertNotificationPort.AlertEmitCommand(
                    AlertNotificationCategory.CREDENTIAL_ALERT,
                    AlertNotificationSeverity.MEDIUM,
                    "算力账号已变为 " + saved.getStatus().name() + "：" + saved.getName(),
                    "该账号当前直绑 " + boundCount + " 个仓库分支；扫描调度期间将自动按团队共享池或全局默认账号兜底",
                    "COMPUTE_ACCOUNT",
                    saved.getId(),
                    null,
                    null,
                    "compute-pool",
                    "compute-status:" + saved.getId() + ":" + saved.getStatus().name()
            ));
        }

        Map<String, Object> afterState = new LinkedHashMap<>();
        afterState.put("name", saved.getName());
        afterState.put("account_tier", saved.getAccountTier().name());
        afterState.put("status", saved.getStatus().name());
        afterState.put("max_concurrency", saved.getMaxConcurrency());
        afterState.put("daily_quota_limit", saved.getDailyQuotaLimit());
        afterState.put("is_default", saved.isDefault());
        afterState.put("ssh_host", saved.getSshHost());
        afterState.put("agent_cli", saved.getAgentCli());

        auditLogPort.record(AuditLogPort.AuditRecordCommand.success(
                "COMPUTE_ACCOUNT_UPDATE",
                "更新算力池账号配置",
                AuditModule.CREDENTIAL,
                "COMPUTE_ACCOUNT",
                saved.getId(),
                saved.getName(),
                "更新算力账号「" + saved.getName() + "」（状态：" + saved.getStatus().name() + "，并发：" + saved.getMaxConcurrency() + "，执行机：" + (saved.getSshHost().isBlank() ? "未绑定" : saved.getSshHost()) + "）",
                beforeState,
                afterState
        ));

        int activeSlots = scanTaskQueryPort.countRunningTasksByComputeAccount().getOrDefault(saved.getId(), 0);
        return ComputeAccountPublicDto.from(saved, activeSlots, boundCount);
    }

    @Transactional
    public Map<String, Object> probeSshConnectivity(String id) {
        if (!UserContextHolder.hasAnyRole(GovernanceRole.ADMIN, GovernanceRole.SECURITY_ENGINEER)) {
            auditLogPort.record(AuditLogPort.AuditRecordCommand.denied(
                    "COMPUTE_SSH_PROBE",
                    "探测 SSH 执行机连通性",
                    AuditModule.CREDENTIAL,
                    "COMPUTE_ACCOUNT",
                    id,
                    "SSH 执行机探活",
                    "仅平台管理员或安全工程师可探测算力执行机 SSH 连通性。",
                    Map.of("required_roles", List.of("ADMIN", "SECURITY_ENGINEER"))
            ));
            throw new ForbiddenException("仅平台管理员或安全工程师可探测算力执行机 SSH 连通性。");
        }
        ComputeAccount acc = computeAccountRepository.findById(id)
                .orElseThrow(() -> new ResourceNotFoundException("算力账号不存在。"));
        if (acc.getSshHost() == null || acc.getSshHost().isBlank()) {
            throw new DomainException("该算力账号未配置有效的 SSH 执行机地址 (ssh_host)。");
        }

        String sshPwd = (acc.getEncryptedSshPassword() != null && !acc.getEncryptedSshPassword().isBlank())
                ? secretCipher.decrypt(acc.getEncryptedSshPassword())
                : "";
        String apiKey = (acc.getEncryptedSecret() != null && !acc.getEncryptedSecret().isBlank())
                ? secretCipher.decrypt(acc.getEncryptedSecret())
                : "";

        SshContainerClient.ProbeResult probe = SshContainerClient.probeHost(
                new SshContainerClient.ComputeSshConfig(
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
                )
        );

        acc.recordSshProbe(probe.reachable(), probe.message(), Instant.now());
        ComputeAccount saved = computeAccountRepository.save(acc);

        auditLogPort.record(AuditLogPort.AuditRecordCommand.success(
                "COMPUTE_SSH_PROBE",
                "探测 SSH 执行机连通性",
                AuditModule.CREDENTIAL,
                "COMPUTE_ACCOUNT",
                saved.getId(),
                saved.getName(),
                probe.message(),
                null,
                Map.of(
                        "reachable", probe.reachable(),
                        "has_agent_cli", probe.capabilities().hasAgentCli(),
                        "has_secguard", probe.capabilities().hasSecguard()
                )
        ));

        return Map.of("probe", probe, "account", toPublicWithCounts(saved));
    }

    @Transactional
    public ComputeAccountPublicDto setDefaultAccount(String id) {
        requireAdmin("COMPUTE_SET_DEFAULT_DENIED", "越权切换默认算力账号", "COMPUTE_ACCOUNT", id);
        ComputeAccount target = computeAccountRepository.findById(id)
                .orElseThrow(() -> new ResourceNotFoundException("算力账号不存在。"));
        if (target.getStatus() == ComputeAccountStatus.DISABLED) {
            throw new DomainException("已停用的算力账号不能设为全局默认账号，请先启用。");
        }
        computeAccountRepository.clearDefaultFlagForAll();
        target.setDefaultFlag(true);
        ComputeAccount saved = computeAccountRepository.save(target);

        auditLogPort.record(AuditLogPort.AuditRecordCommand.success(
                "COMPUTE_SET_DEFAULT",
                "切换全局默认算力账号",
                AuditModule.CREDENTIAL,
                "COMPUTE_ACCOUNT",
                saved.getId(),
                saved.getName(),
                "将「" + saved.getName() + "」设为全局默认研发调试兜底账号",
                null,
                Map.of("is_default", true, "id", saved.getId())
        ));
        return toPublicWithCounts(saved);
    }

    @Transactional
    public ComputeAccountPublicDto resetQuota(String id) {
        requireAdmin("COMPUTE_QUOTA_RESET_DENIED", "越权重置算力配额", "COMPUTE_ACCOUNT", id);
        ComputeAccount target = computeAccountRepository.findById(id)
                .orElseThrow(() -> new ResourceNotFoundException("算力账号不存在。"));
        target.resetDailyQuota();
        ComputeAccount saved = computeAccountRepository.save(target);

        auditLogPort.record(AuditLogPort.AuditRecordCommand.success(
                "COMPUTE_QUOTA_RESET",
                "重置算力账号今日配额",
                AuditModule.CREDENTIAL,
                "COMPUTE_ACCOUNT",
                saved.getId(),
                saved.getName(),
                "清零「" + saved.getName() + "」今日调用计数并恢复 ACTIVE 状态",
                null,
                Map.of("used_today", saved.getUsedToday(), "status", saved.getStatus().name())
        ));
        return toPublicWithCounts(saved);
    }

    @Transactional
    public Map<String, Object> deleteAccount(String id) {
        requireAdmin("COMPUTE_ACCOUNT_DELETE_DENIED", "越权删除算力账号", "COMPUTE_ACCOUNT", id);
        ComputeAccount target = computeAccountRepository.findById(id)
                .orElseThrow(() -> new ResourceNotFoundException("算力账号不存在。"));
        if (target.isDefault()) {
            throw new DomainException("当前为全局默认兜底账号，请先将其他可用账号设为默认后再删除。");
        }
        int clearedCount = repoBranchRepository.clearComputeAccountReference(id);
        computeAccountRepository.deleteById(id);

        auditLogPort.record(AuditLogPort.AuditRecordCommand.success(
                "COMPUTE_ACCOUNT_DELETE",
                "删除算力池账号",
                AuditModule.CREDENTIAL,
                "COMPUTE_ACCOUNT",
                id,
                target.getName(),
                "删除算力账号「" + target.getName() + "」，已自动解绑 " + clearedCount + " 个关联仓库",
                Map.of("name", target.getName()),
                Map.of("cleared_repo_count", clearedCount)
        ));
        return Map.of("deleted", true, "cleared_repo_count", clearedCount);
    }

    @Transactional
    public BatchAssignResultDto batchAssign(
            String mode,
            String scope,
            String versionCode,
            List<String> repoBranchIds,
            String computeAccountId
    ) {
        requireAdmin("COMPUTE_BATCH_ASSIGN_DENIED", "越权批量分配算力策略", "COMPUTE_POOL_ASSIGNMENT", mode);
        if (mode == null || mode.isBlank()) {
            throw new DomainException("请提供有效的批量分配模式 (mode)。");
        }
        String effScope = (scope == null || scope.isBlank()) ? "ALL" : scope.trim().toUpperCase(Locale.ROOT);
        List<RepoBranch> allRepos = repoBranchRepository.findAllOrderByCreatedDesc();
        List<RepoBranch> targets;

        switch (effScope) {
            case "ALL" -> targets = allRepos;
            case "VERSION" -> {
                if (versionCode == null || versionCode.isBlank()) {
                    throw new DomainException("按版本批量分配时必须指定 version_code。");
                }
                String v = versionCode.trim();
                targets = allRepos.stream().filter(r -> v.equals(r.getVersionCode())).toList();
            }
            case "REPO_IDS" -> {
                Set<String> idSet = repoBranchIds == null ? Set.of() : new HashSet<>(repoBranchIds);
                targets = allRepos.stream().filter(r -> idSet.contains(r.getId())).toList();
            }
            default -> throw new DomainException("无效的分配范围 scope: " + effScope);
        }

        if (targets.isEmpty()) {
            throw new DomainException("当前筛选范围内没有可分配的仓库分支资产。");
        }

        List<ComputeAccount> allAccounts = computeAccountRepository.findAllOrderByCreatedDesc();
        List<ComputeAccount> activeAccounts = allAccounts.stream()
                .filter(a -> a.getStatus() == ComputeAccountStatus.ACTIVE)
                .toList();
        ComputeAccount defaultAcc = activeAccounts.stream()
                .filter(ComputeAccount::isDefault)
                .findFirst()
                .orElseGet(() -> activeAccounts.stream()
                        .filter(a -> a.getAccountTier() == ComputeAccountTier.DEV_DEFAULT)
                        .findFirst()
                        .orElse(null));
        List<ComputeAccount> dedicatedAccounts = activeAccounts.stream()
                .filter(a -> a.getAccountTier() == ComputeAccountTier.DEDICATED)
                .toList();

        switch (mode) {
            case "USE_GLOBAL_DEFAULT" -> {
                if (defaultAcc == null) {
                    throw new DomainException("当前没有可用的全局默认调试账号，请先启用或设置默认账号。");
                }
            }
            case "USE_TEAM_POOL" -> { /* clears binding to fall back to TEAM_POOL / GLOBAL_DEFAULT */ }
            case "AUTO_DEDICATED_1V1" -> {
                if (dedicatedAccounts.isEmpty()) {
                    throw new DomainException("算力池中没有处于 ACTIVE 状态的员工独立账号 (DEDICATED)。");
                }
            }
            case "BIND_SPECIFIC" -> {
                boolean valid = computeAccountId != null && activeAccounts.stream()
                        .anyMatch(a -> a.getId().equals(computeAccountId));
                if (!valid) {
                    throw new DomainException("指定的算力账号不存在或当前未处于可用 (ACTIVE) 状态。");
                }
            }
            default -> throw new DomainException("不支持的批量分配模式: " + mode);
        }

        Map<String, String> repoDedicatedMap = new HashMap<>();
        List<BatchAssignItemDto> assignments = new ArrayList<>();
        int rrIdx = 0;

        for (RepoBranch rb : targets) {
            switch (mode) {
                case "USE_GLOBAL_DEFAULT" -> rb.assignComputeAccount(defaultAcc.getId());
                case "USE_TEAM_POOL" -> rb.assignComputeAccount(null);
                case "BIND_SPECIFIC" -> rb.assignComputeAccount(computeAccountId);
                case "AUTO_DEDICATED_1V1" -> {
                    String chosenId = repoDedicatedMap.get(rb.getRepoName());
                    if (chosenId == null) {
                        String ownerShort = rb.getDevOwner() != null ? rb.getDevOwner().split("\\s+")[0] : "";
                        List<ComputeAccount> ownerMatches = dedicatedAccounts.stream()
                                .filter(a -> (!ownerShort.isEmpty() && a.getOwnerName().contains(ownerShort))
                                        || a.getName().contains(rb.getRepoName()))
                                .toList();
                        List<ComputeAccount> pool = ownerMatches.isEmpty() ? dedicatedAccounts : ownerMatches;
                        chosenId = pool.get(rrIdx % pool.size()).getId();
                        repoDedicatedMap.put(rb.getRepoName(), chosenId);
                        rrIdx++;
                    }
                    rb.assignComputeAccount(chosenId);
                }
            }

            ComputeResolutionResult resolved = resolveForRepo(rb, allAccounts, false);
            assignments.add(new BatchAssignItemDto(
                    rb.getId(),
                    rb.getRepoName(),
                    rb.getBranch(),
                    rb.getVersionCode(),
                    rb.getComputeAccountId(),
                    resolved.account() != null ? resolved.account().getName() : null,
                    resolved.resolveMode()
            ));
        }

        repoBranchRepository.saveAll(targets);

        String targetId = "VERSION".equals(effScope) ? versionCode : effScope;
        auditLogPort.record(AuditLogPort.AuditRecordCommand.success(
                "COMPUTE_BATCH_ASSIGN",
                "批量分配仓库算力策略",
                AuditModule.CREDENTIAL,
                "COMPUTE_POOL_ASSIGNMENT",
                targetId,
                mode + " (" + targets.size() + " 仓库)",
                "对范围 " + effScope + " 执行算力策略「" + mode + "」，共更新 " + targets.size() + " 个仓库分支映射",
                null,
                Map.of("mode", mode, "scope", effScope, "updated_count", targets.size())
        ));

        return new BatchAssignResultDto(
                mode,
                targets.size(),
                assignments.size() > 100 ? assignments.subList(0, 100) : assignments
        );
    }

    public ComputeResolutionResult resolveForRepo(
            RepoBranch rb,
            List<ComputeAccount> allAccounts,
            boolean emitAlertOnFallback
    ) {
        if (rb.getComputeAccountId() != null && !rb.getComputeAccountId().isBlank()) {
            ComputeAccount bound = allAccounts.stream()
                    .filter(a -> rb.getComputeAccountId().equals(a.getId()))
                    .findFirst()
                    .orElse(null);
            if (bound != null && bound.getStatus() == ComputeAccountStatus.ACTIVE) {
                return new ComputeResolutionResult(bound, ComputeResolveMode.REPO_BOUND);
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

        ComputeAccount teamMatch = allAccounts.stream()
                .filter(a -> a.getAccountTier() == ComputeAccountTier.TEAM_SHARED
                        && a.getStatus() == ComputeAccountStatus.ACTIVE
                        && a.matchesSubsystem(rb.getSubsystem()))
                .findFirst()
                .orElse(null);
        if (teamMatch != null) {
            return new ComputeResolutionResult(teamMatch, ComputeResolveMode.TEAM_POOL);
        }

        ComputeAccount defaultAcc = allAccounts.stream()
                .filter(a -> a.isDefault() && a.getStatus() == ComputeAccountStatus.ACTIVE)
                .findFirst()
                .orElseGet(() -> allAccounts.stream()
                        .filter(a -> a.getAccountTier() == ComputeAccountTier.DEV_DEFAULT
                                && a.getStatus() == ComputeAccountStatus.ACTIVE)
                        .findFirst()
                        .orElse(null));
        if (defaultAcc != null) {
            return new ComputeResolutionResult(defaultAcc, ComputeResolveMode.GLOBAL_DEFAULT);
        }

        return new ComputeResolutionResult(null, ComputeResolveMode.UNCONFIGURED);
    }

    private ComputeAccountPublicDto toPublicWithCounts(ComputeAccount acc) {
        int activeSlots = scanTaskQueryPort.countRunningTasksByComputeAccount().getOrDefault(acc.getId(), 0);
        int boundCount = (int) repoBranchRepository.findAllOrderByCreatedDesc().stream()
                .filter(r -> acc.getId().equals(r.getComputeAccountId()))
                .count();
        return ComputeAccountPublicDto.from(acc, activeSlots, boundCount);
    }

    private static ComputeAccountTier parseTier(String raw) {
        if (raw == null || raw.isBlank() || "ALL".equalsIgnoreCase(raw)) return null;
        return ComputeAccountTier.valueOf(raw.trim().toUpperCase(Locale.ROOT));
    }

    private static ComputeAccountStatus parseStatus(String raw) {
        if (raw == null || raw.isBlank() || "ALL".equalsIgnoreCase(raw)) return null;
        return ComputeAccountStatus.valueOf(raw.trim().toUpperCase(Locale.ROOT));
    }

    private static int tierRank(ComputeAccountTier tier) {
        return switch (tier) {
            case DEV_DEFAULT -> 0;
            case TEAM_SHARED -> 1;
            case DEDICATED -> 2;
        };
    }

    private void requireAdmin(String action, String label, String targetType, String targetId) {
        if (!UserContextHolder.hasAnyRole(GovernanceRole.ADMIN)) {
            auditLogPort.record(AuditLogPort.AuditRecordCommand.denied(
                    action,
                    label,
                    AuditModule.CREDENTIAL,
                    targetType,
                    targetId == null ? "unknown" : targetId,
                    "算力资源池配置",
                    "仅系统管理员 (ADMIN) 可维护 AI Agent 算力资源池",
                    Map.of("required_role", "ADMIN")
            ));
            throw new ForbiddenException("仅系统管理员 (ADMIN) 可维护 AI Agent 算力资源池。");
        }
    }
}
