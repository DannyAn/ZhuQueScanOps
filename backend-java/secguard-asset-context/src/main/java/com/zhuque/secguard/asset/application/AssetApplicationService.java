package com.zhuque.secguard.asset.application;

import com.zhuque.secguard.asset.domain.model.compute.ComputeAccount;
import com.zhuque.secguard.asset.domain.model.repo.RepoBranch;
import com.zhuque.secguard.asset.domain.model.token.GitToken;
import com.zhuque.secguard.asset.domain.repository.ComputeAccountRepository;
import com.zhuque.secguard.asset.domain.repository.GitTokenRepository;
import com.zhuque.secguard.asset.domain.repository.RepoBranchRepository;
import com.zhuque.secguard.shared.domain.BusinessConflictException;
import com.zhuque.secguard.shared.domain.DomainException;
import com.zhuque.secguard.shared.domain.ForbiddenException;
import com.zhuque.secguard.shared.domain.ResourceNotFoundException;
import com.zhuque.secguard.shared.kernel.AuditModule;
import com.zhuque.secguard.shared.kernel.ComputeAccountStatus;
import com.zhuque.secguard.shared.kernel.ComputeAccountTier;
import com.zhuque.secguard.shared.kernel.ComputeResolveMode;
import com.zhuque.secguard.shared.kernel.Severity;
import com.zhuque.secguard.shared.port.AuditLogPort;
import com.zhuque.secguard.shared.port.GovernanceQueryPort;
import com.zhuque.secguard.shared.port.ScanTaskQueryPort;
import com.zhuque.secguard.shared.security.AuthenticatedPrincipal;
import com.zhuque.secguard.shared.security.GovernanceRole;
import com.zhuque.secguard.shared.security.OwnerIdentityMatcher;
import com.zhuque.secguard.shared.security.SafeUrlValidator;
import com.zhuque.secguard.shared.security.SecretCipher;
import com.zhuque.secguard.shared.security.UserContextHolder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.yaml.snakeyaml.Yaml;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.TimeUnit;
import java.util.stream.Collectors;

@Service
public class AssetApplicationService {

    private final RepoBranchRepository repoBranchRepository;
    private final GitTokenRepository gitTokenRepository;
    private final ComputeAccountRepository computeAccountRepository;
    private final GovernanceQueryPort governanceQueryPort;
    private final ScanTaskQueryPort scanTaskQueryPort;
    private final AuditLogPort auditLogPort;
    private final SecretCipher secretCipher;

    public AssetApplicationService(
            RepoBranchRepository repoBranchRepository,
            GitTokenRepository gitTokenRepository,
            ComputeAccountRepository computeAccountRepository,
            GovernanceQueryPort governanceQueryPort,
            ScanTaskQueryPort scanTaskQueryPort,
            AuditLogPort auditLogPort,
            SecretCipher secretCipher
    ) {
        this.repoBranchRepository = repoBranchRepository;
        this.gitTokenRepository = gitTokenRepository;
        this.computeAccountRepository = computeAccountRepository;
        this.governanceQueryPort = governanceQueryPort;
        this.scanTaskQueryPort = scanTaskQueryPort;
        this.auditLogPort = auditLogPort;
        this.secretCipher = secretCipher;
    }

    public record RepoMatrixRowDto(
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
            com.zhuque.secguard.shared.kernel.ScanRunStatus lastScanStatus,
            boolean ciPushEnabled,
            String inheritedFromVersion,
            String inheritedFromRepoBranchId,
            Instant inheritedAt,
            Instant createdAt,
            int totalFindings,
            int openCount,
            int confirmedTpCount,
            int confirmedFpCount,
            int inheritedFpCount,
            int fixedCount,
            int dtsTicketCount,
            int criticalOpenCount,
            String activeTaskId,
            com.zhuque.secguard.shared.kernel.ScanTaskStatus activeTaskStatus
    ) {}

    public record ImportResultDto(int totalProcessed, int created, int updated, List<String> errors) {}

    public record GitProbeResultDto(
            String repoBranchId,
            String repoName,
            String branch,
            String gitUrl,
            boolean reachable,
            String remoteCommitSha,
            String recordedCommitSha,
            boolean changedVsRecorded,
            boolean baselineUpdated,
            boolean usedToken,
            String authMode,
            long latencyMs,
            String message
    ) {}

    @Transactional(readOnly = true)
    public List<RepoMatrixRowDto> queryMatrix(String versionCode, String search) {
        List<RepoBranch> branches = (versionCode != null && !versionCode.isBlank())
                ? repoBranchRepository.findByVersionCode(versionCode.trim())
                : repoBranchRepository.findAllOrderByCreatedDesc();

        if (search != null && !search.isBlank()) {
            String q = search.trim().toLowerCase(Locale.ROOT);
            branches = branches.stream()
                    .filter(r -> r.getRepoName().toLowerCase(Locale.ROOT).contains(q)
                            || r.getSubsystem().toLowerCase(Locale.ROOT).contains(q)
                            || r.getDevOwner().toLowerCase(Locale.ROOT).contains(q)
                            || r.getBranch().toLowerCase(Locale.ROOT).contains(q)
                            || r.getDtsProjectKey().toLowerCase(Locale.ROOT).contains(q))
                    .toList();
        }

        List<String> ids = branches.stream().map(RepoBranch::getId).toList();
        Map<String, String> tokenNames = gitTokenRepository.findAllOrderByCreatedDesc().stream()
                .collect(Collectors.toMap(GitToken::getId, GitToken::getName, (a, b) -> a));
        List<ComputeAccount> computeAccounts = computeAccountRepository.findAllOrderByCreatedDesc();
        Map<String, ComputeAccount> computeMap = computeAccounts.stream()
                .collect(Collectors.toMap(ComputeAccount::getId, a -> a, (a, b) -> a));
        Map<String, GovernanceQueryPort.RepoFindingMetrics> metricsByRepo =
                governanceQueryPort.aggregateFindingsByRepoBranch(ids);
        Map<String, ScanTaskQueryPort.ActiveTaskSummary> activeTasks =
                scanTaskQueryPort.findActiveTasksByRepoBranchIds(ids);

        return branches.stream().map(rb -> {
            GovernanceQueryPort.RepoFindingMetrics m =
                    metricsByRepo.getOrDefault(rb.getId(), GovernanceQueryPort.RepoFindingMetrics.empty());
            ScanTaskQueryPort.ActiveTaskSummary task = activeTasks.get(rb.getId());
            ComputeAccount boundAcc = rb.getComputeAccountId() != null ? computeMap.get(rb.getComputeAccountId()) : null;
            ComputeResolution resolved = resolveComputeForMatrix(rb, computeAccounts, boundAcc);
            return new RepoMatrixRowDto(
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
                    rb.getCreatedAt(),
                    m.totalFindings(),
                    m.openCount(),
                    m.confirmedTpCount(),
                    m.confirmedFpCount(),
                    m.inheritedFpCount(),
                    m.fixedCount(),
                    m.dtsTicketCount(),
                    m.criticalOpenCount(),
                    task != null ? task.taskId() : null,
                    task != null ? task.status() : null
            );
        }).toList();
    }

    @Transactional
    public RepoBranch createRepoBranch(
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
            boolean ciPushEnabled
    ) {
        requireAdmin("REPO_CREATE_DENIED", "越权新增代码仓库", "REPO_BRANCH", repoName);
        String effectiveBranch = (branch == null || branch.isBlank()) ? "main" : branch.trim();
        String effectiveVersion = (versionCode == null || versionCode.isBlank()) ? "V4.0.0-RC2" : versionCode.trim();
        String trimmedRepo = repoName == null ? "" : repoName.trim();

        repoBranchRepository.findByCoordinate(trimmedRepo, effectiveBranch, effectiveVersion)
                .ifPresent(existing -> {
                    throw new BusinessConflictException("该仓库分支与版本映射已存在。");
                });

        String defaultProjectKey = governanceQueryPort.getDtsSettingsView().defaultProjectKey();
        RepoBranch aggregate = RepoBranch.create(
                trimmedRepo,
                subsystem,
                gitUrl,
                effectiveBranch,
                effectiveVersion,
                devOwner,
                securityOwner,
                (dtsProjectKey == null || dtsProjectKey.isBlank()) ? defaultProjectKey : dtsProjectKey,
                dtsDefaultAssignee,
                tokenId,
                computeAccountId,
                autoDtsEnabled,
                autoDtsMinSeverity,
                scanCron,
                lastCommitSha,
                ciPushEnabled,
                Instant.now()
        );
        RepoBranch saved = repoBranchRepository.save(aggregate);
        auditLogPort.record(AuditLogPort.AuditRecordCommand.success(
                "REPO_CREATE",
                "新增代码仓库分支",
                AuditModule.ASSET,
                "REPO_BRANCH",
                saved.getId(),
                saved.getRepoName() + " (" + saved.getBranch() + ")",
                "在版本 " + saved.getVersionCode() + " 下新增仓库分支 " + saved.getRepoName() + ":" + saved.getBranch(),
                null,
                Map.of(
                        "version_code", saved.getVersionCode(),
                        "branch", saved.getBranch(),
                        "git_url", saved.getGitUrl()
                )
        ));
        return saved;
    }

    @Transactional
    public RepoBranch updateRepoBranch(
            String id,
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
        requireAdmin("REPO_UPDATE_DENIED", "越权更新仓库资产配置", "REPO_BRANCH", id);
        RepoBranch rb = repoBranchRepository.findById(id)
                .orElseThrow(() -> new ResourceNotFoundException("Repository branch not found."));
        Map<String, Object> beforeState = new LinkedHashMap<>();
        beforeState.put("dev_owner", rb.getDevOwner());
        beforeState.put("security_owner", rb.getSecurityOwner());
        beforeState.put("token_id", rb.getTokenId());
        beforeState.put("compute_account_id", rb.getComputeAccountId());
        beforeState.put("auto_dts_enabled", rb.isAutoDtsEnabled());

        rb.updateConfiguration(
                gitUrl, subsystem, devOwner, securityOwner, dtsProjectKey, dtsDefaultAssignee,
                tokenId, updateTokenId, computeAccountId, updateComputeAccountId,
                autoDtsEnabled, autoDtsMinSeverity, scanCron, ciPushEnabled
        );
        RepoBranch saved = repoBranchRepository.save(rb);

        Map<String, Object> afterState = new LinkedHashMap<>();
        afterState.put("dev_owner", saved.getDevOwner());
        afterState.put("security_owner", saved.getSecurityOwner());
        afterState.put("token_id", saved.getTokenId());
        afterState.put("compute_account_id", saved.getComputeAccountId());
        afterState.put("auto_dts_enabled", saved.isAutoDtsEnabled());

        auditLogPort.record(AuditLogPort.AuditRecordCommand.success(
                "REPO_UPDATE",
                "更新仓库资产配置",
                AuditModule.ASSET,
                "REPO_BRANCH",
                saved.getId(),
                saved.getRepoName() + " (" + saved.getBranch() + ")",
                "修改仓库 " + saved.getRepoName() + " (" + saved.getVersionCode() + ") 责任人/凭证或自动提单策略",
                beforeState,
                afterState
        ));
        return saved;
    }

    @Transactional
    public void deleteRepoBranch(String id) {
        requireAdmin("REPO_DELETE_DENIED", "越权删除仓库分支资产", "REPO_BRANCH", id);
        RepoBranch removed = repoBranchRepository.findById(id)
                .orElseThrow(() -> new ResourceNotFoundException("Repository branch not found."));
        repoBranchRepository.deleteById(id);
        auditLogPort.record(AuditLogPort.AuditRecordCommand.success(
                "REPO_DELETE",
                "移除仓库分支资产",
                AuditModule.ASSET,
                "REPO_BRANCH",
                removed.getId(),
                removed.getRepoName() + " (" + removed.getBranch() + ")",
                "删除版本 " + removed.getVersionCode() + " 下仓库分支 " + removed.getRepoName() + ":" + removed.getBranch(),
                Map.of(
                        "version_code", removed.getVersionCode(),
                        "branch", removed.getBranch(),
                        "git_url", removed.getGitUrl()
                ),
                null
        ));
    }

    @Transactional
    @SuppressWarnings("unchecked")
    public ImportResultDto batchImport(String format, String content) {
        requireAdmin("REPO_BATCH_IMPORT_DENIED", "越权批量导入仓库资产", "IMPORT_BATCH", "batch");
        if (content == null || content.isBlank()) {
            throw new DomainException("请提供 YAML 或 CSV 批量导入内容。");
        }
        List<Map<String, Object>> entries = parseImportPayload(format, content);
        String defaultTokenId = gitTokenRepository.findAllOrderByCreatedDesc().stream()
                .findFirst().map(GitToken::getId).orElse(null);
        String defaultProjectKey = governanceQueryPort.getDtsSettingsView().defaultProjectKey();

        int created = 0;
        int updated = 0;
        List<String> errors = new ArrayList<>();
        Instant now = Instant.now();

        for (int i = 0; i < entries.size(); i++) {
            Map<String, Object> row = entries.get(i);
            String repoName = str(row.get("repo_name"));
            String gitUrl = str(row.get("git_url"));
            String branch = strOrDefault(row.get("branch"), "main");
            String versionCode = strOrDefault(row.get("version_code"), "V4.0.0-RC2");

            if (repoName.isEmpty() || gitUrl.isEmpty()) {
                errors.add("第 " + (i + 1) + " 条缺少 repo_name 或 git_url");
                continue;
            }
            SafeUrlValidator.ValidationResult urlCheck = SafeUrlValidator.validateRepoUrl(gitUrl);
            if (!urlCheck.valid()) {
                errors.add(repoName + ": " + urlCheck.reason());
                continue;
            }

            Optional<RepoBranch> existingOpt = repoBranchRepository.findByCoordinate(repoName, branch, versionCode);
            if (existingOpt.isPresent()) {
                RepoBranch existing = existingOpt.get();
                existing.updateConfiguration(
                        gitUrl,
                        nullableStr(row.get("subsystem")),
                        nullableStr(row.get("dev_owner")),
                        nullableStr(row.get("security_owner")),
                        nullableStr(row.get("dts_project_key")),
                        nullableStr(row.get("dts_default_assignee")),
                        nullableStr(row.get("token_id")),
                        row.containsKey("token_id") && nullableStr(row.get("token_id")) != null,
                        nullableStr(row.get("compute_account_id")),
                        row.containsKey("compute_account_id"),
                        null,
                        null,
                        nullableStr(row.get("scan_cron")),
                        null
                );
                repoBranchRepository.save(existing);
                updated++;
            } else {
                String devOwner = strOrDefault(row.get("dev_owner"), "待指派");
                RepoBranch createdAggregate = RepoBranch.create(
                        repoName,
                        strOrDefault(row.get("subsystem"), "C/C++ 业务仓"),
                        gitUrl,
                        branch,
                        versionCode,
                        devOwner,
                        strOrDefault(row.get("security_owner"), "安全团队"),
                        strOrDefault(row.get("dts_project_key"), defaultProjectKey),
                        strOrDefault(row.get("dts_default_assignee"), devOwner),
                        strOrDefault(row.get("token_id"), defaultTokenId),
                        nullableStr(row.get("compute_account_id")),
                        Boolean.parseBoolean(str(row.get("auto_dts_enabled"))),
                        Severity.CRITICAL,
                        strOrDefault(row.get("scan_cron"), "0 2 * * *"),
                        null,
                        true,
                        now
                );
                repoBranchRepository.save(createdAggregate);
                created++;
            }
        }
        String fmt = (format == null || format.isBlank()) ? "YAML" : format.toUpperCase(Locale.ROOT);
        auditLogPort.record(AuditLogPort.AuditRecordCommand.success(
                "REPO_BATCH_IMPORT",
                "批量导入代码仓库",
                AuditModule.ASSET,
                "IMPORT_BATCH",
                "import-" + now.toEpochMilli(),
                fmt + " 批量导入",
                "通过 " + fmt + " 导入处理 " + entries.size() + " 条：新增 " + created + "，更新 " + updated + "，错误 " + errors.size(),
                null,
                Map.of(
                        "total_processed", entries.size(),
                        "created", created,
                        "updated", updated,
                        "error_count", errors.size()
                )
        ));
        return new ImportResultDto(entries.size(), created, updated, errors);
    }

    @Transactional
    public GitProbeResultDto probeGitConnection(String repoBranchId, boolean updateBaseline) {
        RepoBranch rb = repoBranchRepository.findById(repoBranchId)
                .orElseThrow(() -> new ResourceNotFoundException("仓库分支资产不存在。"));

        AuthenticatedPrincipal principal = UserContextHolder.get().orElse(null);
        if (!OwnerIdentityMatcher.canAccessRepoExecution(principal, rb.getDevOwner(), rb.getSecurityOwner())) {
            auditLogPort.record(AuditLogPort.AuditRecordCommand.denied(
                    "REPO_GIT_PROBE_DENIED",
                    "越权探测 Git 仓库连通性",
                    AuditModule.ASSET,
                    "REPO_BRANCH",
                    rb.getId(),
                    rb.getRepoName() + " (" + rb.getBranch() + ")",
                    "当前账号非管理员/安全工程师，且不是该仓库指定的研发/安全责任人",
                    Map.of("dev_owner", rb.getDevOwner(), "security_owner", rb.getSecurityOwner())
            ));
            throw new ForbiddenException("仅管理员、安全工程师或该仓库责任人可执行 Git 连通性探测。");
        }

        SafeUrlValidator.ValidationResult urlCheck = SafeUrlValidator.validateRepoUrl(rb.getGitUrl());
        if (!urlCheck.valid()) {
            return new GitProbeResultDto(
                    rb.getId(), rb.getRepoName(), rb.getBranch(), rb.getGitUrl(),
                    false, null, rb.getLastCommitSha(), false, false, false, "NONE", 0L,
                    urlCheck.reason()
            );
        }

        long startMs = System.currentTimeMillis();
        String basicAuthB64 = null;
        String authMode = "ANONYMOUS";
        boolean usedToken = false;

        if (rb.getTokenId() != null && !rb.getTokenId().isBlank()) {
            Optional<GitToken> tokOpt = gitTokenRepository.findById(rb.getTokenId());
            if (tokOpt.isPresent()) {
                GitToken tok = tokOpt.get();
                try {
                    String plain = tok.decryptForLease(secretCipher, Instant.now());
                    if (plain != null && !plain.isBlank()) {
                        String user = (tok.getUsername() == null || tok.getUsername().isBlank()) ? "x-access-token" : tok.getUsername().trim();
                        basicAuthB64 = Base64.getEncoder().encodeToString((user + ":" + plain).getBytes(StandardCharsets.UTF_8));
                        authMode = "TOKEN";
                        usedToken = true;
                        gitTokenRepository.save(tok);
                    }
                } catch (Exception ignored) {
                    // Proceed anonymously if cipher key mismatch
                }
            }
        }

        List<String> cmd = new ArrayList<>();
        cmd.add("git");
        if (basicAuthB64 != null && rb.getGitUrl().toLowerCase(Locale.ROOT).startsWith("http")) {
            cmd.add("-c");
            cmd.add("http.extraHeader=Authorization: Basic " + basicAuthB64);
        }
        cmd.add("ls-remote");
        cmd.add("--heads");
        cmd.add(rb.getGitUrl());
        cmd.add(rb.getBranch());

        String remoteSha = null;
        boolean reachable = false;
        String message;

        try {
            ProcessBuilder pb = new ProcessBuilder(cmd);
            pb.redirectErrorStream(true);
            pb.environment().put("GIT_TERMINAL_PROMPT", "0");
            Process proc = pb.start();
            boolean finished = proc.waitFor(8, TimeUnit.SECONDS);
            if (!finished) {
                proc.destroyForcibly();
                message = "git ls-remote 探测超时（8 秒），请检查网络或代理可达性。";
            } else {
                StringBuilder out = new StringBuilder();
                try (BufferedReader reader = new BufferedReader(new InputStreamReader(proc.getInputStream(), StandardCharsets.UTF_8))) {
                    String line;
                    while ((line = reader.readLine()) != null) {
                        out.append(line).append('\n');
                    }
                }
                String rawOut = out.toString().trim();
                if (basicAuthB64 != null) {
                    rawOut = rawOut.replace(basicAuthB64, "***");
                }
                if (proc.exitValue() == 0) {
                    String firstLine = rawOut.isEmpty() ? "" : rawOut.split("\\R")[0].trim();
                    if (!firstLine.isEmpty()) {
                        String candidate = firstLine.split("\\s+")[0];
                        if (candidate.matches("^[0-9a-fA-F]{40}$")) {
                            remoteSha = candidate;
                            reachable = true;
                            message = "Git 远端连通成功，已获取分支 " + rb.getBranch() + " 最新 HEAD (" + candidate.substring(0, 8) + ")";
                        } else {
                            message = "远端已响应但未解析到合法 40 位 Commit SHA。";
                        }
                    } else {
                        message = "仓库连通正常，但未找到分支 refs/heads/" + rb.getBranch() + "，请核对分支名。";
                    }
                } else {
                    String firstErr = rawOut.isEmpty() ? ("exit=" + proc.exitValue()) : rawOut.split("\\R")[0];
                    message = "Git 远端探测失败：" + (firstErr.length() > 160 ? firstErr.substring(0, 160) : firstErr);
                }
            }
        } catch (Exception ex) {
            String err = ex.getMessage() == null ? "无法启动 git 进程" : ex.getMessage();
            if (basicAuthB64 != null) {
                err = err.replace(basicAuthB64, "***");
            }
            message = "Git 远端探测失败：" + err;
        }

        String recordedBefore = rb.getLastCommitSha();
        long latencyMs = Math.max(1L, System.currentTimeMillis() - startMs);
        boolean changed = reachable && remoteSha != null && !remoteSha.equals(recordedBefore);
        boolean baselineUpdated = false;
        if (updateBaseline && reachable && remoteSha != null && changed) {
            rb.updateCommitBaseline(remoteSha);
            repoBranchRepository.save(rb);
            baselineUpdated = true;
        }

        auditLogPort.record(AuditLogPort.AuditRecordCommand.success(
                "REPO_GIT_PROBE",
                "探测 Git 远端连通性",
                AuditModule.ASSET,
                "REPO_BRANCH",
                rb.getId(),
                rb.getRepoName() + " (" + rb.getBranch() + ")",
                reachable
                        ? "Git 连通成功（远端 HEAD " + (remoteSha != null ? remoteSha.substring(0, 8) : "-")
                          + (baselineUpdated ? "，已同步基线 SHA" : "") + "）"
                        : "Git 远端探测不可达：" + message,
                null,
                Map.of(
                        "reachable", reachable,
                        "used_token", usedToken,
                        "baseline_updated", baselineUpdated,
                        "latency_ms", latencyMs
                )
        ));

        return new GitProbeResultDto(
                rb.getId(),
                rb.getRepoName(),
                rb.getBranch(),
                rb.getGitUrl(),
                reachable,
                remoteSha,
                recordedBefore,
                changed,
                baselineUpdated,
                usedToken,
                authMode,
                latencyMs,
                message
        );
    }

    private void requireAdmin(String action, String label, String targetType, String targetId) {
        if (!UserContextHolder.hasAnyRole(GovernanceRole.ADMIN)) {
            auditLogPort.record(AuditLogPort.AuditRecordCommand.denied(
                    action,
                    label,
                    AuditModule.ASSET,
                    targetType,
                    targetId == null ? "unknown" : targetId,
                    "代码资产配置",
                    "仅系统管理员 (ADMIN) 可维护代码仓库资产",
                    Map.of("required_role", "ADMIN")
            ));
            throw new ForbiddenException("仅系统管理员 (ADMIN) 可维护代码仓库资产。");
        }
    }

    @SuppressWarnings("unchecked")
    private List<Map<String, Object>> parseImportPayload(String format, String content) {
        if ("csv".equalsIgnoreCase(format)) {
            List<String> lines = Arrays.stream(content.split("\\r?\\n"))
                    .map(String::trim)
                    .filter(l -> !l.isEmpty() && !l.startsWith("#"))
                    .toList();
            if (lines.size() < 2) {
                throw new DomainException("CSV 至少需要表头和一行数据。");
            }
            String[] headers = Arrays.stream(lines.get(0).split(",")).map(String::trim).toArray(String[]::new);
            List<Map<String, Object>> list = new ArrayList<>();
            for (int i = 1; i < lines.size(); i++) {
                String[] cols = lines.get(i).split(",", -1);
                Map<String, Object> row = new LinkedHashMap<>();
                for (int c = 0; c < headers.length; c++) {
                    row.put(headers[c], c < cols.length ? cols[c].trim() : "");
                }
                list.add(row);
            }
            return list;
        }

        Object parsed = new Yaml().load(content);
        if (parsed instanceof List<?> list) {
            return list.stream().filter(Map.class::isInstance).map(m -> (Map<String, Object>) m).toList();
        }
        if (parsed instanceof Map<?, ?> map && map.get("repositories") instanceof List<?> repos) {
            return repos.stream().filter(Map.class::isInstance).map(m -> (Map<String, Object>) m).toList();
        }
        throw new DomainException("YAML 顶层必须为数组或包含 repositories 列表的对象。");
    }

    private record ComputeResolution(ComputeAccount account, ComputeResolveMode mode) {}

    private ComputeResolution resolveComputeForMatrix(
            RepoBranch rb,
            List<ComputeAccount> allAccounts,
            ComputeAccount boundAcc
    ) {
        if (boundAcc != null && boundAcc.getStatus() == ComputeAccountStatus.ACTIVE) {
            return new ComputeResolution(boundAcc, ComputeResolveMode.REPO_BOUND);
        }
        ComputeAccount teamMatch = allAccounts.stream()
                .filter(a -> a.getAccountTier() == ComputeAccountTier.TEAM_SHARED
                        && a.getStatus() == ComputeAccountStatus.ACTIVE
                        && a.matchesSubsystem(rb.getSubsystem()))
                .findFirst()
                .orElse(null);
        if (teamMatch != null) {
            return new ComputeResolution(teamMatch, ComputeResolveMode.TEAM_POOL);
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
            return new ComputeResolution(defaultAcc, ComputeResolveMode.GLOBAL_DEFAULT);
        }
        return new ComputeResolution(null, ComputeResolveMode.UNCONFIGURED);
    }

    private static String str(Object o) {
        return o == null ? "" : String.valueOf(o).trim();
    }

    private static String nullableStr(Object o) {
        String s = str(o);
        return s.isEmpty() ? null : s;
    }

    private static String strOrDefault(Object o, String def) {
        String s = str(o);
        return s.isEmpty() ? def : s;
    }
}
