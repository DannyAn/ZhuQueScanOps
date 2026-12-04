package com.zhuque.secguard.asset.application;

import com.zhuque.secguard.asset.domain.model.inheritance.VersionInheritanceRecord;
import com.zhuque.secguard.asset.domain.model.repo.RepoBranch;
import com.zhuque.secguard.asset.domain.repository.RepoBranchRepository;
import com.zhuque.secguard.asset.domain.repository.VersionInheritanceRepository;
import com.zhuque.secguard.shared.domain.DomainException;
import com.zhuque.secguard.shared.domain.ForbiddenException;
import com.zhuque.secguard.shared.kernel.AuditModule;
import com.zhuque.secguard.shared.port.AuditLogPort;
import com.zhuque.secguard.shared.security.GovernanceRole;
import com.zhuque.secguard.shared.security.SafeUrlValidator;
import com.zhuque.secguard.shared.security.UserContextHolder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.*;

@Service
public class VersionInheritanceApplicationService {

    private final RepoBranchRepository repoBranchRepository;
    private final VersionInheritanceRepository inheritanceRepository;
    private final AuditLogPort auditLogPort;

    public VersionInheritanceApplicationService(
            RepoBranchRepository repoBranchRepository,
            VersionInheritanceRepository inheritanceRepository,
            AuditLogPort auditLogPort
    ) {
        this.repoBranchRepository = repoBranchRepository;
        this.inheritanceRepository = inheritanceRepository;
        this.auditLogPort = auditLogPort;
    }

    public record InheritItemCommand(
            String sourceRepoBranchId,
            String targetBranch,
            String subsystem,
            String devOwner,
            String securityOwner,
            String dtsProjectKey,
            String dtsDefaultAssignee,
            String computeAccountId,
            String scanCron
    ) {}

    public record PrecheckItemResult(
            String sourceRepoBranchId,
            String repoName,
            String gitUrl,
            String sourceBranch,
            String targetBranch,
            boolean valid,
            List<String> issues
    ) {}

    public record PrecheckResult(
            boolean ready,
            String sourceVersion,
            String targetVersion,
            boolean targetVersionExists,
            int totalCount,
            int validCount,
            int errorCount,
            List<String> globalErrors,
            List<PrecheckItemResult> items
    ) {}

    @Transactional(readOnly = true)
    public List<VersionInheritanceRecord> listLogs() {
        return inheritanceRepository.findAllOrderByCreatedDesc();
    }

    @Transactional(readOnly = true)
    public PrecheckResult precheck(String sourceVersion, String targetVersion, List<InheritItemCommand> items) {
        String src = sourceVersion == null ? "" : sourceVersion.trim();
        String tgt = targetVersion == null ? "" : targetVersion.trim();
        List<String> globalErrors = new ArrayList<>();

        if (src.isEmpty()) globalErrors.add("请选择来源版本。");
        if (tgt.isEmpty()) globalErrors.add("请输入目标版本名称。");
        if (!src.isEmpty() && src.equals(tgt)) globalErrors.add("目标版本不能与来源版本相同。");

        boolean targetExists = !tgt.isEmpty() && repoBranchRepository.existsByVersionCode(tgt);
        if (targetExists) {
            globalErrors.add("目标版本 " + tgt + " 已存在资产记录，为避免污染版本基线，请更换版本号。");
        }
        if (items == null || items.isEmpty()) {
            globalErrors.add("待继承仓库列表不能为空。");
        }

        List<PrecheckItemResult> checked = new ArrayList<>();
        Set<String> seenTargets = new HashSet<>();

        if (items != null) {
            for (InheritItemCommand item : items) {
                List<String> issues = new ArrayList<>();
                Optional<RepoBranch> srcOpt = item.sourceRepoBranchId() != null
                        ? repoBranchRepository.findById(item.sourceRepoBranchId())
                        : Optional.empty();
                if (srcOpt.isEmpty()) {
                    issues.add("来源仓库资产不存在。");
                    checked.add(new PrecheckItemResult(
                            item.sourceRepoBranchId(), "未知仓库", "", "",
                            item.targetBranch() == null ? "" : item.targetBranch().trim(), false, issues
                    ));
                    continue;
                }

                RepoBranch rb = srcOpt.get();
                String targetBranch = item.targetBranch() == null ? "" : item.targetBranch().trim();
                if (targetBranch.isEmpty()) {
                    issues.add("目标分支不能为空。");
                }
                SafeUrlValidator.ValidationResult urlCheck = SafeUrlValidator.validateRepoUrl(rb.getGitUrl());
                if (!urlCheck.valid()) {
                    issues.add("仓库地址无效: " + urlCheck.reason());
                }
                String dedupKey = rb.getRepoName() + "::" + targetBranch;
                if (!targetBranch.isEmpty() && !seenTargets.add(dedupKey)) {
                    issues.add("当前继承清单中存在重复的仓库与目标分支组合。");
                }
                if (!tgt.isEmpty() && !targetBranch.isEmpty()
                        && repoBranchRepository.findByCoordinate(rb.getRepoName(), targetBranch, tgt).isPresent()) {
                    issues.add("目标版本中已存在相同的仓库与分支资产。");
                }

                checked.add(new PrecheckItemResult(
                        rb.getId(), rb.getRepoName(), rb.getGitUrl(), rb.getBranch(),
                        targetBranch, issues.isEmpty(), issues
                ));
            }
        }

        int validCount = (int) checked.stream().filter(PrecheckItemResult::valid).count();
        int errorCount = checked.size() - validCount;
        boolean ready = globalErrors.isEmpty() && errorCount == 0 && !checked.isEmpty();

        return new PrecheckResult(
                ready, src, tgt, targetExists, checked.size(), validCount, errorCount, globalErrors, checked
        );
    }

    @Transactional
    public VersionInheritanceRecord executeInheritance(
            String sourceVersion,
            String targetVersion,
            String createdBy,
            List<InheritItemCommand> items
    ) {
        if (!UserContextHolder.hasAnyRole(GovernanceRole.ADMIN)) {
            auditLogPort.record(AuditLogPort.AuditRecordCommand.denied(
                    "VERSION_INHERIT_DENIED",
                    "越权执行版本资产继承",
                    AuditModule.ASSET,
                    "VERSION_INHERITANCE",
                    targetVersion == null ? "unknown" : targetVersion,
                    sourceVersion + " -> " + targetVersion,
                    "仅系统管理员 (ADMIN) 可执行跨版本资产继承创建操作",
                    Map.of("required_role", "ADMIN")
            ));
            throw new ForbiddenException("仅系统管理员 (ADMIN) 可执行版本资产继承。");
        }
        PrecheckResult check = precheck(sourceVersion, targetVersion, items);
        if (!check.globalErrors().isEmpty()) {
            throw new DomainException(String.join(" ", check.globalErrors()));
        }

        Instant now = Instant.now();
        List<VersionInheritanceRecord.ResultItem> resultItems = new ArrayList<>();

        for (int i = 0; i < items.size(); i++) {
            InheritItemCommand cmd = items.get(i);
            PrecheckItemResult pre = check.items().get(i);
            if (!pre.valid()) {
                resultItems.add(new VersionInheritanceRecord.ResultItem(
                        pre.repoName(), pre.gitUrl(), pre.sourceBranch(), pre.targetBranch(),
                        pre.sourceRepoBranchId(), null, "FAILED", String.join("; ", pre.issues())
                ));
                continue;
            }

            RepoBranch sourceRb = repoBranchRepository.findById(cmd.sourceRepoBranchId()).orElseThrow();
            RepoBranch newRb = sourceRb.inheritTo(
                    check.targetVersion(),
                    cmd.targetBranch(),
                    cmd.subsystem(),
                    cmd.devOwner(),
                    cmd.securityOwner(),
                    cmd.dtsProjectKey(),
                    cmd.dtsDefaultAssignee(),
                    cmd.scanCron(),
                    now
            );
            if (cmd.computeAccountId() != null) {
                newRb.assignComputeAccount(cmd.computeAccountId());
            }
            repoBranchRepository.save(newRb);

            resultItems.add(new VersionInheritanceRecord.ResultItem(
                    newRb.getRepoName(), newRb.getGitUrl(), sourceRb.getBranch(), newRb.getBranch(),
                    sourceRb.getId(), newRb.getId(), "CREATED", null
            ));
        }

        String effActor = (createdBy != null && !createdBy.isBlank())
                ? createdBy.trim()
                : UserContextHolder.currentActorOrDefault("安全治理管理员");
        VersionInheritanceRecord record = VersionInheritanceRecord.create(
                check.sourceVersion(), check.targetVersion(), effActor, resultItems, now
        );
        VersionInheritanceRecord saved = inheritanceRepository.save(record);
        auditLogPort.record(AuditLogPort.AuditRecordCommand.withActor(
                effActor,
                UserContextHolder.currentRoleLabel("ADMIN"),
                "VERSION_INHERIT",
                "执行版本资产继承",
                AuditModule.ASSET,
                "VERSION_INHERITANCE",
                saved.getId(),
                saved.getSourceVersion() + " -> " + saved.getTargetVersion(),
                com.zhuque.secguard.shared.kernel.AuditResult.SUCCESS,
                "从版本 " + saved.getSourceVersion() + " 向 " + saved.getTargetVersion() + " 继承 " + saved.getCreatedCount() + " 个仓库分支（失败 " + saved.getFailedCount() + " 个）",
                Map.of("source_version", saved.getSourceVersion()),
                Map.of(
                        "target_version", saved.getTargetVersion(),
                        "created_count", saved.getCreatedCount(),
                        "failed_count", saved.getFailedCount()
                )
        ));
        return saved;
    }
}
