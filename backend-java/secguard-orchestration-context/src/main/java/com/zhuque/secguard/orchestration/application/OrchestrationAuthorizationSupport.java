package com.zhuque.secguard.orchestration.application;

import com.zhuque.secguard.shared.domain.ForbiddenException;
import com.zhuque.secguard.shared.kernel.AuditModule;
import com.zhuque.secguard.shared.port.AuditLogPort;
import com.zhuque.secguard.shared.port.RepoAssetQueryPort;
import com.zhuque.secguard.shared.security.AuthenticatedPrincipal;
import com.zhuque.secguard.shared.security.GovernanceRole;
import com.zhuque.secguard.shared.security.OwnerIdentityMatcher;
import com.zhuque.secguard.shared.security.UserContextHolder;
import org.springframework.stereotype.Component;

import java.util.List;
import java.util.Map;
import java.util.Optional;

@Component
public class OrchestrationAuthorizationSupport {

    private final RepoAssetQueryPort repoAssetQueryPort;
    private final AuditLogPort auditLogPort;

    public OrchestrationAuthorizationSupport(
            RepoAssetQueryPort repoAssetQueryPort,
            AuditLogPort auditLogPort
    ) {
        this.repoAssetQueryPort = repoAssetQueryPort;
        this.auditLogPort = auditLogPort;
    }

    public boolean hasGlobalExecutionRights() {
        return UserContextHolder.hasAnyRole(GovernanceRole.ADMIN, GovernanceRole.SECURITY_ENGINEER);
    }

    public boolean hasLogViewRights() {
        return UserContextHolder.hasAnyRole(GovernanceRole.ADMIN, GovernanceRole.SECURITY_ENGINEER, GovernanceRole.AUDITOR);
    }

    public void requireTaskLogReadAccess(
            boolean isBatchParent,
            String repoBranchId,
            String taskId,
            String taskName
    ) {
        if (hasLogViewRights()) {
            return;
        }
        if (isBatchParent) {
            requireGlobalExecution(
                    "SCAN_TASK_LOGS_DENIED",
                    "越权查阅批次扫描日志",
                    "SCAN_TASK",
                    taskId,
                    taskName,
                    "仅系统管理员、安全工程师或安全审计员可查阅批次日志"
            );
            return;
        }
        requireRepoExecution(
                repoBranchId,
                "SCAN_TASK_LOGS_DENIED",
                "越权查阅任务实时日志",
                "SCAN_TASK",
                taskId
        );
    }

    public void requireGlobalExecution(
            String action,
            String actionLabel,
            String targetType,
            String targetId,
            String targetName,
            String reason
    ) {
        if (hasGlobalExecutionRights()) {
            return;
        }
        auditLogPort.record(AuditLogPort.AuditRecordCommand.denied(
                action,
                actionLabel,
                AuditModule.SCANNING,
                targetType,
                targetId == null ? "global" : targetId,
                targetName == null ? "全局扫描调度" : targetName,
                reason,
                Map.of("required_roles", List.of("ADMIN", "SECURITY_ENGINEER"))
        ));
        throw new ForbiddenException(reason);
    }

    public void requireRepoExecution(
            String repoBranchId,
            String action,
            String actionLabel,
            String targetType,
            String targetId
    ) {
        if (hasGlobalExecutionRights()) {
            return;
        }
        AuthenticatedPrincipal principal = UserContextHolder.get().orElse(null);
        Optional<RepoAssetQueryPort.RepoAssetSnapshot> rbOpt = (repoBranchId != null && !repoBranchId.isBlank())
                ? repoAssetQueryPort.findById(repoBranchId)
                : Optional.empty();
        if (rbOpt.isPresent()) {
            RepoAssetQueryPort.RepoAssetSnapshot rb = rbOpt.get();
            if (OwnerIdentityMatcher.canAccessRepoExecution(principal, rb.devOwner(), rb.securityOwner())) {
                return;
            }
            auditLogPort.record(AuditLogPort.AuditRecordCommand.denied(
                    action,
                    actionLabel,
                    AuditModule.SCANNING,
                    targetType,
                    targetId == null ? rb.id() : targetId,
                    rb.repoName() + " (" + rb.branch() + ")",
                    "当前账号非管理员/安全工程师，且不是该仓库指定的研发/安全责任人，无权执行操作",
                    Map.of(
                            "repo_branch_id", rb.id(),
                            "dev_owner", rb.devOwner(),
                            "security_owner", rb.securityOwner()
                    )
            ));
            throw new ForbiddenException("仅管理员、安全工程师或仓库「" + rb.repoName() + "」责任人可执行该操作。");
        }

        auditLogPort.record(AuditLogPort.AuditRecordCommand.denied(
                action,
                actionLabel,
                AuditModule.SCANNING,
                targetType,
                targetId == null ? "unknown" : targetId,
                "扫描任务调度",
                "当前账号仅具备只读查看权限，无权触发或控制扫描任务",
                Map.of("required_roles", List.of("ADMIN", "SECURITY_ENGINEER", "REPO_OWNER"))
        ));
        throw new ForbiddenException("当前账号仅具备只读查看权限，无权触发或操作扫描任务。");
    }
}
