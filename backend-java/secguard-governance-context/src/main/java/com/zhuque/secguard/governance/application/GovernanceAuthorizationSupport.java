package com.zhuque.secguard.governance.application;

import com.zhuque.secguard.shared.domain.ForbiddenException;
import com.zhuque.secguard.shared.kernel.AuditModule;
import com.zhuque.secguard.shared.port.AuditLogPort;
import com.zhuque.secguard.shared.port.RepoAssetQueryPort;
import com.zhuque.secguard.shared.security.AuthenticatedPrincipal;
import com.zhuque.secguard.shared.security.GovernanceRole;
import com.zhuque.secguard.shared.security.OwnerIdentityMatcher;
import com.zhuque.secguard.shared.security.UserContextHolder;
import org.springframework.context.annotation.Lazy;
import org.springframework.stereotype.Component;

import java.util.List;
import java.util.Map;
import java.util.Optional;

@Component
public class GovernanceAuthorizationSupport {

    private final RepoAssetQueryPort repoAssetQueryPort;
    private final AuditLogPort auditLogPort;

    public GovernanceAuthorizationSupport(
            @Lazy RepoAssetQueryPort repoAssetQueryPort,
            AuditLogPort auditLogPort
    ) {
        this.repoAssetQueryPort = repoAssetQueryPort;
        this.auditLogPort = auditLogPort;
    }

    public boolean hasGlobalExecutionRights() {
        return UserContextHolder.hasAnyRole(GovernanceRole.ADMIN, GovernanceRole.SECURITY_ENGINEER);
    }

    public void requireSystemAdmin(
            String action,
            String actionLabel,
            AuditModule module,
            String targetType,
            String targetId,
            String targetName,
            String reason
    ) {
        if (UserContextHolder.hasAnyRole(GovernanceRole.ADMIN)) {
            return;
        }
        auditLogPort.record(AuditLogPort.AuditRecordCommand.denied(
                action,
                actionLabel,
                module,
                targetType,
                targetId == null ? "system" : targetId,
                targetName == null ? "系统配置" : targetName,
                reason,
                Map.of("required_role", "ADMIN")
        ));
        throw new ForbiddenException(reason);
    }

    public void requireSkillOrSecurityAdmin(
            String action,
            String actionLabel,
            AuditModule module,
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
                module,
                targetType,
                targetId == null ? "global" : targetId,
                targetName == null ? "安全治理策略" : targetName,
                reason,
                Map.of("required_roles", List.of("ADMIN", "SECURITY_ENGINEER"))
        ));
        throw new ForbiddenException(reason);
    }

    public void requireRepoAccess(
            String repoBranchId,
            String action,
            String actionLabel,
            AuditModule module,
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
                    module,
                    targetType,
                    targetId == null ? rb.id() : targetId,
                    rb.repoName() + " (" + rb.branch() + ")",
                    "当前账号非管理员/安全工程师，且不是该仓库指定的研发/安全责任人，操作已被拒绝",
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
                module,
                targetType,
                targetId == null ? "unknown" : targetId,
                "安全治理操作",
                "当前账号仅具备只读查看权限，无权执行该修改操作",
                Map.of("required_roles", List.of("ADMIN", "SECURITY_ENGINEER", "REPO_OWNER"))
        ));
        throw new ForbiddenException("当前账号仅具备只读查看权限，无权执行该操作。");
    }
}
