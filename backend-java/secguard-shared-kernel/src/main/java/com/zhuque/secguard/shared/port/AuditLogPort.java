package com.zhuque.secguard.shared.port;

import com.zhuque.secguard.shared.kernel.AuditModule;
import com.zhuque.secguard.shared.kernel.AuditResult;
import com.zhuque.secguard.shared.security.UserContextHolder;

import java.util.Map;

public interface AuditLogPort {

    void record(AuditRecordCommand command);

    record AuditRecordCommand(
            String actor,
            String actorRole,
            String action,
            String actionLabel,
            AuditModule module,
            String targetType,
            String targetId,
            String targetName,
            AuditResult result,
            String clientIp,
            String requestPath,
            String summary,
            Map<String, Object> beforeState,
            Map<String, Object> afterState
    ) {
        public static AuditRecordCommand success(
                String action,
                String actionLabel,
                AuditModule module,
                String targetType,
                String targetId,
                String targetName,
                String summary,
                Map<String, Object> beforeState,
                Map<String, Object> afterState
        ) {
            return new AuditRecordCommand(
                    UserContextHolder.currentActorOrDefault("安全治理管理员"),
                    UserContextHolder.currentRoleLabel("ADMIN"),
                    action,
                    actionLabel,
                    module,
                    targetType,
                    targetId,
                    targetName,
                    AuditResult.SUCCESS,
                    UserContextHolder.currentClientIp(),
                    UserContextHolder.currentRequestPath(),
                    summary,
                    beforeState,
                    afterState
            );
        }

        public static AuditRecordCommand withActor(
                String actor,
                String actorRole,
                String action,
                String actionLabel,
                AuditModule module,
                String targetType,
                String targetId,
                String targetName,
                AuditResult result,
                String summary,
                Map<String, Object> beforeState,
                Map<String, Object> afterState
        ) {
            return new AuditRecordCommand(
                    actor,
                    actorRole,
                    action,
                    actionLabel,
                    module,
                    targetType,
                    targetId,
                    targetName,
                    result,
                    UserContextHolder.currentClientIp(),
                    UserContextHolder.currentRequestPath(),
                    summary,
                    beforeState,
                    afterState
            );
        }

        public static AuditRecordCommand denied(
                String action,
                String actionLabel,
                AuditModule module,
                String targetType,
                String targetId,
                String targetName,
                String summary,
                Map<String, Object> afterState
        ) {
            return new AuditRecordCommand(
                    UserContextHolder.currentActorOrDefault("anonymous"),
                    UserContextHolder.currentRoleLabel("VIEWER"),
                    action,
                    actionLabel,
                    module,
                    targetType,
                    targetId,
                    targetName,
                    AuditResult.DENIED,
                    UserContextHolder.currentClientIp(),
                    UserContextHolder.currentRequestPath(),
                    summary,
                    null,
                    afterState
            );
        }
    }
}
