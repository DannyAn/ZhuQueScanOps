package com.zhuque.secguard.governance.domain.model.audit;

import com.zhuque.secguard.shared.domain.IdGenerator;
import com.zhuque.secguard.shared.kernel.AuditModule;
import com.zhuque.secguard.shared.kernel.AuditResult;

import java.time.Instant;
import java.util.Map;

/**
 * Immutable append-only audit log domain record.
 */
public record AuditLogEntry(
        String id,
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
        Map<String, Object> afterState,
        Instant createdAt
) {
    public static AuditLogEntry createNew(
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
        return new AuditLogEntry(
                IdGenerator.nextId("aud"),
                (actor == null || actor.isBlank()) ? "安全治理管理员" : actor.trim(),
                (actorRole == null || actorRole.isBlank()) ? "ADMIN" : actorRole.trim(),
                action,
                actionLabel,
                module == null ? AuditModule.SYSTEM : module,
                targetType == null ? "" : targetType,
                targetId == null ? "" : targetId,
                targetName == null ? "" : targetName,
                result == null ? AuditResult.SUCCESS : result,
                (clientIp == null || clientIp.isBlank()) ? "127.0.0.1" : clientIp.trim(),
                requestPath == null ? "" : requestPath.trim(),
                summary == null ? "" : summary,
                beforeState,
                afterState,
                Instant.now()
        );
    }
}
