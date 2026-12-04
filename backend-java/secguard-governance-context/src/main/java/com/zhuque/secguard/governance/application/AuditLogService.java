package com.zhuque.secguard.governance.application;

import com.zhuque.secguard.governance.domain.model.audit.AuditLogEntry;
import com.zhuque.secguard.governance.domain.repository.AuditLogRepository;
import com.zhuque.secguard.shared.domain.ForbiddenException;
import com.zhuque.secguard.shared.kernel.AuditModule;
import com.zhuque.secguard.shared.kernel.AuditResult;
import com.zhuque.secguard.shared.port.AuditLogPort;
import com.zhuque.secguard.shared.security.GovernanceRole;
import com.zhuque.secguard.shared.security.UserContextHolder;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;

@Service
public class AuditLogService implements AuditLogPort {

    private final AuditLogRepository repository;
    private final boolean ssoEnabled;

    public AuditLogService(
            AuditLogRepository repository,
            @Value("${secguard.sso.enabled:false}") boolean ssoEnabled
    ) {
        this.repository = repository;
        this.ssoEnabled = ssoEnabled;
    }

    public record AuditQueryResponse(
            long total,
            int page,
            int pageSize,
            List<AuditLogEntry> logs,
            AuditLogRepository.AuditStats stats
    ) {}

    @Override
    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void record(AuditRecordCommand command) {
        AuditLogEntry entry = AuditLogEntry.createNew(
                command.actor(),
                command.actorRole(),
                command.action(),
                command.actionLabel(),
                command.module(),
                command.targetType(),
                command.targetId(),
                command.targetName(),
                command.result(),
                command.clientIp(),
                command.requestPath(),
                command.summary(),
                command.beforeState(),
                command.afterState()
        );
        repository.append(entry);
    }

    @Transactional(readOnly = true)
    public AuditQueryResponse query(
            String moduleRaw,
            String resultRaw,
            String action,
            String actor,
            String search,
            Integer page,
            Integer pageSize
    ) {
        if (!UserContextHolder.hasAnyRole(GovernanceRole.ADMIN, GovernanceRole.AUDITOR)) {
            recordDeniedAuditRead();
            throw new ForbiddenException("仅安全审计员 (AUDITOR) 或系统管理员 (ADMIN) 可查阅操作审计日志。");
        }

        AuditModule module = parseEnum(moduleRaw, AuditModule.class);
        AuditResult result = parseEnum(resultRaw, AuditResult.class);
        int p = page == null ? 1 : Math.max(page, 1);
        int ps = pageSize == null ? 20 : Math.min(Math.max(pageSize, 5), 100);

        AuditLogRepository.PagedAuditResult paged = repository.search(module, result, action, actor, search, p, ps);
        Instant todayStartUtc = LocalDate.now(ZoneOffset.UTC).atStartOfDay().toInstant(ZoneOffset.UTC);
        AuditLogRepository.AuditStats stats = repository.computeStats(todayStartUtc);

        return new AuditQueryResponse(paged.total(), paged.page(), paged.pageSize(), paged.logs(), stats);
    }

    private void recordDeniedAuditRead() {
        record(AuditRecordCommand.withActor(
                UserContextHolder.currentActorOrDefault("anonymous"),
                UserContextHolder.currentRoleLabel("UNKNOWN"),
                "AUDIT_LOG_READ_DENIED",
                "越权访问操作审计日志",
                AuditModule.AUTH,
                "AUDIT_LOG",
                "all",
                "操作审计日志",
                AuditResult.DENIED,
                "非 AUDITOR / ADMIN 角色尝试访问只读审计日志接口已被拦截",
                null,
                Map.of("required_roles", List.of("ADMIN", "AUDITOR"))
        ));
    }

    private <E extends Enum<E>> E parseEnum(String raw, Class<E> enumType) {
        if (raw == null || raw.isBlank() || "ALL".equalsIgnoreCase(raw) || "all".equalsIgnoreCase(raw)) {
            return null;
        }
        return Enum.valueOf(enumType, raw.trim().toUpperCase());
    }
}
