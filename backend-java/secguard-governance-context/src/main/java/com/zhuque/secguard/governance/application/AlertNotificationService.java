package com.zhuque.secguard.governance.application;

import com.zhuque.secguard.governance.domain.model.alert.AlertNotification;
import com.zhuque.secguard.governance.domain.repository.AlertNotificationRepository;
import com.zhuque.secguard.shared.domain.ResourceNotFoundException;
import com.zhuque.secguard.shared.kernel.AlertNotificationCategory;
import com.zhuque.secguard.shared.kernel.AlertNotificationSeverity;
import com.zhuque.secguard.shared.kernel.AlertNotificationStatus;
import com.zhuque.secguard.shared.kernel.AuditModule;
import com.zhuque.secguard.shared.port.AlertNotificationPort;
import com.zhuque.secguard.shared.port.AuditLogPort;
import com.zhuque.secguard.shared.security.UserContextHolder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;
import java.util.Map;

@Service
public class AlertNotificationService implements AlertNotificationPort {

    private final AlertNotificationRepository repository;
    private final AuditLogPort auditLogPort;
    private final GovernanceAuthorizationSupport authSupport;

    public AlertNotificationService(
            AlertNotificationRepository repository,
            AuditLogPort auditLogPort,
            GovernanceAuthorizationSupport authSupport
    ) {
        this.repository = repository;
        this.auditLogPort = auditLogPort;
        this.authSupport = authSupport;
    }

    public record NotificationListResponse(
            long unreadCount,
            int total,
            List<AlertNotification> notifications
    ) {}

    @Override
    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void emit(AlertEmitCommand command) {
        if (command.dedupKey() != null && !command.dedupKey().isBlank()) {
            AlertNotification existing = repository.findUnreadByDedupKey(command.dedupKey()).orElse(null);
            if (existing != null) {
                existing.refreshUnreadContent(command.title(), command.message(), command.sourceId());
                repository.save(existing);
                return;
            }
        }
        AlertNotification created = AlertNotification.createNew(
                command.category(),
                command.severity(),
                command.title(),
                command.message(),
                command.sourceType(),
                command.sourceId(),
                command.versionCode(),
                command.repoBranchId(),
                command.targetRoute(),
                command.dedupKey()
        );
        repository.save(created);
    }

    @Transactional(readOnly = true)
    public NotificationListResponse list(
            String statusRaw,
            String severityRaw,
            String categoryRaw,
            String versionCode,
            Integer limit
    ) {
        AlertNotificationStatus status = parseEnum(statusRaw, AlertNotificationStatus.class);
        AlertNotificationSeverity severity = parseEnum(severityRaw, AlertNotificationSeverity.class);
        AlertNotificationCategory category = parseEnum(categoryRaw, AlertNotificationCategory.class);
        int safeLimit = (limit == null || limit <= 0) ? 50 : Math.min(limit, 200);

        List<AlertNotification> items = repository.findByFilters(status, severity, category, versionCode, safeLimit);
        long unreadCount = repository.countUnread();
        return new NotificationListResponse(unreadCount, items.size(), items);
    }

    @Transactional
    public AlertNotification markRead(String id) {
        AlertNotification item = repository.findById(id)
                .orElseThrow(() -> new ResourceNotFoundException("告警通知不存在: " + id));
        if (item.getRepoBranchId() != null && !item.getRepoBranchId().isBlank()) {
            authSupport.requireRepoAccess(
                    item.getRepoBranchId(), "ALERT_READ_DENIED", "越权标记告警已读", AuditModule.SYSTEM, "ALERT_NOTIFICATION", id
            );
        } else {
            authSupport.requireSkillOrSecurityAdmin(
                    "ALERT_READ_DENIED", "越权标记系统告警已读", AuditModule.SYSTEM, "ALERT_NOTIFICATION", id, item.getTitle(),
                    "仅系统管理员或安全工程师可操作全局告警状态"
            );
        }
        if (item.markRead()) {
            return repository.save(item);
        }
        return item;
    }

    @Transactional
    public AlertNotification acknowledge(String id, String explicitActor) {
        AlertNotification item = repository.findById(id)
                .orElseThrow(() -> new ResourceNotFoundException("告警通知不存在: " + id));
        if (item.getRepoBranchId() != null && !item.getRepoBranchId().isBlank()) {
            authSupport.requireRepoAccess(
                    item.getRepoBranchId(), "ALERT_ACK_DENIED", "越权确认仓库告警", AuditModule.SYSTEM, "ALERT_NOTIFICATION", id
            );
        } else {
            authSupport.requireSkillOrSecurityAdmin(
                    "ALERT_ACK_DENIED", "越权确认系统告警", AuditModule.SYSTEM, "ALERT_NOTIFICATION", id, item.getTitle(),
                    "仅系统管理员或安全工程师可确认全局系统告警"
            );
        }
        String beforeStatus = item.getStatus().name();
        String actor = (explicitActor != null && !explicitActor.isBlank())
                ? explicitActor.trim()
                : UserContextHolder.currentActorOrDefault("安全治理管理员");
        item.acknowledge(actor);
        AlertNotification saved = repository.save(item);

        auditLogPort.record(AuditLogPort.AuditRecordCommand.success(
                "ALERT_ACKNOWLEDGE",
                "确认系统告警通知",
                AuditModule.SYSTEM,
                "ALERT_NOTIFICATION",
                saved.getId(),
                saved.getTitle(),
                "确认告警通知：" + saved.getTitle(),
                Map.of("status", beforeStatus),
                Map.of("status", saved.getStatus().name(), "acknowledged_by", saved.getAcknowledgedBy())
        ));
        return saved;
    }

    @Transactional
    public int markAllRead() {
        authSupport.requireSkillOrSecurityAdmin(
                "ALERT_READ_ALL_DENIED", "越权批量已读系统告警", AuditModule.SYSTEM, "ALERT_NOTIFICATION", "all", "全部告警通知",
                "仅系统管理员或安全工程师可一键清空全局告警未读状态"
        );
        return repository.markAllUnreadAsRead();
    }

    private <E extends Enum<E>> E parseEnum(String raw, Class<E> enumType) {
        if (raw == null || raw.isBlank() || "all".equalsIgnoreCase(raw) || "ALL".equalsIgnoreCase(raw)) {
            return null;
        }
        return Enum.valueOf(enumType, raw.trim().toUpperCase());
    }
}
