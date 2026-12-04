package com.zhuque.secguard.governance.infrastructure.persistence.adapter;

import com.zhuque.secguard.governance.domain.model.alert.AlertNotification;
import com.zhuque.secguard.governance.domain.repository.AlertNotificationRepository;
import com.zhuque.secguard.governance.infrastructure.persistence.entity.AlertNotificationJpaEntity;
import com.zhuque.secguard.governance.infrastructure.persistence.jpa.SpringDataAlertNotificationRepository;
import com.zhuque.secguard.shared.kernel.AlertNotificationCategory;
import com.zhuque.secguard.shared.kernel.AlertNotificationSeverity;
import com.zhuque.secguard.shared.kernel.AlertNotificationStatus;
import org.springframework.data.domain.PageRequest;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;

@Repository
public class JpaAlertNotificationRepositoryAdapter implements AlertNotificationRepository {

    private final SpringDataAlertNotificationRepository jpa;

    public JpaAlertNotificationRepositoryAdapter(SpringDataAlertNotificationRepository jpa) {
        this.jpa = jpa;
    }

    @Override
    public AlertNotification save(AlertNotification notification) {
        AlertNotificationJpaEntity saved = jpa.save(toEntity(notification));
        return toDomain(saved);
    }

    @Override
    public Optional<AlertNotification> findById(String id) {
        return jpa.findById(id).map(this::toDomain);
    }

    @Override
    public Optional<AlertNotification> findUnreadByDedupKey(String dedupKey) {
        if (dedupKey == null || dedupKey.isBlank()) {
            return Optional.empty();
        }
        return jpa.findFirstByDedupKeyAndStatus(dedupKey, AlertNotificationStatus.UNREAD)
                .map(this::toDomain);
    }

    @Override
    public List<AlertNotification> findByFilters(
            AlertNotificationStatus status,
            AlertNotificationSeverity severity,
            AlertNotificationCategory category,
            String versionCode,
            int limit
    ) {
        int safeLimit = Math.min(Math.max(limit, 1), 200);
        String ver = (versionCode == null || versionCode.isBlank()) ? null : versionCode.trim();
        return jpa.search(status, severity, category, ver, PageRequest.of(0, safeLimit))
                .stream()
                .map(this::toDomain)
                .toList();
    }

    @Override
    public long countUnread() {
        return jpa.countByStatus(AlertNotificationStatus.UNREAD);
    }

    @Override
    public int markAllUnreadAsRead() {
        return jpa.markAllUnreadAsRead();
    }

    private AlertNotificationJpaEntity toEntity(AlertNotification d) {
        AlertNotificationJpaEntity e = new AlertNotificationJpaEntity();
        e.setId(d.getId());
        e.setCategory(d.getCategory());
        e.setSeverity(d.getSeverity());
        e.setTitle(d.getTitle());
        e.setMessage(d.getMessage());
        e.setSourceType(d.getSourceType());
        e.setSourceId(d.getSourceId());
        e.setVersionCode(d.getVersionCode());
        e.setRepoBranchId(d.getRepoBranchId());
        e.setTargetRoute(d.getTargetRoute());
        e.setDedupKey(d.getDedupKey());
        e.setStatus(d.getStatus());
        e.setAcknowledgedBy(d.getAcknowledgedBy());
        e.setAcknowledgedAt(d.getAcknowledgedAt());
        e.setCreatedAt(d.getCreatedAt());
        return e;
    }

    private AlertNotification toDomain(AlertNotificationJpaEntity e) {
        return new AlertNotification(
                e.getId(),
                e.getCategory(),
                e.getSeverity(),
                e.getTitle(),
                e.getMessage(),
                e.getSourceType(),
                e.getSourceId(),
                e.getVersionCode(),
                e.getRepoBranchId(),
                e.getTargetRoute(),
                e.getDedupKey(),
                e.getStatus(),
                e.getAcknowledgedBy(),
                e.getAcknowledgedAt(),
                e.getCreatedAt()
        );
    }
}
