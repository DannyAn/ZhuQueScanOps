package com.zhuque.secguard.governance.infrastructure.persistence.jpa;

import com.zhuque.secguard.governance.infrastructure.persistence.entity.AlertNotificationJpaEntity;
import com.zhuque.secguard.shared.kernel.AlertNotificationCategory;
import com.zhuque.secguard.shared.kernel.AlertNotificationSeverity;
import com.zhuque.secguard.shared.kernel.AlertNotificationStatus;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.List;
import java.util.Optional;

public interface SpringDataAlertNotificationRepository extends JpaRepository<AlertNotificationJpaEntity, String> {

    Optional<AlertNotificationJpaEntity> findFirstByDedupKeyAndStatus(
            String dedupKey,
            AlertNotificationStatus status
    );

    long countByStatus(AlertNotificationStatus status);

    @Query("""
            SELECT a FROM AlertNotificationJpaEntity a
            WHERE (:status IS NULL OR a.status = :status)
              AND (:severity IS NULL OR a.severity = :severity)
              AND (:category IS NULL OR a.category = :category)
              AND (:versionCode IS NULL OR a.versionCode = :versionCode)
            ORDER BY a.createdAt DESC
            """)
    List<AlertNotificationJpaEntity> search(
            @Param("status") AlertNotificationStatus status,
            @Param("severity") AlertNotificationSeverity severity,
            @Param("category") AlertNotificationCategory category,
            @Param("versionCode") String versionCode,
            Pageable pageable
    );

    @Modifying
    @Query("UPDATE AlertNotificationJpaEntity a SET a.status = 'READ' WHERE a.status = 'UNREAD'")
    int markAllUnreadAsRead();
}
