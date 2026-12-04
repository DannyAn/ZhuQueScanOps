package com.zhuque.secguard.governance.domain.repository;

import com.zhuque.secguard.governance.domain.model.alert.AlertNotification;
import com.zhuque.secguard.shared.kernel.AlertNotificationCategory;
import com.zhuque.secguard.shared.kernel.AlertNotificationSeverity;
import com.zhuque.secguard.shared.kernel.AlertNotificationStatus;

import java.util.List;
import java.util.Optional;

public interface AlertNotificationRepository {

    AlertNotification save(AlertNotification notification);

    Optional<AlertNotification> findById(String id);

    Optional<AlertNotification> findUnreadByDedupKey(String dedupKey);

    List<AlertNotification> findByFilters(
            AlertNotificationStatus status,
            AlertNotificationSeverity severity,
            AlertNotificationCategory category,
            String versionCode,
            int limit
    );

    long countUnread();

    int markAllUnreadAsRead();
}
