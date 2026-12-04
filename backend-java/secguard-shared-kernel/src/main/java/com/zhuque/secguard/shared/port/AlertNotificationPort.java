package com.zhuque.secguard.shared.port;

import com.zhuque.secguard.shared.kernel.AlertNotificationCategory;
import com.zhuque.secguard.shared.kernel.AlertNotificationSeverity;

public interface AlertNotificationPort {

    void emit(AlertEmitCommand command);

    record AlertEmitCommand(
            AlertNotificationCategory category,
            AlertNotificationSeverity severity,
            String title,
            String message,
            String sourceType,
            String sourceId,
            String versionCode,
            String repoBranchId,
            String targetRoute,
            String dedupKey
    ) {}
}
