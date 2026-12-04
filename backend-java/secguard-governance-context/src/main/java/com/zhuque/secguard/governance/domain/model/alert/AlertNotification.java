package com.zhuque.secguard.governance.domain.model.alert;

import com.zhuque.secguard.shared.domain.IdGenerator;
import com.zhuque.secguard.shared.kernel.AlertNotificationCategory;
import com.zhuque.secguard.shared.kernel.AlertNotificationSeverity;
import com.zhuque.secguard.shared.kernel.AlertNotificationStatus;

import java.time.Instant;

public class AlertNotification {

    private final String id;
    private final AlertNotificationCategory category;
    private final AlertNotificationSeverity severity;
    private String title;
    private String message;
    private final String sourceType;
    private String sourceId;
    private final String versionCode;
    private final String repoBranchId;
    private final String targetRoute;
    private final String dedupKey;
    private AlertNotificationStatus status;
    private String acknowledgedBy;
    private Instant acknowledgedAt;
    private Instant createdAt;

    public AlertNotification(
            String id,
            AlertNotificationCategory category,
            AlertNotificationSeverity severity,
            String title,
            String message,
            String sourceType,
            String sourceId,
            String versionCode,
            String repoBranchId,
            String targetRoute,
            String dedupKey,
            AlertNotificationStatus status,
            String acknowledgedBy,
            Instant acknowledgedAt,
            Instant createdAt
    ) {
        this.id = id;
        this.category = category;
        this.severity = severity;
        this.title = title;
        this.message = message;
        this.sourceType = sourceType;
        this.sourceId = sourceId;
        this.versionCode = versionCode;
        this.repoBranchId = repoBranchId;
        this.targetRoute = targetRoute;
        this.dedupKey = dedupKey;
        this.status = status;
        this.acknowledgedBy = acknowledgedBy;
        this.acknowledgedAt = acknowledgedAt;
        this.createdAt = createdAt;
    }

    public static AlertNotification createNew(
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
    ) {
        return new AlertNotification(
                IdGenerator.nextId("alt"),
                category,
                severity,
                title,
                message,
                sourceType,
                sourceId,
                versionCode,
                repoBranchId,
                targetRoute,
                dedupKey,
                AlertNotificationStatus.UNREAD,
                null,
                null,
                Instant.now()
        );
    }

    public void refreshUnreadContent(String title, String message, String sourceId) {
        this.title = title;
        this.message = message;
        if (sourceId != null && !sourceId.isBlank()) {
            this.sourceId = sourceId;
        }
        this.createdAt = Instant.now();
    }

    public boolean markRead() {
        if (this.status == AlertNotificationStatus.UNREAD) {
            this.status = AlertNotificationStatus.READ;
            return true;
        }
        return false;
    }

    public void acknowledge(String actor) {
        this.status = AlertNotificationStatus.ACKNOWLEDGED;
        this.acknowledgedBy = (actor == null || actor.isBlank()) ? "安全治理管理员" : actor.trim();
        this.acknowledgedAt = Instant.now();
    }

    public String getId() { return id; }
    public AlertNotificationCategory getCategory() { return category; }
    public AlertNotificationSeverity getSeverity() { return severity; }
    public String getTitle() { return title; }
    public String getMessage() { return message; }
    public String getSourceType() { return sourceType; }
    public String getSourceId() { return sourceId; }
    public String getVersionCode() { return versionCode; }
    public String getRepoBranchId() { return repoBranchId; }
    public String getTargetRoute() { return targetRoute; }
    public String getDedupKey() { return dedupKey; }
    public AlertNotificationStatus getStatus() { return status; }
    public String getAcknowledgedBy() { return acknowledgedBy; }
    public Instant getAcknowledgedAt() { return acknowledgedAt; }
    public Instant getCreatedAt() { return createdAt; }
}
