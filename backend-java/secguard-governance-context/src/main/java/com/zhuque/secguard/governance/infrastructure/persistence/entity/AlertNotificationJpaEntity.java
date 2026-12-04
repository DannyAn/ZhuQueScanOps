package com.zhuque.secguard.governance.infrastructure.persistence.entity;

import com.zhuque.secguard.shared.kernel.AlertNotificationCategory;
import com.zhuque.secguard.shared.kernel.AlertNotificationSeverity;
import com.zhuque.secguard.shared.kernel.AlertNotificationStatus;
import jakarta.persistence.*;

import java.time.Instant;

@Entity
@Table(name = "alert_notifications")
public class AlertNotificationJpaEntity {

    @Id
    @Column(length = 32)
    private String id;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 32)
    private AlertNotificationCategory category;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 16)
    private AlertNotificationSeverity severity;

    @Column(nullable = false, length = 255)
    private String title;

    @Column(nullable = false, columnDefinition = "TEXT")
    private String message;

    @Column(name = "source_type", nullable = false, length = 32)
    private String sourceType;

    @Column(name = "source_id", length = 64)
    private String sourceId;

    @Column(name = "version_code", length = 64)
    private String versionCode;

    @Column(name = "repo_branch_id", length = 32)
    private String repoBranchId;

    @Column(name = "target_route", nullable = false, length = 128)
    private String targetRoute;

    @Column(name = "dedup_key", length = 128)
    private String dedupKey;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 24)
    private AlertNotificationStatus status;

    @Column(name = "acknowledged_by", length = 128)
    private String acknowledgedBy;

    @Column(name = "acknowledged_at")
    private Instant acknowledgedAt;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt;

    public String getId() { return id; }
    public void setId(String id) { this.id = id; }
    public AlertNotificationCategory getCategory() { return category; }
    public void setCategory(AlertNotificationCategory category) { this.category = category; }
    public AlertNotificationSeverity getSeverity() { return severity; }
    public void setSeverity(AlertNotificationSeverity severity) { this.severity = severity; }
    public String getTitle() { return title; }
    public void setTitle(String title) { this.title = title; }
    public String getMessage() { return message; }
    public void setMessage(String message) { this.message = message; }
    public String getSourceType() { return sourceType; }
    public void setSourceType(String sourceType) { this.sourceType = sourceType; }
    public String getSourceId() { return sourceId; }
    public void setSourceId(String sourceId) { this.sourceId = sourceId; }
    public String getVersionCode() { return versionCode; }
    public void setVersionCode(String versionCode) { this.versionCode = versionCode; }
    public String getRepoBranchId() { return repoBranchId; }
    public void setRepoBranchId(String repoBranchId) { this.repoBranchId = repoBranchId; }
    public String getTargetRoute() { return targetRoute; }
    public void setTargetRoute(String targetRoute) { this.targetRoute = targetRoute; }
    public String getDedupKey() { return dedupKey; }
    public void setDedupKey(String dedupKey) { this.dedupKey = dedupKey; }
    public AlertNotificationStatus getStatus() { return status; }
    public void setStatus(AlertNotificationStatus status) { this.status = status; }
    public String getAcknowledgedBy() { return acknowledgedBy; }
    public void setAcknowledgedBy(String acknowledgedBy) { this.acknowledgedBy = acknowledgedBy; }
    public Instant getAcknowledgedAt() { return acknowledgedAt; }
    public void setAcknowledgedAt(Instant acknowledgedAt) { this.acknowledgedAt = acknowledgedAt; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
}
