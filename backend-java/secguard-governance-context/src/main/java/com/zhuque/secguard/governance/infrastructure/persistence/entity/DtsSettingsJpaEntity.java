package com.zhuque.secguard.governance.infrastructure.persistence.entity;

import jakarta.persistence.*;

import java.time.Instant;

@Entity
@Table(name = "dts_settings")
public class DtsSettingsJpaEntity {

    @Id
    private short id = 1;

    @Column(name = "api_base_url", nullable = false, length = 512)
    private String apiBaseUrl;

    @Column(name = "default_project_key", nullable = false, length = 64)
    private String defaultProjectKey;

    @Column(name = "masked_api_token", nullable = false, length = 64)
    private String maskedApiToken;

    @Column(name = "encrypted_api_token", nullable = false, columnDefinition = "TEXT")
    private String encryptedApiToken;

    @Column(name = "auto_submit_enabled", nullable = false)
    private boolean autoSubmitEnabled;

    @Column(name = "webhook_mode", nullable = false, length = 32)
    private String webhookMode;

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt;

    public short getId() { return id; }
    public void setId(short id) { this.id = id; }
    public String getApiBaseUrl() { return apiBaseUrl; }
    public void setApiBaseUrl(String apiBaseUrl) { this.apiBaseUrl = apiBaseUrl; }
    public String getDefaultProjectKey() { return defaultProjectKey; }
    public void setDefaultProjectKey(String defaultProjectKey) { this.defaultProjectKey = defaultProjectKey; }
    public String getMaskedApiToken() { return maskedApiToken; }
    public void setMaskedApiToken(String maskedApiToken) { this.maskedApiToken = maskedApiToken; }
    public String getEncryptedApiToken() { return encryptedApiToken; }
    public void setEncryptedApiToken(String encryptedApiToken) { this.encryptedApiToken = encryptedApiToken; }
    public boolean isAutoSubmitEnabled() { return autoSubmitEnabled; }
    public void setAutoSubmitEnabled(boolean autoSubmitEnabled) { this.autoSubmitEnabled = autoSubmitEnabled; }
    public String getWebhookMode() { return webhookMode; }
    public void setWebhookMode(String webhookMode) { this.webhookMode = webhookMode; }
    public Instant getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(Instant updatedAt) { this.updatedAt = updatedAt; }
}
