package com.zhuque.secguard.governance.domain.model.dts;

import com.zhuque.secguard.shared.domain.DomainException;
import com.zhuque.secguard.shared.security.SafeUrlValidator;
import com.zhuque.secguard.shared.security.SecretCipher;

import java.time.Instant;

public class DtsSettings {

    private final short id = 1;
    private String apiBaseUrl;
    private String defaultProjectKey;
    private String maskedApiToken;
    private String encryptedApiToken;
    private boolean autoSubmitEnabled;
    private String webhookMode; // INTERNAL_LEDGER | EXTERNAL_API
    private Instant updatedAt;

    public DtsSettings(
            String apiBaseUrl,
            String defaultProjectKey,
            String maskedApiToken,
            String encryptedApiToken,
            boolean autoSubmitEnabled,
            String webhookMode,
            Instant updatedAt
    ) {
        this.apiBaseUrl = apiBaseUrl;
        this.defaultProjectKey = defaultProjectKey;
        this.maskedApiToken = maskedApiToken;
        this.encryptedApiToken = encryptedApiToken;
        this.autoSubmitEnabled = autoSubmitEnabled;
        this.webhookMode = webhookMode;
        this.updatedAt = updatedAt;
    }

    public static DtsSettings defaultSettings() {
        return new DtsSettings(
                "https://dts.internal.corp/api/v2",
                "DTS-PLAT-OS",
                "dts_****_init",
                "",
                false,
                "INTERNAL_LEDGER",
                Instant.now()
        );
    }

    public void update(
            String apiBaseUrl,
            String defaultProjectKey,
            String rawApiToken,
            Boolean autoSubmitEnabled,
            String webhookMode,
            SecretCipher cipher,
            Instant now
    ) {
        if (apiBaseUrl != null && !apiBaseUrl.isBlank()) {
            SafeUrlValidator.ValidationResult check = SafeUrlValidator.validateWebhookUrl(apiBaseUrl.trim());
            if (!check.valid()) {
                throw new DomainException(check.reason());
            }
            this.apiBaseUrl = apiBaseUrl.trim();
        }
        if (defaultProjectKey != null && !defaultProjectKey.isBlank()) {
            this.defaultProjectKey = defaultProjectKey.trim();
        }
        if (rawApiToken != null && !rawApiToken.isBlank()) {
            String trimmed = rawApiToken.trim();
            this.maskedApiToken = SecretCipher.mask(trimmed);
            this.encryptedApiToken = cipher.encrypt(trimmed);
        }
        if (autoSubmitEnabled != null) {
            this.autoSubmitEnabled = autoSubmitEnabled;
        }
        if ("INTERNAL_LEDGER".equals(webhookMode) || "EXTERNAL_API".equals(webhookMode)) {
            this.webhookMode = webhookMode;
        }
        this.updatedAt = now;
    }

    public short getId() { return id; }
    public String getApiBaseUrl() { return apiBaseUrl; }
    public String getDefaultProjectKey() { return defaultProjectKey; }
    public String getMaskedApiToken() { return maskedApiToken; }
    public String getEncryptedApiToken() { return encryptedApiToken; }
    public boolean isAutoSubmitEnabled() { return autoSubmitEnabled; }
    public String getWebhookMode() { return webhookMode; }
    public Instant getUpdatedAt() { return updatedAt; }
}
