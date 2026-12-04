package com.zhuque.secguard.asset.infrastructure.persistence.entity;

import com.zhuque.secguard.shared.kernel.ComputeAccountStatus;
import com.zhuque.secguard.shared.kernel.ComputeAccountTier;
import jakarta.persistence.*;

import java.time.Instant;

@Entity
@Table(name = "compute_accounts")
public class ComputeAccountJpaEntity {

    @Id
    @Column(length = 32)
    private String id;

    @Column(nullable = false, length = 128)
    private String name;

    @Enumerated(EnumType.STRING)
    @Column(name = "account_tier", nullable = false, length = 24)
    private ComputeAccountTier accountTier;

    @Column(nullable = false, length = 64)
    private String provider;

    @Column(name = "model_name", nullable = false, length = 128)
    private String modelName;

    @Column(name = "api_base_url", nullable = false, length = 512)
    private String apiBaseUrl;

    @Column(name = "owner_name", nullable = false, length = 128)
    private String ownerName;

    @Column(name = "team_name", nullable = false, length = 255)
    private String teamName;

    @Column(name = "masked_api_key", nullable = false, length = 64)
    private String maskedApiKey;

    @Column(name = "encrypted_secret", nullable = false, columnDefinition = "TEXT")
    private String encryptedSecret;

    @Column(name = "max_concurrency", nullable = false)
    private int maxConcurrency;

    @Column(name = "daily_quota_limit", nullable = false)
    private int dailyQuotaLimit;

    @Column(name = "used_today", nullable = false)
    private int usedToday;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 24)
    private ComputeAccountStatus status;

    @Column(name = "is_default", nullable = false)
    private boolean isDefault;

    @Column(columnDefinition = "TEXT")
    private String note;

    @Column(name = "ssh_host", nullable = false, length = 255)
    private String sshHost = "";

    @Column(name = "ssh_port", nullable = false)
    private int sshPort = 22;

    @Column(name = "ssh_username", nullable = false, length = 64)
    private String sshUsername = "secguard";

    @Column(name = "masked_ssh_password", nullable = false, length = 64)
    private String maskedSshPassword = "";

    @Column(name = "encrypted_ssh_password", columnDefinition = "TEXT")
    private String encryptedSshPassword = "";

    @Column(name = "agent_cli", nullable = false, length = 32)
    private String agentCli = "codeagent";

    @Column(name = "secguard_bin", nullable = false, length = 255)
    private String secguardBin = "/secguard-clang/secguard";

    @Column(name = "ssh_work_dir", nullable = false, length = 255)
    private String sshWorkDir = "/tmp/secguard-runs";

    @Column(name = "ssh_verified_at")
    private Instant sshVerifiedAt;

    @Column(name = "ssh_probe_summary", length = 512)
    private String sshProbeSummary;

    @Column(name = "last_used_at")
    private Instant lastUsedAt;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt;

    public String getId() { return id; }
    public void setId(String id) { this.id = id; }
    public String getName() { return name; }
    public void setName(String name) { this.name = name; }
    public ComputeAccountTier getAccountTier() { return accountTier; }
    public void setAccountTier(ComputeAccountTier accountTier) { this.accountTier = accountTier; }
    public String getProvider() { return provider; }
    public void setProvider(String provider) { this.provider = provider; }
    public String getModelName() { return modelName; }
    public void setModelName(String modelName) { this.modelName = modelName; }
    public String getApiBaseUrl() { return apiBaseUrl; }
    public void setApiBaseUrl(String apiBaseUrl) { this.apiBaseUrl = apiBaseUrl; }
    public String getOwnerName() { return ownerName; }
    public void setOwnerName(String ownerName) { this.ownerName = ownerName; }
    public String getTeamName() { return teamName; }
    public void setTeamName(String teamName) { this.teamName = teamName; }
    public String getMaskedApiKey() { return maskedApiKey; }
    public void setMaskedApiKey(String maskedApiKey) { this.maskedApiKey = maskedApiKey; }
    public String getEncryptedSecret() { return encryptedSecret; }
    public void setEncryptedSecret(String encryptedSecret) { this.encryptedSecret = encryptedSecret; }
    public int getMaxConcurrency() { return maxConcurrency; }
    public void setMaxConcurrency(int maxConcurrency) { this.maxConcurrency = maxConcurrency; }
    public int getDailyQuotaLimit() { return dailyQuotaLimit; }
    public void setDailyQuotaLimit(int dailyQuotaLimit) { this.dailyQuotaLimit = dailyQuotaLimit; }
    public int getUsedToday() { return usedToday; }
    public void setUsedToday(int usedToday) { this.usedToday = usedToday; }
    public ComputeAccountStatus getStatus() { return status; }
    public void setStatus(ComputeAccountStatus status) { this.status = status; }
    public boolean isDefault() { return isDefault; }
    public void setDefault(boolean aDefault) { isDefault = aDefault; }
    public String getNote() { return note; }
    public void setNote(String note) { this.note = note; }
    public String getSshHost() { return sshHost; }
    public void setSshHost(String sshHost) { this.sshHost = sshHost; }
    public int getSshPort() { return sshPort; }
    public void setSshPort(int sshPort) { this.sshPort = sshPort; }
    public String getSshUsername() { return sshUsername; }
    public void setSshUsername(String sshUsername) { this.sshUsername = sshUsername; }
    public String getMaskedSshPassword() { return maskedSshPassword; }
    public void setMaskedSshPassword(String maskedSshPassword) { this.maskedSshPassword = maskedSshPassword; }
    public String getEncryptedSshPassword() { return encryptedSshPassword; }
    public void setEncryptedSshPassword(String encryptedSshPassword) { this.encryptedSshPassword = encryptedSshPassword; }
    public String getAgentCli() { return agentCli; }
    public void setAgentCli(String agentCli) { this.agentCli = agentCli; }
    public String getSecguardBin() { return secguardBin; }
    public void setSecguardBin(String secguardBin) { this.secguardBin = secguardBin; }
    public String getSshWorkDir() { return sshWorkDir; }
    public void setSshWorkDir(String sshWorkDir) { this.sshWorkDir = sshWorkDir; }
    public Instant getSshVerifiedAt() { return sshVerifiedAt; }
    public void setSshVerifiedAt(Instant sshVerifiedAt) { this.sshVerifiedAt = sshVerifiedAt; }
    public String getSshProbeSummary() { return sshProbeSummary; }
    public void setSshProbeSummary(String sshProbeSummary) { this.sshProbeSummary = sshProbeSummary; }
    public Instant getLastUsedAt() { return lastUsedAt; }
    public void setLastUsedAt(Instant lastUsedAt) { this.lastUsedAt = lastUsedAt; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
}
