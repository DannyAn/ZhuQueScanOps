package com.zhuque.secguard.asset.domain.model.compute;

import com.fasterxml.jackson.annotation.JsonIgnore;
import com.fasterxml.jackson.annotation.JsonProperty;
import com.zhuque.secguard.shared.domain.AggregateRoot;
import com.zhuque.secguard.shared.domain.DomainException;
import com.zhuque.secguard.shared.domain.IdGenerator;
import com.zhuque.secguard.shared.kernel.ComputeAccountStatus;
import com.zhuque.secguard.shared.kernel.ComputeAccountTier;
import com.zhuque.secguard.shared.security.SafeUrlValidator;
import com.zhuque.secguard.shared.security.SecretCipher;

import java.time.Instant;
import java.util.Arrays;
import java.util.Locale;

/**
 * ComputeAccount Aggregate Root: manages an AI Agent LLM API credential in the
 * 3-tier compute resource pool (DEV_DEFAULT / TEAM_SHARED / DEDICATED).
 */
public class ComputeAccount extends AggregateRoot<String> {

    private final String id;
    private String name;
    private ComputeAccountTier accountTier;
    private String provider;
    private String modelName;
    private String apiBaseUrl;
    private String ownerName;
    private String teamName;
    private String maskedApiKey;
    private String encryptedSecret;
    private int maxConcurrency;
    private int dailyQuotaLimit;
    private int usedToday;
    private ComputeAccountStatus status;
    private boolean isDefault;
    private String note;
    private String sshHost;
    private int sshPort;
    private String sshUsername;
    private String maskedSshPassword;
    private String encryptedSshPassword;
    private String agentCli;
    private String secguardBin;
    private String sshWorkDir;
    private Instant sshVerifiedAt;
    private String sshProbeSummary;
    private Instant lastUsedAt;
    private final Instant createdAt;

    public ComputeAccount(
            String id,
            String name,
            ComputeAccountTier accountTier,
            String provider,
            String modelName,
            String apiBaseUrl,
            String ownerName,
            String teamName,
            String maskedApiKey,
            String encryptedSecret,
            int maxConcurrency,
            int dailyQuotaLimit,
            int usedToday,
            ComputeAccountStatus status,
            boolean isDefault,
            String note,
            String sshHost,
            int sshPort,
            String sshUsername,
            String maskedSshPassword,
            String encryptedSshPassword,
            String agentCli,
            String secguardBin,
            String sshWorkDir,
            Instant sshVerifiedAt,
            String sshProbeSummary,
            Instant lastUsedAt,
            Instant createdAt
    ) {
        this.id = id;
        this.name = name;
        this.accountTier = accountTier;
        this.provider = provider;
        this.modelName = modelName;
        this.apiBaseUrl = apiBaseUrl;
        this.ownerName = ownerName;
        this.teamName = teamName;
        this.maskedApiKey = maskedApiKey;
        this.encryptedSecret = encryptedSecret;
        this.maxConcurrency = maxConcurrency;
        this.dailyQuotaLimit = dailyQuotaLimit;
        this.usedToday = usedToday;
        this.status = status;
        this.isDefault = isDefault;
        this.note = note;
        this.sshHost = sshHost == null ? "" : sshHost;
        this.sshPort = sshPort > 0 ? sshPort : 22;
        this.sshUsername = isBlank(sshUsername) ? "secguard" : sshUsername;
        this.maskedSshPassword = maskedSshPassword == null ? "" : maskedSshPassword;
        this.encryptedSshPassword = encryptedSshPassword == null ? "" : encryptedSshPassword;
        this.agentCli = normalizeAgentCli(agentCli);
        this.secguardBin = isBlank(secguardBin) ? "/secguard-clang/secguard" : secguardBin;
        this.sshWorkDir = isBlank(sshWorkDir) ? "/tmp/secguard-runs" : sshWorkDir;
        this.sshVerifiedAt = sshVerifiedAt;
        this.sshProbeSummary = sshProbeSummary;
        this.lastUsedAt = lastUsedAt;
        this.createdAt = createdAt;
    }

    public static ComputeAccount create(
            String name,
            ComputeAccountTier accountTier,
            String provider,
            String modelName,
            String apiBaseUrl,
            String ownerName,
            String teamName,
            String rawApiKey,
            Integer maxConcurrency,
            Integer dailyQuotaLimit,
            boolean isDefault,
            String note,
            String sshHost,
            Integer sshPort,
            String sshUsername,
            String rawSshPassword,
            String agentCli,
            String secguardBin,
            String sshWorkDir,
            SecretCipher cipher,
            Instant now
    ) {
        if (isBlank(name) || isBlank(ownerName)) {
            throw new DomainException("请填写算力账号名称与归属人。");
        }
        String effProvider = isBlank(provider) ? "DeepSeek" : provider.trim();
        String effModel = isBlank(modelName) ? "DeepSeek-Flash" : modelName.trim();
        String effBaseUrl = isBlank(apiBaseUrl)
                ? "https://llm-gateway.internal.corp/v1"
                : apiBaseUrl.trim();
        SafeUrlValidator.ValidationResult urlCheck = SafeUrlValidator.validateWebhookUrl(effBaseUrl);
        if (!urlCheck.valid()) {
            throw new DomainException("API Base URL 校验失败: " + urlCheck.reason());
        }
        String effSshHost = validateSshHostOptional(sshHost);
        int effSshPort = validateSshPort(sshPort != null ? sshPort : 22);
        String effSshUser = validateSshUser(isBlank(sshUsername) ? "secguard" : sshUsername.trim());
        String effBin = validateSecguardCommand(isBlank(secguardBin) ? "/secguard-clang/secguard" : secguardBin.trim(), "Agent Slash 扫描指令");
        String effWorkDir = validatePosixPath(isBlank(sshWorkDir) ? "/tmp/secguard-runs" : sshWorkDir.trim(), "远程工作目录");
        String trimmedSshPwd = rawSshPassword == null ? "" : rawSshPassword.trim();

        String trimmedKey = rawApiKey == null ? "" : rawApiKey.trim();
        int effConc = clamp(maxConcurrency != null ? maxConcurrency : 2, 1, 20);
        int effQuota = clamp(dailyQuotaLimit != null ? dailyQuotaLimit : 150, 1, 10000);

        return new ComputeAccount(
                IdGenerator.nextId("cmp"),
                name.trim(),
                accountTier != null ? accountTier : ComputeAccountTier.DEDICATED,
                effProvider,
                effModel,
                effBaseUrl,
                ownerName.trim(),
                teamName == null ? "" : teamName.trim(),
                trimmedKey.isEmpty() ? "Agent 托管免密" : SecretCipher.mask(trimmedKey),
                trimmedKey.isEmpty() ? "" : cipher.encrypt(trimmedKey),
                effConc,
                effQuota,
                0,
                ComputeAccountStatus.ACTIVE,
                isDefault,
                note == null ? "" : note.trim(),
                effSshHost,
                effSshPort,
                effSshUser,
                trimmedSshPwd.isEmpty() ? "" : SecretCipher.mask(trimmedSshPwd),
                trimmedSshPwd.isEmpty() ? "" : cipher.encrypt(trimmedSshPwd),
                normalizeAgentCli(agentCli),
                effBin,
                effWorkDir,
                null,
                null,
                null,
                now
        );
    }

    public void updateConfiguration(
            String name,
            ComputeAccountTier accountTier,
            String provider,
            String modelName,
            String apiBaseUrl,
            String ownerName,
            String teamName,
            String rawApiKey,
            Integer maxConcurrency,
            Integer dailyQuotaLimit,
            ComputeAccountStatus status,
            Boolean isDefault,
            String note,
            String sshHost,
            Integer sshPort,
            String sshUsername,
            String rawSshPassword,
            String agentCli,
            String secguardBin,
            String sshWorkDir,
            SecretCipher cipher
    ) {
        if (!isBlank(apiBaseUrl)) {
            SafeUrlValidator.ValidationResult urlCheck = SafeUrlValidator.validateWebhookUrl(apiBaseUrl.trim());
            if (!urlCheck.valid()) {
                throw new DomainException("API Base URL 校验失败: " + urlCheck.reason());
            }
            this.apiBaseUrl = apiBaseUrl.trim();
        }
        if (!isBlank(name)) this.name = name.trim();
        if (accountTier != null) this.accountTier = accountTier;
        if (!isBlank(provider)) this.provider = provider.trim();
        if (!isBlank(modelName)) this.modelName = modelName.trim();
        if (!isBlank(ownerName)) this.ownerName = ownerName.trim();
        if (teamName != null) this.teamName = teamName.trim();
        if (note != null) this.note = note.trim();

        if (sshHost != null) {
            String normalizedHost = validateSshHostOptional(sshHost);
            if (!normalizedHost.equals(this.sshHost)) {
                this.sshVerifiedAt = null;
                this.sshProbeSummary = null;
            }
            this.sshHost = normalizedHost;
        }
        if (sshPort != null) {
            this.sshPort = validateSshPort(sshPort);
        }
        if (!isBlank(sshUsername)) {
            this.sshUsername = validateSshUser(sshUsername.trim());
        }
        if (!isBlank(rawSshPassword)) {
            String trimmedPwd = rawSshPassword.trim();
            this.maskedSshPassword = SecretCipher.mask(trimmedPwd);
            this.encryptedSshPassword = cipher.encrypt(trimmedPwd);
            this.sshVerifiedAt = null;
        }
        if (!isBlank(agentCli)) {
            this.agentCli = normalizeAgentCli(agentCli);
        }
        if (!isBlank(secguardBin)) {
            this.secguardBin = validateSecguardCommand(secguardBin.trim(), "Agent Slash 扫描指令");
        }
        if (!isBlank(sshWorkDir)) {
            this.sshWorkDir = validatePosixPath(sshWorkDir.trim(), "远程工作目录");
        }

        if (!isBlank(rawApiKey)) {
            String trimmedKey = rawApiKey.trim();
            this.maskedApiKey = SecretCipher.mask(trimmedKey);
            this.encryptedSecret = cipher.encrypt(trimmedKey);
        }
        if (maxConcurrency != null) {
            this.maxConcurrency = clamp(maxConcurrency, 1, 20);
        }
        if (dailyQuotaLimit != null) {
            this.dailyQuotaLimit = clamp(dailyQuotaLimit, 1, 10000);
            if (this.status == ComputeAccountStatus.QUOTA_EXHAUSTED && this.usedToday < this.dailyQuotaLimit) {
                this.status = ComputeAccountStatus.ACTIVE;
            }
        }
        if (status != null) {
            this.status = status;
        }
        if (Boolean.TRUE.equals(isDefault)) {
            if (this.status == ComputeAccountStatus.DISABLED) {
                throw new DomainException("已停用的算力账号不能设为全局默认账号，请先恢复启用。");
            }
            this.isDefault = true;
        } else if (Boolean.FALSE.equals(isDefault)) {
            this.isDefault = false;
        }
    }

    public void recordSshProbe(boolean reachable, String summary, Instant now) {
        this.sshVerifiedAt = reachable ? now : null;
        this.sshProbeSummary = summary == null ? null : summary.substring(0, Math.min(summary.length(), 500));
    }

    public void setDefaultFlag(boolean isDefault) {
        if (isDefault && this.status == ComputeAccountStatus.DISABLED) {
            throw new DomainException("已停用的算力账号不能设为全局默认账号，请先启用。");
        }
        this.isDefault = isDefault;
    }

    public void resetDailyQuota() {
        this.usedToday = 0;
        if (this.status == ComputeAccountStatus.QUOTA_EXHAUSTED) {
            this.status = ComputeAccountStatus.ACTIVE;
        }
    }

    public String leaseAndDecrypt(SecretCipher cipher, Instant now) {
        this.usedToday += 1;
        this.lastUsedAt = now;
        if (this.usedToday >= this.dailyQuotaLimit) {
            this.status = ComputeAccountStatus.QUOTA_EXHAUSTED;
        }
        return isBlank(this.encryptedSecret) ? "" : cipher.decrypt(this.encryptedSecret);
    }

    public int getRemainingDailyQuota() {
        return Math.max(0, this.dailyQuotaLimit - this.usedToday);
    }

    public boolean matchesSubsystem(String subsystem) {
        if (isBlank(this.teamName) || isBlank(subsystem)) {
            return false;
        }
        String sub = subsystem.trim().toLowerCase(Locale.ROOT);
        return Arrays.stream(this.teamName.split("[,，;；、|/]+"))
                .map(s -> s.trim().toLowerCase(Locale.ROOT))
                .filter(s -> !s.isEmpty())
                .anyMatch(tok -> tok.equals(sub) || sub.contains(tok) || tok.contains(sub));
    }

    private static String normalizeAgentCli(String raw) {
        if (raw == null || raw.isBlank()) return "codeagent";
        return switch (raw.trim().toLowerCase(Locale.ROOT)) {
            case "opencode", "claude", "secguard-only", "codeagent" -> raw.trim().toLowerCase(Locale.ROOT);
            default -> "codeagent";
        };
    }

    private static String validateSshHostOptional(String raw) {
        if (raw == null || raw.isBlank()) return "";
        String val = raw.trim();
        String lower = val.toLowerCase(Locale.ROOT);
        if ("169.254.169.254".equals(lower) || "metadata.google.internal".equals(lower)) {
            throw new DomainException("禁止配置云元数据保留地址作为 SSH 执行机。");
        }
        if (!val.matches("^[a-zA-Z0-9][a-zA-Z0-9._:-]{0,253}$")) {
            throw new DomainException("SSH 服务器地址格式无效。");
        }
        return val;
    }

    private static int validateSshPort(int port) {
        if (port < 1 || port > 65535) {
            throw new DomainException("SSH 端口必须为 1–65535 的整数。");
        }
        return port;
    }

    private static String validateSshUser(String user) {
        if (!user.matches("^[a-zA-Z0-9._-]{1,64}$")) {
            throw new DomainException("SSH 用户名格式无效。");
        }
        return user;
    }

    private static String validateSecguardCommand(String cmd, String label) {
        String clean = cmd.trim();
        if (clean.isEmpty() || "/".equals(clean) || clean.contains("..") || !clean.matches("^/[a-zA-Z0-9._/@:-]+$")) {
            throw new DomainException(label + " 必须为以 / 开头的安全指令或路径（如 /secguard-clang/secguard 或 /secguard-clang:secguard）。");
        }
        return clean;
    }

    private static String validatePosixPath(String path, String label) {
        String clean = path.replaceAll("/+$", "");
        if (clean.isEmpty() || clean.contains("..") || !clean.matches("^/[a-zA-Z0-9._/@-]+$")) {
            throw new DomainException(label + " 必须为安全的 POSIX 绝对路径。");
        }
        return clean;
    }

    private static int clamp(int value, int min, int max) {
        return Math.max(min, Math.min(max, value));
    }

    private static boolean isBlank(String val) {
        return val == null || val.isBlank();
    }

    @Override
    public String getId() { return id; }
    public String getName() { return name; }
    public ComputeAccountTier getAccountTier() { return accountTier; }
    public String getProvider() { return provider; }
    public String getModelName() { return modelName; }
    public String getApiBaseUrl() { return apiBaseUrl; }
    public String getOwnerName() { return ownerName; }
    public String getTeamName() { return teamName; }
    public String getMaskedApiKey() { return maskedApiKey; }
    @JsonIgnore
    public String getEncryptedSecret() { return encryptedSecret; }
    public int getMaxConcurrency() { return maxConcurrency; }
    public int getDailyQuotaLimit() { return dailyQuotaLimit; }
    public int getUsedToday() { return usedToday; }
    public ComputeAccountStatus getStatus() { return status; }
    @JsonProperty("is_default")
    public boolean isDefault() { return isDefault; }
    public String getNote() { return note; }
    public String getSshHost() { return sshHost; }
    public int getSshPort() { return sshPort; }
    public String getSshUsername() { return sshUsername; }
    public String getMaskedSshPassword() { return maskedSshPassword; }
    @JsonIgnore
    public String getEncryptedSshPassword() { return encryptedSshPassword; }
    public String getAgentCli() { return agentCli; }
    public String getSecguardBin() { return secguardBin; }
    public String getSshWorkDir() { return sshWorkDir; }
    public Instant getSshVerifiedAt() { return sshVerifiedAt; }
    public String getSshProbeSummary() { return sshProbeSummary; }
    public Instant getLastUsedAt() { return lastUsedAt; }
    public Instant getCreatedAt() { return createdAt; }
}
