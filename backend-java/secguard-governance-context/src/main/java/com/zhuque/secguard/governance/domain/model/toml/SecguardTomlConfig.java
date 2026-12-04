package com.zhuque.secguard.governance.domain.model.toml;

import com.zhuque.secguard.shared.toml.SecguardTomlSupport;

import java.time.Instant;
import java.util.Objects;

public class SecguardTomlConfig {

    public enum ScopeType {
        USER,
        REPO
    }

    public enum RepoOverrideMode {
        PLATFORM_OVERWRITE,
        FALLBACK_IF_MISSING,
        DISABLED
    }

    private final String id;
    private final ScopeType scopeType;
    private final String scopeKey;
    private RepoOverrideMode overrideMode;
    private boolean injectEnabled;
    private String rawToml;
    private SecguardTomlSupport.StructuredConfig structured;
    private Instant updatedAt;
    private String updatedBy;

    private SecguardTomlConfig(
            String id,
            ScopeType scopeType,
            String scopeKey,
            RepoOverrideMode overrideMode,
            boolean injectEnabled,
            String rawToml,
            SecguardTomlSupport.StructuredConfig structured,
            Instant updatedAt,
            String updatedBy
    ) {
        this.id = Objects.requireNonNull(id);
        this.scopeType = Objects.requireNonNull(scopeType);
        this.scopeKey = Objects.requireNonNull(scopeKey);
        this.overrideMode = overrideMode == null ? RepoOverrideMode.PLATFORM_OVERWRITE : overrideMode;
        this.injectEnabled = injectEnabled;
        this.rawToml = rawToml == null ? "" : rawToml;
        this.structured = structured == null ? SecguardTomlSupport.defaultUserConfig() : structured;
        this.updatedAt = updatedAt == null ? Instant.now() : updatedAt;
        this.updatedBy = (updatedBy == null || updatedBy.isBlank()) ? "系统默认基线" : updatedBy.trim();
    }

    public static SecguardTomlConfig create(
            String id,
            ScopeType scopeType,
            String scopeKey,
            RepoOverrideMode overrideMode,
            boolean injectEnabled,
            String rawToml,
            SecguardTomlSupport.StructuredConfig structured,
            Instant updatedAt,
            String updatedBy
    ) {
        return new SecguardTomlConfig(id, scopeType, scopeKey, overrideMode, injectEnabled, rawToml, structured, updatedAt, updatedBy);
    }

    public void update(
            RepoOverrideMode nextMode,
            Boolean nextInjectEnabled,
            String nextRawToml,
            SecguardTomlSupport.StructuredConfig nextStructured,
            String actor
    ) {
        if (nextMode != null) {
            this.overrideMode = nextMode;
        }
        if (this.scopeType == ScopeType.REPO) {
            this.injectEnabled = this.overrideMode != RepoOverrideMode.DISABLED;
        } else if (nextInjectEnabled != null) {
            this.injectEnabled = nextInjectEnabled;
        }
        if (nextRawToml != null) {
            this.rawToml = nextRawToml;
        }
        if (nextStructured != null) {
            this.structured = nextStructured;
        }
        this.updatedAt = Instant.now();
        this.updatedBy = (actor == null || actor.isBlank()) ? "安全治理管理员" : actor.trim();
    }

    public String getId() { return id; }
    public ScopeType getScopeType() { return scopeType; }
    public String getScopeKey() { return scopeKey; }
    public RepoOverrideMode getOverrideMode() { return overrideMode; }
    public boolean isInjectEnabled() { return injectEnabled; }
    public String getRawToml() { return rawToml; }
    public SecguardTomlSupport.StructuredConfig getStructured() { return structured; }
    public Instant getUpdatedAt() { return updatedAt; }
    public String getUpdatedBy() { return updatedBy; }
}
