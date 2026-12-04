package com.zhuque.secguard.governance.infrastructure.persistence.entity;

import com.zhuque.secguard.governance.domain.model.toml.SecguardTomlConfig;
import jakarta.persistence.*;

import java.time.Instant;

@Entity
@Table(
        name = "secguard_toml_configs",
        uniqueConstraints = @UniqueConstraint(name = "uk_secguard_toml_scope", columnNames = {"scope_type", "scope_key"})
)
public class SecguardTomlConfigJpaEntity {

    @Id
    @Column(name = "id", length = 128)
    private String id;

    @Enumerated(EnumType.STRING)
    @Column(name = "scope_type", nullable = false, length = 16)
    private SecguardTomlConfig.ScopeType scopeType;

    @Column(name = "scope_key", nullable = false, length = 128)
    private String scopeKey;

    @Enumerated(EnumType.STRING)
    @Column(name = "override_mode", nullable = false, length = 32)
    private SecguardTomlConfig.RepoOverrideMode overrideMode;

    @Column(name = "inject_enabled", nullable = false)
    private boolean injectEnabled;

    @Column(name = "raw_toml", nullable = false, columnDefinition = "MEDIUMTEXT")
    private String rawToml;

    @Column(name = "structured_json", nullable = false, columnDefinition = "MEDIUMTEXT")
    private String structuredJson;

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt;

    @Column(name = "updated_by", nullable = false, length = 128)
    private String updatedBy;

    public String getId() { return id; }
    public void setId(String id) { this.id = id; }
    public SecguardTomlConfig.ScopeType getScopeType() { return scopeType; }
    public void setScopeType(SecguardTomlConfig.ScopeType scopeType) { this.scopeType = scopeType; }
    public String getScopeKey() { return scopeKey; }
    public void setScopeKey(String scopeKey) { this.scopeKey = scopeKey; }
    public SecguardTomlConfig.RepoOverrideMode getOverrideMode() { return overrideMode; }
    public void setOverrideMode(SecguardTomlConfig.RepoOverrideMode overrideMode) { this.overrideMode = overrideMode; }
    public boolean isInjectEnabled() { return injectEnabled; }
    public void setInjectEnabled(boolean injectEnabled) { this.injectEnabled = injectEnabled; }
    public String getRawToml() { return rawToml; }
    public void setRawToml(String rawToml) { this.rawToml = rawToml; }
    public String getStructuredJson() { return structuredJson; }
    public void setStructuredJson(String structuredJson) { this.structuredJson = structuredJson; }
    public Instant getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(Instant updatedAt) { this.updatedAt = updatedAt; }
    public String getUpdatedBy() { return updatedBy; }
    public void setUpdatedBy(String updatedBy) { this.updatedBy = updatedBy; }
}
