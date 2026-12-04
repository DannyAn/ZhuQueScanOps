package com.zhuque.secguard.asset.infrastructure.persistence.entity;

import com.zhuque.secguard.shared.kernel.GitProvider;
import jakarta.persistence.*;

import java.time.Instant;

@Entity
@Table(name = "git_tokens")
public class GitTokenJpaEntity {

    @Id
    @Column(length = 32)
    private String id;

    @Column(nullable = false, length = 128)
    private String name;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 32)
    private GitProvider provider;

    @Column(name = "host_domain", nullable = false, length = 255)
    private String hostDomain;

    @Column(nullable = false, length = 128)
    private String username;

    @Column(name = "masked_token", nullable = false, length = 64)
    private String maskedToken;

    @Column(name = "encrypted_secret", nullable = false, columnDefinition = "TEXT")
    private String encryptedSecret;

    @Column(nullable = false, length = 128)
    private String scope;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt;

    @Column(name = "last_used_at")
    private Instant lastUsedAt;

    public String getId() { return id; }
    public void setId(String id) { this.id = id; }
    public String getName() { return name; }
    public void setName(String name) { this.name = name; }
    public GitProvider getProvider() { return provider; }
    public void setProvider(GitProvider provider) { this.provider = provider; }
    public String getHostDomain() { return hostDomain; }
    public void setHostDomain(String hostDomain) { this.hostDomain = hostDomain; }
    public String getUsername() { return username; }
    public void setUsername(String username) { this.username = username; }
    public String getMaskedToken() { return maskedToken; }
    public void setMaskedToken(String maskedToken) { this.maskedToken = maskedToken; }
    public String getEncryptedSecret() { return encryptedSecret; }
    public void setEncryptedSecret(String encryptedSecret) { this.encryptedSecret = encryptedSecret; }
    public String getScope() { return scope; }
    public void setScope(String scope) { this.scope = scope; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
    public Instant getLastUsedAt() { return lastUsedAt; }
    public void setLastUsedAt(Instant lastUsedAt) { this.lastUsedAt = lastUsedAt; }
}
