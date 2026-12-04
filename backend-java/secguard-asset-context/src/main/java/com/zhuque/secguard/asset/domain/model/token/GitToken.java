package com.zhuque.secguard.asset.domain.model.token;

import com.zhuque.secguard.shared.domain.AggregateRoot;
import com.zhuque.secguard.shared.domain.DomainException;
import com.zhuque.secguard.shared.domain.IdGenerator;
import com.zhuque.secguard.shared.kernel.GitProvider;
import com.zhuque.secguard.shared.security.SecretCipher;

import java.time.Instant;
import java.util.Locale;

public class GitToken extends AggregateRoot<String> {

    private final String id;
    private String name;
    private GitProvider provider;
    private String hostDomain;
    private String username;
    private String maskedToken;
    private String encryptedSecret;
    private String scope;
    private final Instant createdAt;
    private Instant lastUsedAt;

    public GitToken(
            String id,
            String name,
            GitProvider provider,
            String hostDomain,
            String username,
            String maskedToken,
            String encryptedSecret,
            String scope,
            Instant createdAt,
            Instant lastUsedAt
    ) {
        this.id = id;
        this.name = name;
        this.provider = provider;
        this.hostDomain = hostDomain;
        this.username = username;
        this.maskedToken = maskedToken;
        this.encryptedSecret = encryptedSecret;
        this.scope = scope;
        this.createdAt = createdAt;
        this.lastUsedAt = lastUsedAt;
    }

    public static GitToken create(
            String name,
            GitProvider provider,
            String hostDomain,
            String username,
            String rawToken,
            String scope,
            SecretCipher cipher,
            Instant now
    ) {
        if (name == null || name.isBlank()) {
            throw new DomainException("凭证名称不能为空。");
        }
        if (hostDomain == null || hostDomain.isBlank()) {
            throw new DomainException("Git 域名不能为空。");
        }
        if (rawToken == null || rawToken.isBlank()) {
            throw new DomainException("Token 明文不能为空。");
        }
        String trimmedToken = rawToken.trim();
        return new GitToken(
                IdGenerator.nextId("tok"),
                name.trim(),
                provider != null ? provider : GitProvider.CODEHUB_YELLOW,
                hostDomain.trim().toLowerCase(Locale.ROOT),
                (username == null || username.isBlank()) ? "secguard-bot" : username.trim(),
                SecretCipher.mask(trimmedToken),
                cipher.encrypt(trimmedToken),
                (scope == null || scope.isBlank()) ? "read_repository" : scope.trim(),
                now,
                null
        );
    }

    public String decryptForLease(SecretCipher cipher, Instant now) {
        this.lastUsedAt = now;
        return cipher.decrypt(this.encryptedSecret);
    }

    @Override
    public String getId() { return id; }
    public String getName() { return name; }
    public GitProvider getProvider() { return provider; }
    public String getHostDomain() { return hostDomain; }
    public String getUsername() { return username; }
    public String getMaskedToken() { return maskedToken; }
    public String getEncryptedSecret() { return encryptedSecret; }
    public String getScope() { return scope; }
    public Instant getCreatedAt() { return createdAt; }
    public Instant getLastUsedAt() { return lastUsedAt; }
}
