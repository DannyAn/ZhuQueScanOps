package com.zhuque.secguard.bootstrap.security;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.zhuque.secguard.shared.security.AuthenticatedPrincipal;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Optional;

/**
 * Stateless HMAC-SHA256 session & CSRF state token service for Enterprise SSO login.
 */
@Component
public class SsoSessionTokenService {

    public static final String SESSION_COOKIE_NAME = "SECGUARD_SSO_SESSION";
    private static final long SESSION_TTL_SECONDS = 8 * 3600L;
    private static final long STATE_TTL_SECONDS = 600L;

    private final byte[] hmacSecret;
    private final ObjectMapper objectMapper;
    private final SecureRandom secureRandom = new SecureRandom();

    private record SessionEnvelope(AuthenticatedPrincipal principal, long expiresAtEpochSec) {}

    public SsoSessionTokenService(
            @Value("${secguard.security.session-secret:}") String sessionSecret,
            @Value("${secguard.security.master-key:}") String masterKey,
            ObjectMapper objectMapper
    ) {
        String effective = (sessionSecret != null && !sessionSecret.isBlank())
                ? sessionSecret
                : ((masterKey != null && !masterKey.isBlank())
                        ? masterKey
                        : "dev-ephemeral-secguard-sso-session-key");
        try {
            this.hmacSecret = MessageDigest.getInstance("SHA-256")
                    .digest(effective.getBytes(StandardCharsets.UTF_8));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
        this.objectMapper = objectMapper;
    }

    public String issueSessionToken(AuthenticatedPrincipal principal) {
        try {
            long exp = Instant.now().getEpochSecond() + SESSION_TTL_SECONDS;
            byte[] json = objectMapper.writeValueAsBytes(new SessionEnvelope(principal, exp));
            String payloadB64 = Base64.getUrlEncoder().withoutPadding().encodeToString(json);
            String sigB64 = sign(payloadB64);
            return payloadB64 + "." + sigB64;
        } catch (Exception e) {
            throw new IllegalStateException("Failed to issue SSO session token", e);
        }
    }

    public Optional<AuthenticatedPrincipal> verifySessionToken(String token) {
        if (token == null || token.isBlank() || !token.contains(".")) {
            return Optional.empty();
        }
        try {
            String[] parts = token.trim().split("\\.", 2);
            if (parts.length != 2) return Optional.empty();
            String expectedSig = sign(parts[0]);
            if (!MessageDigest.isEqual(
                    expectedSig.getBytes(StandardCharsets.UTF_8),
                    parts[1].getBytes(StandardCharsets.UTF_8))) {
                return Optional.empty();
            }
            byte[] decoded = Base64.getUrlDecoder().decode(parts[0]);
            SessionEnvelope env = objectMapper.readValue(decoded, SessionEnvelope.class);
            if (env.expiresAtEpochSec() < Instant.now().getEpochSecond()) {
                return Optional.empty();
            }
            return Optional.ofNullable(env.principal());
        } catch (Exception e) {
            return Optional.empty();
        }
    }

    public String generateSignedState() {
        byte[] nonce = new byte[16];
        secureRandom.nextBytes(nonce);
        long exp = Instant.now().getEpochSecond() + STATE_TTL_SECONDS;
        String raw = HexFormat.of().formatHex(nonce) + ":" + exp;
        String b64 = Base64.getUrlEncoder().withoutPadding().encodeToString(raw.getBytes(StandardCharsets.UTF_8));
        return b64 + "." + sign(b64);
    }

    public boolean verifySignedState(String state) {
        if (state == null || !state.contains(".")) {
            return false;
        }
        try {
            String[] parts = state.split("\\.", 2);
            if (parts.length != 2) return false;
            String expectedSig = sign(parts[0]);
            if (!MessageDigest.isEqual(
                    expectedSig.getBytes(StandardCharsets.UTF_8),
                    parts[1].getBytes(StandardCharsets.UTF_8))) {
                return false;
            }
            String raw = new String(Base64.getUrlDecoder().decode(parts[0]), StandardCharsets.UTF_8);
            String[] fields = raw.split(":", 2);
            long exp = Long.parseLong(fields[1]);
            return exp >= Instant.now().getEpochSecond();
        } catch (Exception e) {
            return false;
        }
    }

    private String sign(String data) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(hmacSecret, "HmacSHA256"));
            byte[] sig = mac.doFinal(data.getBytes(StandardCharsets.UTF_8));
            return Base64.getUrlEncoder().withoutPadding().encodeToString(sig);
        } catch (Exception e) {
            throw new IllegalStateException("HMAC signing failed", e);
        }
    }
}
