package com.zhuque.secguard.shared.security;

import com.zhuque.secguard.shared.domain.ForbiddenException;

import java.util.Arrays;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * Request-scoped holder storing the authenticated SSO principal and HTTP metadata
 * so domain/application services can audit actor identity without coupling to Servlet APIs.
 */
public final class UserContextHolder {

    public record RequestMetadata(String clientIp, String requestPath) {}

    private static final ThreadLocal<AuthenticatedPrincipal> CURRENT = new ThreadLocal<>();
    private static final ThreadLocal<RequestMetadata> REQUEST_META = new ThreadLocal<>();

    private UserContextHolder() {}

    public static void set(AuthenticatedPrincipal principal) {
        if (principal == null) {
            CURRENT.remove();
        } else {
            CURRENT.set(principal);
        }
    }

    public static Optional<AuthenticatedPrincipal> get() {
        return Optional.ofNullable(CURRENT.get());
    }

    public static void setRequestMetadata(String clientIp, String requestPath) {
        REQUEST_META.set(new RequestMetadata(
                (clientIp == null || clientIp.isBlank()) ? "127.0.0.1" : clientIp.trim(),
                requestPath == null ? "" : requestPath.trim()
        ));
    }

    public static String currentClientIp() {
        RequestMetadata meta = REQUEST_META.get();
        return meta != null ? meta.clientIp() : "127.0.0.1";
    }

    public static String currentRequestPath() {
        RequestMetadata meta = REQUEST_META.get();
        return meta != null ? meta.requestPath() : "";
    }

    public static String currentActorOrDefault(String fallback) {
        AuthenticatedPrincipal p = CURRENT.get();
        if (p == null) {
            return fallback;
        }
        String label = p.actorLabel();
        return (label == null || label.isBlank()) ? fallback : label;
    }

    public static String currentRoleLabel(String fallback) {
        AuthenticatedPrincipal p = CURRENT.get();
        if (p == null || p.roles() == null || p.roles().isEmpty()) {
            return fallback;
        }
        if (p.roles().contains(GovernanceRole.ADMIN)) return GovernanceRole.ADMIN.name();
        if (p.roles().contains(GovernanceRole.AUDITOR)) return GovernanceRole.AUDITOR.name();
        if (p.roles().contains(GovernanceRole.SECURITY_ENGINEER)) return GovernanceRole.SECURITY_ENGINEER.name();
        return p.roles().stream().map(Enum::name).sorted().collect(Collectors.joining(","));
    }

    public static boolean hasAnyRole(GovernanceRole... allowed) {
        AuthenticatedPrincipal p = CURRENT.get();
        if (p == null || p.roles() == null) {
            return false;
        }
        Set<GovernanceRole> roles = p.roles();
        return Arrays.stream(allowed).anyMatch(roles::contains);
    }

    public static void requireAnyRole(String message, GovernanceRole... allowed) {
        if (!hasAnyRole(allowed)) {
            throw new ForbiddenException(message);
        }
    }

    public static void clear() {
        CURRENT.remove();
        REQUEST_META.remove();
    }
}
