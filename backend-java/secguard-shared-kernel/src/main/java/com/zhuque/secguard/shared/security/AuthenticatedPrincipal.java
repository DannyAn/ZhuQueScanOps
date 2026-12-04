package com.zhuque.secguard.shared.security;

import java.util.Set;

/**
 * Immutable Value Object representing the authenticated enterprise user.
 */
public record AuthenticatedPrincipal(
        String userId,
        String username,
        String displayName,
        String email,
        String department,
        Set<GovernanceRole> roles,
        String authSource // LOCAL_DEV | OIDC | OAUTH2 | TRUSTED_HEADER
) {
    public static AuthenticatedPrincipal localDevAdmin() {
        return new AuthenticatedPrincipal(
                "local-admin",
                "secguard-admin",
                "安全治理管理员",
                "secguard@internal.corp",
                "安全平台部",
                Set.of(GovernanceRole.ADMIN, GovernanceRole.SECURITY_ENGINEER),
                "LOCAL_DEV"
        );
    }

    public String actorLabel() {
        if (displayName != null && !displayName.isBlank() && username != null && !username.isBlank()) {
            return displayName.equals(username) ? displayName : displayName + " (" + username + ")";
        }
        return displayName != null && !displayName.isBlank() ? displayName : username;
    }
}
