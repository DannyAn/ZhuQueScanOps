package com.zhuque.secguard.shared.security;

import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Shared identity matcher aligning enterprise user identity (username, displayName, email, userId)
 * with repository dev_owner / security_owner annotations such as "张伟 (zhangwei)".
 */
public final class OwnerIdentityMatcher {

    private static final Pattern PAREN_PATTERN = Pattern.compile("\\(([^)]+)\\)");

    private OwnerIdentityMatcher() {}

    public static List<String> extractIdentityTokens(String ownerField) {
        if (ownerField == null || ownerField.isBlank()) {
            return List.of();
        }
        Set<String> tokens = new LinkedHashSet<>();
        String[] segments = ownerField.split("[,，;；/、|]+");
        for (String rawSeg : segments) {
            String seg = rawSeg.trim();
            if (seg.isEmpty()) continue;

            String lower = seg.toLowerCase(Locale.ROOT);
            tokens.add(lower);

            Matcher matcher = PAREN_PATTERN.matcher(seg);
            while (matcher.find()) {
                String inner = matcher.group(1).trim().toLowerCase(Locale.ROOT);
                if (!inner.isEmpty()) {
                    tokens.add(inner);
                    if (inner.contains("@")) {
                        tokens.add(inner.substring(0, inner.indexOf('@')));
                    }
                }
            }

            String stripped = PAREN_PATTERN.matcher(seg).replaceAll("").trim().toLowerCase(Locale.ROOT);
            if (!stripped.isEmpty()) {
                tokens.add(stripped);
            }

            if (lower.contains("@")) {
                tokens.add(lower.substring(0, lower.indexOf('@')));
            }
        }
        return new ArrayList<>(tokens);
    }

    public static boolean matchesOwnerIdentity(
            String username,
            String displayName,
            String email,
            String empNo,
            String ownerField
    ) {
        if (ownerField == null || ownerField.isBlank()) {
            return false;
        }
        List<String> ownerTokens = extractIdentityTokens(ownerField);
        if (ownerTokens.isEmpty()) {
            return false;
        }

        Set<String> userTokens = new HashSet<>();
        if (username != null && !username.isBlank()) {
            userTokens.add(username.trim().toLowerCase(Locale.ROOT));
        }
        if (empNo != null && !empNo.isBlank()) {
            userTokens.add(empNo.trim().toLowerCase(Locale.ROOT));
        }
        if (displayName != null && !displayName.isBlank()) {
            userTokens.add(displayName.trim().toLowerCase(Locale.ROOT));
        }
        if (email != null && !email.isBlank()) {
            String mail = email.trim().toLowerCase(Locale.ROOT);
            userTokens.add(mail);
            if (mail.contains("@")) {
                userTokens.add(mail.substring(0, mail.indexOf('@')));
            }
        }

        for (String tok : ownerTokens) {
            if (userTokens.contains(tok)) {
                return true;
            }
        }
        return false;
    }

    public static boolean matchesPrincipal(AuthenticatedPrincipal principal, String ownerField) {
        if (principal == null) {
            return false;
        }
        return matchesOwnerIdentity(
                principal.username(),
                principal.displayName(),
                principal.email(),
                null,
                ownerField
        );
    }

    public static boolean isOwnerOfRepo(AuthenticatedPrincipal principal, String devOwner, String securityOwner) {
        if (principal == null) {
            return false;
        }
        return matchesPrincipal(principal, devOwner) || matchesPrincipal(principal, securityOwner);
    }

    public static boolean hasGlobalExecutionRights(AuthenticatedPrincipal principal) {
        if (principal == null || principal.roles() == null) {
            return false;
        }
        return principal.roles().contains(GovernanceRole.ADMIN)
                || principal.roles().contains(GovernanceRole.SECURITY_ENGINEER);
    }

    public static boolean canAccessRepoExecution(AuthenticatedPrincipal principal, String devOwner, String securityOwner) {
        return hasGlobalExecutionRights(principal) || isOwnerOfRepo(principal, devOwner, securityOwner);
    }
}
