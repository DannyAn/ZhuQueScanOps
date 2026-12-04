package com.zhuque.secguard.shared.port;

import com.zhuque.secguard.shared.security.GovernanceRole;

import java.time.Instant;
import java.util.List;
import java.util.Optional;

/**
 * Shared Kernel port exposing enterprise member directory & RBAC role lookup
 * without leaking Asset/Access JPA entities into bootstrap or governance modules.
 */
public interface PlatformMemberPort {

    record MemberPrincipalSnapshot(
            String id,
            String username,
            String displayName,
            String email,
            String department,
            String empNo,
            GovernanceRole role,
            String authSource,
            boolean enabled,
            String note,
            Instant createdAt,
            Instant updatedAt,
            Instant lastLoginAt
    ) {}

    Optional<MemberPrincipalSnapshot> findByUsernameOrEmail(String identifier);

    List<MemberPrincipalSnapshot> listAllMembers();

    void touchLastLogin(String username);
}
