package com.zhuque.secguard.asset.infrastructure.persistence.jpa;

import com.zhuque.secguard.asset.infrastructure.persistence.entity.PlatformMemberJpaEntity;
import com.zhuque.secguard.shared.security.GovernanceRole;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;

public interface SpringDataPlatformMemberRepository extends JpaRepository<PlatformMemberJpaEntity, String> {
    List<PlatformMemberJpaEntity> findAllByOrderByCreatedAtAsc();
    Optional<PlatformMemberJpaEntity> findByUsernameIgnoreCase(String username);
    Optional<PlatformMemberJpaEntity> findByEmailIgnoreCase(String email);
    long countByRoleAndEnabledTrue(GovernanceRole role);
}
