package com.zhuque.secguard.governance.infrastructure.persistence.jpa;

import com.zhuque.secguard.governance.domain.model.toml.SecguardTomlConfig;
import com.zhuque.secguard.governance.infrastructure.persistence.entity.SecguardTomlConfigJpaEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;

public interface SpringDataSecguardTomlConfigRepository extends JpaRepository<SecguardTomlConfigJpaEntity, String> {

    List<SecguardTomlConfigJpaEntity> findByScopeType(SecguardTomlConfig.ScopeType scopeType);

    Optional<SecguardTomlConfigJpaEntity> findByScopeTypeAndScopeKeyIgnoreCase(
            SecguardTomlConfig.ScopeType scopeType,
            String scopeKey
    );

    void deleteByScopeTypeAndScopeKeyIgnoreCase(
            SecguardTomlConfig.ScopeType scopeType,
            String scopeKey
    );
}
