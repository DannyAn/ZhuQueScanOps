package com.zhuque.secguard.governance.infrastructure.persistence.adapter;

import com.zhuque.secguard.governance.domain.model.toml.SecguardTomlConfig;
import com.zhuque.secguard.governance.domain.repository.SecguardTomlConfigRepository;
import com.zhuque.secguard.governance.infrastructure.persistence.entity.SecguardTomlConfigJpaEntity;
import com.zhuque.secguard.governance.infrastructure.persistence.jpa.SpringDataSecguardTomlConfigRepository;
import com.zhuque.secguard.shared.toml.SecguardTomlSupport;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;

@Repository
public class JpaSecguardTomlConfigRepositoryAdapter implements SecguardTomlConfigRepository {

    private final SpringDataSecguardTomlConfigRepository jpaRepository;

    public JpaSecguardTomlConfigRepositoryAdapter(SpringDataSecguardTomlConfigRepository jpaRepository) {
        this.jpaRepository = jpaRepository;
    }

    @Override
    public List<SecguardTomlConfig> findByScopeType(SecguardTomlConfig.ScopeType scopeType) {
        return jpaRepository.findByScopeType(scopeType).stream().map(this::toDomain).toList();
    }

    @Override
    public Optional<SecguardTomlConfig> findByScopeTypeAndKey(SecguardTomlConfig.ScopeType scopeType, String scopeKey) {
        return jpaRepository.findByScopeTypeAndScopeKeyIgnoreCase(scopeType, scopeKey).map(this::toDomain);
    }

    @Override
    public SecguardTomlConfig save(SecguardTomlConfig config) {
        SecguardTomlConfigJpaEntity saved = jpaRepository.save(toEntity(config));
        return toDomain(saved);
    }

    @Override
    public void deleteByScopeTypeAndKey(SecguardTomlConfig.ScopeType scopeType, String scopeKey) {
        jpaRepository.deleteByScopeTypeAndScopeKeyIgnoreCase(scopeType, scopeKey);
    }

    private SecguardTomlConfig toDomain(SecguardTomlConfigJpaEntity e) {
        SecguardTomlSupport.StructuredConfig structured =
                SecguardTomlSupport.fromJson(e.getStructuredJson(), SecguardTomlSupport.defaultUserConfig());
        return SecguardTomlConfig.create(
                e.getId(),
                e.getScopeType(),
                e.getScopeKey(),
                e.getOverrideMode(),
                e.isInjectEnabled(),
                e.getRawToml(),
                structured,
                e.getUpdatedAt(),
                e.getUpdatedBy()
        );
    }

    private SecguardTomlConfigJpaEntity toEntity(SecguardTomlConfig c) {
        SecguardTomlConfigJpaEntity e = new SecguardTomlConfigJpaEntity();
        e.setId(c.getId());
        e.setScopeType(c.getScopeType());
        e.setScopeKey(c.getScopeKey());
        e.setOverrideMode(c.getOverrideMode());
        e.setInjectEnabled(c.isInjectEnabled());
        e.setRawToml(c.getRawToml());
        e.setStructuredJson(SecguardTomlSupport.toJson(c.getStructured()));
        e.setUpdatedAt(c.getUpdatedAt());
        e.setUpdatedBy(c.getUpdatedBy());
        return e;
    }
}
