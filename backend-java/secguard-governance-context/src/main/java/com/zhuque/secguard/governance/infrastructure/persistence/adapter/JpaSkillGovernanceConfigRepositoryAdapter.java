package com.zhuque.secguard.governance.infrastructure.persistence.adapter;

import com.zhuque.secguard.governance.domain.model.skill.SkillGovernanceConfig;
import com.zhuque.secguard.governance.domain.repository.SkillGovernanceConfigRepository;
import com.zhuque.secguard.governance.infrastructure.persistence.entity.SkillGovernanceConfigJpaEntity;
import com.zhuque.secguard.governance.infrastructure.persistence.jpa.SpringDataSkillGovernanceConfigRepository;
import org.springframework.stereotype.Repository;

import java.math.BigDecimal;
import java.math.RoundingMode;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;

@Repository
public class JpaSkillGovernanceConfigRepositoryAdapter implements SkillGovernanceConfigRepository {

    private final SpringDataSkillGovernanceConfigRepository jpaRepository;

    public JpaSkillGovernanceConfigRepositoryAdapter(SpringDataSkillGovernanceConfigRepository jpaRepository) {
        this.jpaRepository = jpaRepository;
    }

    @Override
    public List<SkillGovernanceConfig> findAll() {
        return jpaRepository.findAll().stream().map(this::toDomain).toList();
    }

    @Override
    public Optional<SkillGovernanceConfig> findBySkillId(String skillId) {
        return jpaRepository.findById(skillId).map(this::toDomain);
    }

    @Override
    public SkillGovernanceConfig save(SkillGovernanceConfig config) {
        SkillGovernanceConfigJpaEntity saved = jpaRepository.save(toEntity(config));
        return toDomain(saved);
    }

    private SkillGovernanceConfig toDomain(SkillGovernanceConfigJpaEntity e) {
        List<String> macros = (e.getTreesitterExemptMacros() == null || e.getTreesitterExemptMacros().isBlank())
                ? List.of()
                : Arrays.stream(e.getTreesitterExemptMacros().split(","))
                        .map(String::trim)
                        .filter(s -> !s.isEmpty())
                        .toList();
        return SkillGovernanceConfig.reconstitute(
                e.getSkillId(),
                e.getMode(),
                e.getConfidenceThreshold() == null ? 0.78 : e.getConfidenceThreshold().doubleValue(),
                e.getCustomPromptHint(),
                macros,
                e.getUpdatedAt(),
                e.getUpdatedBy()
        );
    }

    private SkillGovernanceConfigJpaEntity toEntity(SkillGovernanceConfig c) {
        SkillGovernanceConfigJpaEntity e = new SkillGovernanceConfigJpaEntity();
        e.setSkillId(c.getSkillId());
        e.setMode(c.getMode());
        e.setConfidenceThreshold(BigDecimal.valueOf(c.getConfidenceThreshold()).setScale(2, RoundingMode.HALF_UP));
        e.setCustomPromptHint(c.getCustomPromptHint());
        e.setTreesitterExemptMacros(String.join(",", c.getTreesitterExemptMacros()));
        e.setUpdatedAt(c.getUpdatedAt());
        e.setUpdatedBy(c.getUpdatedBy());
        return e;
    }
}
