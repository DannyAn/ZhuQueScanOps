package com.zhuque.secguard.governance.infrastructure.persistence.jpa;

import com.zhuque.secguard.governance.infrastructure.persistence.entity.SkillGovernanceConfigJpaEntity;
import org.springframework.data.jpa.repository.JpaRepository;

public interface SpringDataSkillGovernanceConfigRepository
        extends JpaRepository<SkillGovernanceConfigJpaEntity, String> {
}
