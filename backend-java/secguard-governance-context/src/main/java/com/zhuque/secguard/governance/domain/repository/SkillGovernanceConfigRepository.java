package com.zhuque.secguard.governance.domain.repository;

import com.zhuque.secguard.governance.domain.model.skill.SkillGovernanceConfig;

import java.util.List;
import java.util.Optional;

public interface SkillGovernanceConfigRepository {
    List<SkillGovernanceConfig> findAll();
    Optional<SkillGovernanceConfig> findBySkillId(String skillId);
    SkillGovernanceConfig save(SkillGovernanceConfig config);
}
