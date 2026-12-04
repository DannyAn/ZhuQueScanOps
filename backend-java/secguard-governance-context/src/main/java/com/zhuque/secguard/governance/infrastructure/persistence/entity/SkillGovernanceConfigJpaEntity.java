package com.zhuque.secguard.governance.infrastructure.persistence.entity;

import com.zhuque.secguard.governance.domain.model.skill.SecguardSkillCatalog;
import jakarta.persistence.*;

import java.math.BigDecimal;
import java.time.Instant;

@Entity
@Table(name = "skill_governance_configs")
public class SkillGovernanceConfigJpaEntity {

    @Id
    @Column(name = "skill_id", length = 64)
    private String skillId;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 16)
    private SecguardSkillCatalog.ExecutionMode mode;

    @Column(name = "confidence_threshold", nullable = false, precision = 4, scale = 2)
    private BigDecimal confidenceThreshold;

    @Column(name = "custom_prompt_hint", columnDefinition = "TEXT")
    private String customPromptHint;

    @Column(name = "treesitter_exempt_macros", columnDefinition = "TEXT")
    private String treesitterExemptMacros;

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt;

    @Column(name = "updated_by", nullable = false, length = 128)
    private String updatedBy;

    public String getSkillId() { return skillId; }
    public void setSkillId(String skillId) { this.skillId = skillId; }
    public SecguardSkillCatalog.ExecutionMode getMode() { return mode; }
    public void setMode(SecguardSkillCatalog.ExecutionMode mode) { this.mode = mode; }
    public BigDecimal getConfidenceThreshold() { return confidenceThreshold; }
    public void setConfidenceThreshold(BigDecimal confidenceThreshold) { this.confidenceThreshold = confidenceThreshold; }
    public String getCustomPromptHint() { return customPromptHint; }
    public void setCustomPromptHint(String customPromptHint) { this.customPromptHint = customPromptHint; }
    public String getTreesitterExemptMacros() { return treesitterExemptMacros; }
    public void setTreesitterExemptMacros(String treesitterExemptMacros) { this.treesitterExemptMacros = treesitterExemptMacros; }
    public Instant getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(Instant updatedAt) { this.updatedAt = updatedAt; }
    public String getUpdatedBy() { return updatedBy; }
    public void setUpdatedBy(String updatedBy) { this.updatedBy = updatedBy; }
}
