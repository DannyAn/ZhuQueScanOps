package com.zhuque.secguard.governance.domain.model.skill;

import java.time.Instant;
import java.util.List;

public class SkillGovernanceConfig {

    private final String skillId;
    private SecguardSkillCatalog.ExecutionMode mode;
    private double confidenceThreshold;
    private String customPromptHint;
    private List<String> treesitterExemptMacros;
    private Instant updatedAt;
    private String updatedBy;

    private SkillGovernanceConfig(
            String skillId,
            SecguardSkillCatalog.ExecutionMode mode,
            double confidenceThreshold,
            String customPromptHint,
            List<String> treesitterExemptMacros,
            Instant updatedAt,
            String updatedBy
    ) {
        this.skillId = skillId;
        this.mode = mode;
        this.confidenceThreshold = confidenceThreshold;
        this.customPromptHint = customPromptHint;
        this.treesitterExemptMacros = List.copyOf(treesitterExemptMacros);
        this.updatedAt = updatedAt;
        this.updatedBy = updatedBy;
    }

    public static SkillGovernanceConfig defaultFromSpec(SecguardSkillCatalog.SkillSpec spec) {
        SecguardSkillCatalog.ExecutionMode defMode = "switch-fallthrough".equals(spec.skillId())
                ? SecguardSkillCatalog.ExecutionMode.SHADOW
                : SecguardSkillCatalog.ExecutionMode.ENFORCED;
        return new SkillGovernanceConfig(
                spec.skillId(),
                defMode,
                spec.defaultConfidenceThreshold(),
                spec.defaultPromptHint(),
                spec.defaultExemptMacros(),
                Instant.now(),
                "系统默认基线"
        );
    }

    public static SkillGovernanceConfig reconstitute(
            String skillId,
            SecguardSkillCatalog.ExecutionMode mode,
            double confidenceThreshold,
            String customPromptHint,
            List<String> treesitterExemptMacros,
            Instant updatedAt,
            String updatedBy
    ) {
        return new SkillGovernanceConfig(
                skillId,
                mode,
                confidenceThreshold,
                customPromptHint == null ? "" : customPromptHint,
                treesitterExemptMacros == null ? List.of() : treesitterExemptMacros,
                updatedAt == null ? Instant.now() : updatedAt,
                updatedBy == null ? "系统默认基线" : updatedBy
        );
    }

    public void updatePolicy(
            SecguardSkillCatalog.ExecutionMode mode,
            Double confidenceThreshold,
            String customPromptHint,
            List<String> treesitterExemptMacros,
            String actor
    ) {
        if (mode != null) {
            this.mode = mode;
        }
        if (confidenceThreshold != null) {
            double clamped = Math.min(0.99, Math.max(0.50, Math.round(confidenceThreshold * 100.0) / 100.0));
            this.confidenceThreshold = clamped;
        }
        if (customPromptHint != null) {
            this.customPromptHint = customPromptHint.trim();
        }
        if (treesitterExemptMacros != null) {
            this.treesitterExemptMacros = treesitterExemptMacros.stream()
                    .map(String::trim)
                    .filter(s -> !s.isEmpty())
                    .distinct()
                    .limit(20)
                    .toList();
        }
        this.updatedAt = Instant.now();
        this.updatedBy = (actor == null || actor.isBlank()) ? "安全治理管理员" : actor.trim();
    }

    public String getSkillId() { return skillId; }
    public SecguardSkillCatalog.ExecutionMode getMode() { return mode; }
    public double getConfidenceThreshold() { return confidenceThreshold; }
    public String getCustomPromptHint() { return customPromptHint; }
    public List<String> getTreesitterExemptMacros() { return treesitterExemptMacros; }
    public Instant getUpdatedAt() { return updatedAt; }
    public String getUpdatedBy() { return updatedBy; }
}
