package com.zhuque.secguard.shared.port;

import java.time.Instant;
import java.util.List;
import java.util.Map;

/**
 * Cross-context read port for DTS settings and per-repo/per-version finding counters
 * so Asset & Orchestration contexts stay decoupled from Governance internals.
 */
public interface GovernanceQueryPort {

    record DtsSettingsView(
            String apiBaseUrl,
            String defaultProjectKey,
            String maskedApiToken,
            boolean autoSubmitEnabled,
            String webhookMode,
            Instant updatedAt
    ) {}

    record RepoFindingMetrics(
            int totalFindings,
            int openCount,
            int confirmedTpCount,
            int confirmedFpCount,
            int inheritedFpCount,
            int fixedCount,
            int dtsTicketCount,
            int criticalOpenCount
    ) {
        public static RepoFindingMetrics empty() {
            return new RepoFindingMetrics(0, 0, 0, 0, 0, 0, 0, 0);
        }
    }

    record SkillPolicySnapshot(
            List<String> disabledSkills,
            List<String> shadowSkills,
            List<String> sgreExemptMacros,
            Map<String, Double> skillThresholds
    ) {}

    record TaskTomlBundle(
            String userToml,
            String repoToml,
            String repoOverrideMode
    ) {}

    DtsSettingsView getDtsSettingsView();

    Map<String, RepoFindingMetrics> aggregateFindingsByRepoBranch(List<String> repoBranchIds);

    SkillPolicySnapshot getSkillPolicySnapshot();

    TaskTomlBundle resolveEffectiveTomlForTask(String createdBy, String repoBranchId);
}
