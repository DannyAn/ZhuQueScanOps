package com.zhuque.secguard.governance.application;

import com.zhuque.secguard.governance.domain.model.dts.DtsSettings;
import com.zhuque.secguard.governance.domain.model.dts.DtsTicket;
import com.zhuque.secguard.governance.domain.model.finding.Finding;
import com.zhuque.secguard.governance.domain.model.skill.SecguardSkillCatalog;
import com.zhuque.secguard.governance.domain.model.skill.SkillGovernanceConfig;
import com.zhuque.secguard.governance.domain.model.toml.SecguardTomlConfig;
import com.zhuque.secguard.governance.domain.repository.DtsSettingsRepository;
import com.zhuque.secguard.governance.domain.repository.DtsTicketRepository;
import com.zhuque.secguard.governance.domain.repository.FindingRepository;
import com.zhuque.secguard.governance.domain.repository.SecguardTomlConfigRepository;
import com.zhuque.secguard.governance.domain.repository.SkillGovernanceConfigRepository;
import com.zhuque.secguard.shared.kernel.Severity;
import com.zhuque.secguard.shared.port.GovernanceQueryPort;
import com.zhuque.secguard.shared.security.OwnerIdentityMatcher;
import com.zhuque.secguard.shared.toml.SecguardTomlSupport;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.*;

@Service
public class GovernanceQueryAdapter implements GovernanceQueryPort {

    private final DtsSettingsRepository dtsSettingsRepository;
    private final FindingRepository findingRepository;
    private final DtsTicketRepository dtsTicketRepository;
    private final SkillGovernanceConfigRepository skillConfigRepository;
    private final SecguardTomlConfigRepository secguardTomlConfigRepository;

    public GovernanceQueryAdapter(
            DtsSettingsRepository dtsSettingsRepository,
            FindingRepository findingRepository,
            DtsTicketRepository dtsTicketRepository,
            SkillGovernanceConfigRepository skillConfigRepository,
            SecguardTomlConfigRepository secguardTomlConfigRepository
    ) {
        this.dtsSettingsRepository = dtsSettingsRepository;
        this.findingRepository = findingRepository;
        this.dtsTicketRepository = dtsTicketRepository;
        this.skillConfigRepository = skillConfigRepository;
        this.secguardTomlConfigRepository = secguardTomlConfigRepository;
    }

    @Override
    @Transactional(readOnly = true)
    public DtsSettingsView getDtsSettingsView() {
        DtsSettings s = dtsSettingsRepository.getOrDefault();
        return new DtsSettingsView(
                s.getApiBaseUrl(),
                s.getDefaultProjectKey(),
                s.getMaskedApiToken(),
                s.isAutoSubmitEnabled(),
                s.getWebhookMode(),
                s.getUpdatedAt()
        );
    }

    @Override
    @Transactional(readOnly = true)
    public Map<String, RepoFindingMetrics> aggregateFindingsByRepoBranch(List<String> repoBranchIds) {
        if (repoBranchIds == null || repoBranchIds.isEmpty()) {
            return Map.of();
        }
        Map<String, List<Finding>> byRepo = new HashMap<>();
        for (Finding f : findingRepository.findByRepoBranchIdIn(repoBranchIds)) {
            byRepo.computeIfAbsent(f.getRepoBranchId(), k -> new ArrayList<>()).add(f);
        }
        Map<String, Integer> dtsCountByRepo = new HashMap<>();
        for (DtsTicket t : dtsTicketRepository.findByRepoBranchIdIn(repoBranchIds)) {
            dtsCountByRepo.merge(t.getRepoBranchId(), 1, Integer::sum);
        }

        Map<String, RepoFindingMetrics> result = new HashMap<>();
        for (String rbId : repoBranchIds) {
            List<Finding> list = byRepo.getOrDefault(rbId, List.of());
            int total = list.size();
            int open = 0, tp = 0, fp = 0, inhFp = 0, fixed = 0, critOpen = 0;
            for (Finding f : list) {
                switch (f.getStatus()) {
                    case OPEN -> {
                        open++;
                        if (f.getSeverity() == Severity.CRITICAL) critOpen++;
                    }
                    case CONFIRMED_TP -> tp++;
                    case CONFIRMED_FP -> fp++;
                    case INHERITED_FP -> inhFp++;
                    case FIXED -> fixed++;
                }
            }
            result.put(rbId, new RepoFindingMetrics(
                    total, open, tp, fp, inhFp, fixed, dtsCountByRepo.getOrDefault(rbId, 0), critOpen
            ));
        }
        return result;
    }

    @Override
    @Transactional(readOnly = true)
    public SkillPolicySnapshot getSkillPolicySnapshot() {
        Map<String, SkillGovernanceConfig> overrides = new LinkedHashMap<>();
        for (SkillGovernanceConfig cfg : skillConfigRepository.findAll()) {
            overrides.put(cfg.getSkillId(), cfg);
        }
        List<String> disabled = new ArrayList<>();
        List<String> shadow = new ArrayList<>();
        Set<String> exemptMacros = new LinkedHashSet<>();
        Map<String, Double> thresholds = new LinkedHashMap<>();

        for (SecguardSkillCatalog.SkillSpec spec : SecguardSkillCatalog.ALL_SKILLS) {
            SkillGovernanceConfig cfg = overrides.getOrDefault(
                    spec.skillId(),
                    SkillGovernanceConfig.defaultFromSpec(spec)
            );
            if (cfg.getMode() == SecguardSkillCatalog.ExecutionMode.DISABLED) {
                disabled.add(spec.skillId());
            } else if (cfg.getMode() == SecguardSkillCatalog.ExecutionMode.SHADOW) {
                shadow.add(spec.skillId());
            }
            thresholds.put(spec.skillId(), cfg.getConfidenceThreshold());
            if (cfg.getTreesitterExemptMacros() != null) {
                for (String macro : cfg.getTreesitterExemptMacros()) {
                    if (macro != null && !macro.isBlank()) {
                        exemptMacros.add(macro.trim());
                    }
                }
            }
        }
        return new SkillPolicySnapshot(
                List.copyOf(disabled),
                List.copyOf(shadow),
                List.copyOf(exemptMacros),
                Collections.unmodifiableMap(thresholds)
        );
    }

    @Override
    @Transactional(readOnly = true)
    public TaskTomlBundle resolveEffectiveTomlForTask(String createdBy, String repoBranchId) {
        List<SecguardTomlConfig> userConfigs = secguardTomlConfigRepository.findByScopeType(SecguardTomlConfig.ScopeType.USER);
        List<String> tokens = OwnerIdentityMatcher.extractIdentityTokens(createdBy == null ? "" : createdBy);

        SecguardTomlConfig personal = null;
        SecguardTomlConfig platformDefault = null;
        for (SecguardTomlConfig cfg : userConfigs) {
            String key = cfg.getScopeKey() == null ? "" : cfg.getScopeKey().trim().toLowerCase(Locale.ROOT);
            if (SecguardTomlApplicationService.PLATFORM_DEFAULT_KEY.equals(key)) {
                platformDefault = cfg;
            } else if (!key.isEmpty() && tokens.contains(key)) {
                personal = cfg;
            }
        }

        String userToml;
        if (personal != null) {
            userToml = personal.isInjectEnabled() ? personal.getRawToml() : null;
        } else if (platformDefault != null) {
            userToml = platformDefault.isInjectEnabled() ? platformDefault.getRawToml() : null;
        } else {
            userToml = SecguardTomlSupport.serialize(
                    SecguardTomlSupport.defaultUserConfig(),
                    "USER",
                    "平台全局默认用户基线"
            );
        }

        SecguardTomlConfig repoCfg = (repoBranchId != null && !repoBranchId.isBlank())
                ? secguardTomlConfigRepository.findByScopeTypeAndKey(SecguardTomlConfig.ScopeType.REPO, repoBranchId).orElse(null)
                : null;
        if (repoCfg == null || repoCfg.getOverrideMode() == SecguardTomlConfig.RepoOverrideMode.DISABLED) {
            String mode = repoCfg != null
                    ? repoCfg.getOverrideMode().name()
                    : SecguardTomlConfig.RepoOverrideMode.DISABLED.name();
            return new TaskTomlBundle(userToml, null, mode);
        }

        return new TaskTomlBundle(
                userToml,
                repoCfg.getRawToml(),
                repoCfg.getOverrideMode().name()
        );
    }
}
