package com.zhuque.secguard.governance.interfaces.rest;

import com.zhuque.secguard.governance.application.GovernanceAnalyticsService;
import com.zhuque.secguard.governance.domain.model.skill.SecguardSkillCatalog;
import com.zhuque.secguard.shared.security.UserContextHolder;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api")
public class GovernanceOverviewController {

    private final GovernanceAnalyticsService analyticsService;

    public GovernanceOverviewController(GovernanceAnalyticsService analyticsService) {
        this.analyticsService = analyticsService;
    }

    public record UpdateSkillPolicyRequest(
            SecguardSkillCatalog.ExecutionMode mode,
            Double confidenceThreshold,
            String customPromptHint,
            List<String> treesitterExemptMacros,
            String actor
    ) {}

    @GetMapping("/versions")
    public Map<String, Object> versions() {
        return Map.of("versions", analyticsService.getVersionSummaries());
    }

    @GetMapping("/overview")
    public Map<String, Object> overview(@RequestParam(required = false) String version) {
        return analyticsService.getOverview(version);
    }

    @GetMapping("/analytics/rules")
    public Map<String, Object> ruleAnalytics(@RequestParam(required = false) String version) {
        return analyticsService.getRuleAnalyticsBundle(version);
    }

    @GetMapping("/skills")
    public Map<String, Object> skills(@RequestParam(required = false) String version) {
        return analyticsService.getSkillsBundle(version);
    }

    @PatchMapping("/skills/{skillId}")
    public Map<String, Object> updateSkillPolicy(
            @PathVariable String skillId,
            @RequestBody UpdateSkillPolicyRequest body
    ) {
        String actor = (body != null && body.actor() != null && !body.actor().isBlank())
                ? body.actor().trim()
                : UserContextHolder.currentActorOrDefault("安全治理管理员");
        var updated = analyticsService.updateSkillPolicy(
                skillId,
                body != null ? body.mode() : null,
                body != null ? body.confidenceThreshold() : null,
                body != null ? body.customPromptHint() : null,
                body != null ? body.treesitterExemptMacros() : null,
                actor
        );
        return Map.of("skill", updated);
    }

    @GetMapping("/automation/bundle")
    public Map<String, String> automationBundle(HttpServletRequest request) {
        String baseUrl = request.getScheme() + "://" + request.getServerName()
                + ((request.getServerPort() == 80 || request.getServerPort() == 443) ? "" : ":" + request.getServerPort());
        return analyticsService.getAutomationBundle(baseUrl);
    }
}
