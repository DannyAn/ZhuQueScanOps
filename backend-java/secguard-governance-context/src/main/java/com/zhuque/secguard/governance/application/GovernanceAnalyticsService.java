package com.zhuque.secguard.governance.application;

import com.zhuque.secguard.governance.domain.model.dts.DtsTicket;
import com.zhuque.secguard.governance.domain.model.finding.Finding;
import com.zhuque.secguard.governance.domain.model.finding.FpLedgerEntry;
import com.zhuque.secguard.governance.domain.model.scan.ScanRun;
import com.zhuque.secguard.governance.domain.model.skill.SecguardSkillCatalog;
import com.zhuque.secguard.governance.domain.model.skill.SkillGovernanceConfig;
import com.zhuque.secguard.governance.domain.repository.*;
import com.zhuque.secguard.shared.kernel.*;
import com.zhuque.secguard.shared.port.AuditLogPort;
import com.zhuque.secguard.shared.port.GovernanceQueryPort;
import com.zhuque.secguard.shared.port.RepoAssetQueryPort;
import com.zhuque.secguard.shared.port.ScanTaskQueryPort;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.yaml.snakeyaml.DumperOptions;
import org.yaml.snakeyaml.Yaml;

import java.time.Instant;
import java.util.*;

@Service
public class GovernanceAnalyticsService {

    private final RepoAssetQueryPort repoAssetQueryPort;
    private final ScanRunRepository scanRunRepository;
    private final FindingRepository findingRepository;
    private final FpLedgerRepository fpLedgerRepository;
    private final DtsTicketRepository dtsTicketRepository;
    private final SkillGovernanceConfigRepository skillConfigRepository;
    private final GovernanceQueryPort governanceQueryPort;
    private final ScanTaskQueryPort scanTaskQueryPort;
    private final AuditLogPort auditLogPort;
    private final GovernanceAuthorizationSupport authSupport;

    public GovernanceAnalyticsService(
            RepoAssetQueryPort repoAssetQueryPort,
            ScanRunRepository scanRunRepository,
            FindingRepository findingRepository,
            FpLedgerRepository fpLedgerRepository,
            DtsTicketRepository dtsTicketRepository,
            SkillGovernanceConfigRepository skillConfigRepository,
            GovernanceQueryPort governanceQueryPort,
            ScanTaskQueryPort scanTaskQueryPort,
            AuditLogPort auditLogPort,
            GovernanceAuthorizationSupport authSupport
    ) {
        this.repoAssetQueryPort = repoAssetQueryPort;
        this.scanRunRepository = scanRunRepository;
        this.findingRepository = findingRepository;
        this.fpLedgerRepository = fpLedgerRepository;
        this.dtsTicketRepository = dtsTicketRepository;
        this.skillConfigRepository = skillConfigRepository;
        this.governanceQueryPort = governanceQueryPort;
        this.scanTaskQueryPort = scanTaskQueryPort;
        this.auditLogPort = auditLogPort;
        this.authSupport = authSupport;
    }

    public record VersionSummaryDto(
            String versionCode,
            int repoCount,
            int totalFindings,
            int openCount,
            int confirmedTpCount,
            int confirmedFpCount,
            int inheritedFpCount,
            int fixedCount,
            int dtsTicketCount,
            int dtsOpenCount,
            int skippedUnchangedRuns,
            int triageCompletionRate
    ) {}

    public record CategoryShare(FpReasonCategory category, int count, int percentage) {}

    public record RuleAnalyticsRowDto(
            String skillId,
            String skillName,
            String ruleId,
            SecguardSkillCatalog.DomainCategory domain,
            List<String> cweIds,
            Severity defaultSeverity,
            String summary,
            String treesitterStage,
            String agentSkillStage,
            SecguardSkillCatalog.ExecutionMode mode,
            double confidenceThreshold,
            String customPromptHint,
            List<String> treesitterExemptMacros,
            Instant updatedAt,
            String updatedBy,
            int totalFindings,
            int openCount,
            int confirmedTpCount,
            int confirmedFpCount,
            int inheritedFpCount,
            int fpRate,
            FpReasonCategory topFpCategory,
            List<CategoryShare> categoryBreakdown,
            String tuningRecommendation
    ) {}

    @Transactional(readOnly = true)
    public List<VersionSummaryDto> getVersionSummaries() {
        List<RepoAssetQueryPort.RepoAssetSnapshot> repos = repoAssetQueryPort.findAll();
        List<Finding> findings = findingRepository.findAllOrderByUpdatedDesc();
        List<DtsTicket> tickets = dtsTicketRepository.findAllOrderByCreatedDesc();
        List<ScanRun> runs = scanRunRepository.findAllOrderByCreatedDesc();

        Set<String> versions = new LinkedHashSet<>();
        repos.forEach(r -> versions.add(r.versionCode()));

        List<VersionSummaryDto> summaries = new ArrayList<>();
        for (String ver : versions) {
            int repoCount = (int) repos.stream().filter(r -> ver.equals(r.versionCode())).count();
            List<Finding> vf = findings.stream().filter(f -> ver.equals(f.getVersionCode())).toList();
            int total = vf.size();
            int open = (int) vf.stream().filter(f -> f.getStatus() == FindingStatus.OPEN).count();
            int tp = (int) vf.stream().filter(f -> f.getStatus() == FindingStatus.CONFIRMED_TP).count();
            int fp = (int) vf.stream().filter(f -> f.getStatus() == FindingStatus.CONFIRMED_FP).count();
            int inhFp = (int) vf.stream().filter(f -> f.getStatus() == FindingStatus.INHERITED_FP).count();
            int fixed = (int) vf.stream().filter(f -> f.getStatus() == FindingStatus.FIXED).count();
            List<DtsTicket> vt = tickets.stream().filter(t -> ver.equals(t.getVersionCode())).toList();
            int dtsOpen = (int) vt.stream().filter(t -> t.getStatus() == DtsTicketStatus.OPEN || t.getStatus() == DtsTicketStatus.IN_PROGRESS).count();
            int skippedRuns = (int) runs.stream().filter(r -> ver.equals(r.getVersionCode()) && r.getStatus() == ScanRunStatus.SKIPPED_UNCHANGED).count();
            int triaged = total - open;
            int rate = total == 0 ? 100 : (int) Math.round((triaged * 100.0) / total);

            summaries.add(new VersionSummaryDto(
                    ver, repoCount, total, open, tp, fp, inhFp, fixed, vt.size(), dtsOpen, skippedRuns, rate
            ));
        }
        return summaries;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> getOverview(String version) {
        List<VersionSummaryDto> versions = getVersionSummaries();
        List<RepoAssetQueryPort.RepoAssetSnapshot> repos = (version != null && !version.isBlank())
                ? repoAssetQueryPort.findByVersion(version.trim())
                : repoAssetQueryPort.findAll();

        List<String> ids = repos.stream().map(RepoAssetQueryPort.RepoAssetSnapshot::id).toList();
        Map<String, GovernanceQueryPort.RepoFindingMetrics> metricsMap = governanceQueryPort.aggregateFindingsByRepoBranch(ids);
        Map<String, ScanTaskQueryPort.ActiveTaskSummary> activeTaskMap = scanTaskQueryPort.findActiveTasksByRepoBranchIds(ids);

        List<Map<String, Object>> matrix = repos.stream().map(r -> {
            GovernanceQueryPort.RepoFindingMetrics m = metricsMap.getOrDefault(r.id(), GovernanceQueryPort.RepoFindingMetrics.empty());
            ScanTaskQueryPort.ActiveTaskSummary t = activeTaskMap.get(r.id());
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("id", r.id());
            row.put("repo_name", r.repoName());
            row.put("subsystem", r.subsystem());
            row.put("git_url", r.gitUrl());
            row.put("branch", r.branch());
            row.put("version_code", r.versionCode());
            row.put("dev_owner", r.devOwner());
            row.put("security_owner", r.securityOwner());
            row.put("dts_project_key", r.dtsProjectKey());
            row.put("dts_default_assignee", r.dtsDefaultAssignee());
            row.put("token_id", r.tokenId());
            row.put("token_name", r.tokenName());
            row.put("compute_account_id", r.computeAccountId());
            row.put("compute_account_name", r.computeAccountName());
            row.put("effective_compute_account_id", r.effectiveComputeAccountId());
            row.put("effective_compute_account_name", r.effectiveComputeAccountName());
            row.put("effective_compute_owner", r.effectiveComputeOwner());
            row.put("compute_resolve_mode", r.computeResolveMode());
            row.put("auto_dts_enabled", r.autoDtsEnabled());
            row.put("auto_dts_min_severity", r.autoDtsMinSeverity());
            row.put("scan_cron", r.scanCron());
            row.put("last_commit_sha", r.lastCommitSha());
            row.put("last_scan_id", r.lastScanId());
            row.put("last_scan_at", r.lastScanAt());
            row.put("last_scan_status", r.lastScanStatus());
            row.put("ci_push_enabled", r.ciPushEnabled());
            row.put("inherited_from_version", r.inheritedFromVersion());
            row.put("inherited_from_repo_branch_id", r.inheritedFromRepoBranchId());
            row.put("inherited_at", r.inheritedAt());
            row.put("created_at", r.createdAt());
            row.put("total_findings", m.totalFindings());
            row.put("open_count", m.openCount());
            row.put("confirmed_tp_count", m.confirmedTpCount());
            row.put("confirmed_fp_count", m.confirmedFpCount());
            row.put("inherited_fp_count", m.inheritedFpCount());
            row.put("fixed_count", m.fixedCount());
            row.put("dts_ticket_count", m.dtsTicketCount());
            row.put("critical_open_count", m.criticalOpenCount());
            row.put("active_task_id", t != null ? t.taskId() : null);
            row.put("active_task_status", t != null ? t.status() : null);
            return row;
        }).toList();

        List<ScanRun> recentScans = ((version != null && !version.isBlank())
                ? scanRunRepository.findByVersionCodeOrderByCreatedDesc(version.trim())
                : scanRunRepository.findAllOrderByCreatedDesc())
                .stream().limit(200).toList();

        Map<String, Object> resp = new LinkedHashMap<>();
        resp.put("versions", versions);
        resp.put("matrix", matrix);
        resp.put("rules", getRuleAnalytics(version));
        resp.put("recent_scans", recentScans);
        resp.put("fp_ledger_count", fpLedgerRepository.count());
        resp.put("token_count", repoAssetQueryPort.countTokens());
        return resp;
    }

    @Transactional(readOnly = true)
    public List<RuleAnalyticsRowDto> getRuleAnalytics(String version) {
        List<Finding> findings = (version != null && !version.isBlank())
                ? findingRepository.findByVersionCode(version.trim())
                : findingRepository.findAllOrderByUpdatedDesc();

        Map<String, List<Finding>> bySkill = new LinkedHashMap<>();
        for (Finding f : findings) {
            String skillId = SecguardSkillCatalog.mapRuleIdToSkillId(f.getRuleId());
            bySkill.computeIfAbsent(skillId, k -> new ArrayList<>()).add(f);
        }

        Map<String, SkillGovernanceConfig> configMap = new LinkedHashMap<>();
        for (SkillGovernanceConfig cfg : skillConfigRepository.findAll()) {
            configMap.put(cfg.getSkillId(), cfg);
        }

        List<RuleAnalyticsRowDto> rows = new ArrayList<>();
        Set<String> seenSkills = new LinkedHashSet<>();

        for (SecguardSkillCatalog.SkillSpec spec : SecguardSkillCatalog.ALL_SKILLS) {
            seenSkills.add(spec.skillId());
            SkillGovernanceConfig cfg = configMap.getOrDefault(spec.skillId(), SkillGovernanceConfig.defaultFromSpec(spec));
            rows.add(buildSkillRow(spec.skillId(), spec, cfg, bySkill.getOrDefault(spec.skillId(), List.of())));
        }

        for (Map.Entry<String, List<Finding>> entry : bySkill.entrySet()) {
            if (!seenSkills.contains(entry.getKey())) {
                rows.add(buildSkillRow(entry.getKey(), null, null, entry.getValue()));
            }
        }

        rows.sort((a, b) -> {
            if ((a.totalFindings() > 0) != (b.totalFindings() > 0)) {
                return a.totalFindings() > 0 ? -1 : 1;
            }
            int fpCmp = Integer.compare(b.fpRate(), a.fpRate());
            if (fpCmp != 0) return fpCmp;
            return Integer.compare(b.totalFindings(), a.totalFindings());
        });
        return rows;
    }

    private RuleAnalyticsRowDto buildSkillRow(
            String skillId,
            SecguardSkillCatalog.SkillSpec spec,
            SkillGovernanceConfig cfg,
            List<Finding> list
    ) {
        int total = list.size();
        int open = (int) list.stream().filter(f -> f.getStatus() == FindingStatus.OPEN).count();
        int tp = (int) list.stream().filter(f -> f.getStatus() == FindingStatus.CONFIRMED_TP).count();
        int fp = (int) list.stream().filter(f -> f.getStatus() == FindingStatus.CONFIRMED_FP).count();
        int inhFp = (int) list.stream().filter(f -> f.getStatus() == FindingStatus.INHERITED_FP).count();
        int totalFp = fp + inhFp;
        int triaged = tp + totalFp;
        int fpRate = triaged == 0 ? 0 : (int) Math.round((totalFp * 100.0) / triaged);

        Map<FpReasonCategory, Integer> catCounts = new EnumMap<>(FpReasonCategory.class);
        for (Finding f : list) {
            if ((f.getStatus() == FindingStatus.CONFIRMED_FP || f.getStatus() == FindingStatus.INHERITED_FP)
                    && f.getFpReasonCategory() != null) {
                catCounts.merge(f.getFpReasonCategory(), 1, Integer::sum);
            }
        }

        List<CategoryShare> breakdown = catCounts.entrySet().stream()
                .sorted((a, b) -> Integer.compare(b.getValue(), a.getValue()))
                .map(e -> new CategoryShare(
                        e.getKey(),
                        e.getValue(),
                        totalFp == 0 ? 0 : (int) Math.round((e.getValue() * 100.0) / totalFp)
                ))
                .toList();

        FpReasonCategory topCat = breakdown.isEmpty() ? null : breakdown.get(0).category();
        String recommendation = buildTuningRecommendation(total, fpRate, topCat);

        return new RuleAnalyticsRowDto(
                skillId,
                spec != null ? spec.skillName() : skillId,
                spec != null ? spec.ruleId() : "secguard." + skillId,
                spec != null ? spec.domain() : SecguardSkillCatalog.DomainCategory.CONTRACT_RESOURCE,
                spec != null ? spec.cweIds() : List.of(),
                spec != null ? spec.defaultSeverity() : Severity.MEDIUM,
                spec != null ? spec.summary() : "secguard-clang " + skillId + " Agent Skill",
                spec != null ? spec.treesitterStage() : "sgre 仓库事实提取与候选切片前置过滤。",
                spec != null ? spec.agentSkillStage() : "AI Coding Agent 基于 SKILL.md 语义契约兜底研判。",
                cfg != null ? cfg.getMode() : SecguardSkillCatalog.ExecutionMode.ENFORCED,
                cfg != null ? cfg.getConfidenceThreshold() : 0.78,
                cfg != null ? cfg.getCustomPromptHint() : "",
                cfg != null ? cfg.getTreesitterExemptMacros() : List.of(),
                cfg != null ? cfg.getUpdatedAt() : Instant.now(),
                cfg != null ? cfg.getUpdatedBy() : "系统默认基线",
                total, open, tp, fp, inhFp, fpRate, topCat, breakdown, recommendation
        );
    }

    @Transactional(readOnly = true)
    public Map<String, Object> getRuleAnalyticsBundle(String version) {
        List<RuleAnalyticsRowDto> rules = getRuleAnalytics(version);
        List<FpLedgerEntry> ledger = fpLedgerRepository.findAllOrderByCreatedDesc();
        String overrideYaml = buildSkillsOverrideYaml(rules);
        return Map.of("rules", rules, "fp_ledger", ledger, "override_yaml", overrideYaml);
    }

    @Transactional(readOnly = true)
    public Map<String, Object> getSkillsBundle(String version) {
        List<RuleAnalyticsRowDto> skills = getRuleAnalytics(version);
        List<FpLedgerEntry> ledger = fpLedgerRepository.findAllOrderByCreatedDesc();
        String overrideYaml = buildSkillsOverrideYaml(skills);
        long enforced = skills.stream().filter(s -> s.mode() == SecguardSkillCatalog.ExecutionMode.ENFORCED).count();
        long shadow = skills.stream().filter(s -> s.mode() == SecguardSkillCatalog.ExecutionMode.SHADOW).count();
        long disabled = skills.stream().filter(s -> s.mode() == SecguardSkillCatalog.ExecutionMode.DISABLED).count();

        Map<String, Object> resp = new LinkedHashMap<>();
        resp.put("skills", skills);
        resp.put("fp_ledger", ledger);
        resp.put("override_yaml", overrideYaml);
        resp.put("total_skills", skills.size());
        resp.put("enforced_count", enforced);
        resp.put("shadow_count", shadow);
        resp.put("disabled_count", disabled);
        return resp;
    }

    @Transactional
    public RuleAnalyticsRowDto updateSkillPolicy(
            String skillId,
            SecguardSkillCatalog.ExecutionMode mode,
            Double confidenceThreshold,
            String customPromptHint,
            List<String> treesitterExemptMacros,
            String actor
    ) {
        authSupport.requireSkillOrSecurityAdmin(
                "SKILL_POLICY_UPDATE_DENIED",
                "越权变更 Agent Skill 策略",
                AuditModule.RULE,
                "AGENT_SKILL",
                skillId,
                skillId,
                "仅系统管理员或安全工程师可修改 Agent Skill 治理策略"
        );
        SecguardSkillCatalog.SkillSpec spec = SecguardSkillCatalog.findById(skillId)
                .orElseThrow(() -> new IllegalArgumentException("未找到 Skill：" + skillId));

        SkillGovernanceConfig config = skillConfigRepository.findBySkillId(skillId)
                .orElseGet(() -> SkillGovernanceConfig.defaultFromSpec(spec));

        Map<String, Object> beforeState = Map.of(
                "mode", config.getMode().name(),
                "confidence_threshold", config.getConfidenceThreshold(),
                "treesitter_exempt_macros", config.getTreesitterExemptMacros(),
                "custom_prompt_hint", config.getCustomPromptHint()
        );

        config.updatePolicy(mode, confidenceThreshold, customPromptHint, treesitterExemptMacros, actor);
        skillConfigRepository.save(config);

        Map<String, Object> afterState = Map.of(
                "mode", config.getMode().name(),
                "confidence_threshold", config.getConfidenceThreshold(),
                "treesitter_exempt_macros", config.getTreesitterExemptMacros(),
                "custom_prompt_hint", config.getCustomPromptHint()
        );

        auditLogPort.record(AuditLogPort.AuditRecordCommand.success(
                "UPDATE_SKILL_POLICY",
                "更新 Agent Skill 治理策略",
                AuditModule.RULE,
                "AGENT_SKILL",
                skillId,
                skillId + " (" + spec.skillName() + ")",
                String.format("调整 Skill「%s」双层检测策略：模式 %s，AI 置信度阈值 %.2f，sgre 豁免宏 %d 项",
                        skillId, config.getMode(), config.getConfidenceThreshold(), config.getTreesitterExemptMacros().size()),
                beforeState,
                afterState
        ));

        return getRuleAnalytics(null).stream()
                .filter(r -> skillId.equals(r.skillId()))
                .findFirst()
                .orElseThrow();
    }

    private String buildSkillsOverrideYaml(List<RuleAnalyticsRowDto> rows) {
        Map<String, Object> doc = new LinkedHashMap<>();
        doc.put("schema_version", "secguard-clang/skills-override/v2");
        doc.put("generated_at", Instant.now().toString());
        doc.put("architecture", "sgre-prefilter + ai-agent-skills-triage");

        Map<String, Object> tsFilters = new LinkedHashMap<>();
        tsFilters.put("assume_noreturn_macros", List.of("SECGUARD_ASSERT", "BUG_ON", "RTOS_ASSERT", "LIKELY"));
        tsFilters.put("custom_allocators", List.of(Map.of("alloc", "slab_alloc_obj", "free", "slab_free_obj")));
        tsFilters.put("mmio_exempt_paths", List.of("hal/**", "drv/**"));
        doc.put("tree_sitter_filters", tsFilters);

        doc.put("skill_policies", rows.stream()
                .filter(r -> r.fpRate() >= 30
                        || r.mode() != SecguardSkillCatalog.ExecutionMode.ENFORCED
                        || !r.treesitterExemptMacros().isEmpty()
                        || r.totalFindings() > 0)
                .map(r -> {
                    Map<String, Object> item = new LinkedHashMap<>();
                    item.put("skill_id", r.skillId());
                    item.put("sarif_rule_id", r.ruleId());
                    item.put("domain", r.domain().name());
                    item.put("mode", r.mode().name());
                    item.put("confidence_threshold", r.confidenceThreshold());
                    item.put("observed_fp_rate_pct", r.fpRate());
                    item.put("dominant_fp_category", r.topFpCategory() != null ? r.topFpCategory().getCode() : null);
                    item.put("treesitter_exempt_macros", r.treesitterExemptMacros());
                    item.put("agent_prompt_hint", r.customPromptHint());
                    item.put("recommended_action", r.tuningRecommendation());
                    return item;
                }).toList());

        DumperOptions opts = new DumperOptions();
        opts.setDefaultFlowStyle(DumperOptions.FlowStyle.BLOCK);
        return new Yaml(opts).dump(doc);
    }

    public Map<String, String> getAutomationBundle(String baseUrl) {
        String sampleYaml = """
                repositories:
                  - repo_name: rtos-kernel-core
                    subsystem: 内核调度
                    git_url: https://codehub-y.test.com/embedded-c/rtos-kernel-core.git
                    branch: release/v4.0-rc2
                    version_code: V4.0.0-RC2
                    dev_owner: 张伟 (zhangwei)
                    security_owner: 安俊 (sec-anjun)
                    dts_project_key: DTS-PLAT-OS
                    dts_default_assignee: 张伟 (zhangwei)
                """;
        String importScriptPy = """
                #!/usr/bin/env python3
                import sys, requests
                API_BASE = "%s/api"
                def import_repos(yaml_path: str):
                    with open(yaml_path, "r", encoding="utf-8") as f:
                        resp = requests.post(f"{API_BASE}/repos/import", json={"format": "yaml", "content": f.read()}, timeout=30)
                        resp.raise_for_status()
                        print(resp.json())
                if __name__ == "__main__":
                    import_repos(sys.argv[1] if len(sys.argv) > 1 else "repos.yaml")
                """.formatted(baseUrl);
        String workerScriptPy = """
                #!/usr/bin/env python3
                # Go secguard-clang Worker Pull Loop Reference
                # 1. POST %s/api/scan-tasks/claim {"worker_id": "worker-01"}
                # 2. Run git ls-remote + secguard-clang scan
                # 3. POST %s/api/scan-tasks/{id}/complete
                """.formatted(baseUrl, baseUrl);
        String ciUploadSh = """
                #!/usr/bin/env bash
                set -euo pipefail
                SARIF_PATH=".codeagent/secguard-clang/scans/latest/result.sarif"
                COMMIT_SHA="${CI_COMMIT_SHA:-$(git rev-parse HEAD)}"
                curl -fsSL -X POST "%s/api/scans/upload-sarif" \\
                  -F "repo_name=${CI_PROJECT_NAME}" \\
                  -F "branch=${CI_COMMIT_REF_NAME}" \\
                  -F "commit_sha=${COMMIT_SHA}" \\
                  -F "file=@${SARIF_PATH}"
                """.formatted(baseUrl);

        return Map.of(
                "sample_yaml", sampleYaml,
                "import_script_py", importScriptPy,
                "worker_script_py", workerScriptPy,
                "ci_upload_sh", ciUploadSh
        );
    }

    private String buildTuningRecommendation(int totalFindings, int fpRate, FpReasonCategory topCat) {
        if (totalFindings == 0) {
            return "该 Skill 已就绪并参与双层调度，当前版本暂无新增检出告警。";
        }
        if (fpRate < 25 || topCat == null) {
            return "双层研判误报率处于健康区间，保持当前 sgre 前置过滤与 Agent 置信度阈值。";
        }
        return switch (topCat) {
            case MACRO_CONTRACT -> "建议在 sgre 前置过滤中将 SECGUARD_ASSERT / BUG_ON 纳入 noreturn 断言假设，同步写入 SKILL.md 契约以剪枝误报。";
            case CALLER_INVARIANT -> "建议开启跨翻译单元 (CTU) 调用栈摘要或提升该 Skill Agent 上下文窗口，以验证上层边界不变量。";
            case CUSTOM_ALLOCATOR -> "建议在 sgre 前置过滤与 SKILL.md 契约中注册自定义内存池 alloc/free 符号白名单，避免对象延迟回收误判。";
            case HARDWARE_MMIO -> "建议在 sgre 前置过滤阶段对 hal/ 与 drv/ 路径下的 MMIO 基址宏配置物理地址空间豁免。";
            case UNREACHABLE_BRANCH -> "建议传入精确 compile_commands.json 宏定义以在 sgre 前置过滤阶段剪枝不可达编译分支。";
            case SANITIZED_UPSTREAM -> "建议将上游清洗函数签名添加至 sgre 污点净化器及 Skill Sanitizer 词典，降低无效研判消耗。";
            default -> "建议抽样复核该 Skill 最近误报案例并更新 SKILL.md Prompt Few-Shot 示例。";
        };
    }
}
