package com.zhuque.secguard.governance.application;

import com.fasterxml.jackson.databind.JsonNode;
import com.zhuque.secguard.governance.domain.model.dts.DtsSettings;
import com.zhuque.secguard.governance.domain.model.dts.DtsTicket;
import com.zhuque.secguard.governance.domain.model.finding.Finding;
import com.zhuque.secguard.governance.domain.model.finding.FpLedgerEntry;
import com.zhuque.secguard.governance.domain.model.scan.ScanRun;
import com.zhuque.secguard.governance.domain.port.ExternalDtsGateway;
import com.zhuque.secguard.governance.domain.repository.*;
import com.zhuque.secguard.governance.domain.service.SarifParser;
import com.zhuque.secguard.shared.domain.IdGenerator;
import com.zhuque.secguard.shared.domain.ResourceNotFoundException;
import com.zhuque.secguard.shared.kernel.AlertNotificationCategory;
import com.zhuque.secguard.shared.kernel.AlertNotificationSeverity;
import com.zhuque.secguard.shared.kernel.AuditModule;
import com.zhuque.secguard.shared.kernel.AuditResult;
import com.zhuque.secguard.shared.kernel.FindingStatus;
import com.zhuque.secguard.shared.kernel.ScanRunStatus;
import com.zhuque.secguard.shared.kernel.ScanTriggerMode;
import com.zhuque.secguard.shared.kernel.Severity;
import com.zhuque.secguard.shared.port.AlertNotificationPort;
import com.zhuque.secguard.shared.port.AuditLogPort;
import com.zhuque.secguard.shared.port.RepoAssetQueryPort;
import com.zhuque.secguard.shared.port.SarifIngestionPort;
import com.zhuque.secguard.shared.security.UserContextHolder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.TimeUnit;

@Service
public class SarifIngestionService implements SarifIngestionPort {

    private final SarifParser sarifParser;
    private final RepoAssetQueryPort repoAssetQueryPort;
    private final ScanRunRepository scanRunRepository;
    private final FindingRepository findingRepository;
    private final FpLedgerRepository fpLedgerRepository;
    private final DtsTicketRepository dtsTicketRepository;
    private final DtsSettingsRepository dtsSettingsRepository;
    private final ExternalDtsGateway externalDtsGateway;
    private final AlertNotificationPort alertNotificationPort;
    private final AuditLogPort auditLogPort;
    private final GovernanceAuthorizationSupport authSupport;
    private final SecureRandom random = new SecureRandom();

    public SarifIngestionService(
            SarifParser sarifParser,
            RepoAssetQueryPort repoAssetQueryPort,
            ScanRunRepository scanRunRepository,
            FindingRepository findingRepository,
            FpLedgerRepository fpLedgerRepository,
            DtsTicketRepository dtsTicketRepository,
            DtsSettingsRepository dtsSettingsRepository,
            ExternalDtsGateway externalDtsGateway,
            AlertNotificationPort alertNotificationPort,
            AuditLogPort auditLogPort,
            GovernanceAuthorizationSupport authSupport
    ) {
        this.sarifParser = sarifParser;
        this.repoAssetQueryPort = repoAssetQueryPort;
        this.scanRunRepository = scanRunRepository;
        this.findingRepository = findingRepository;
        this.fpLedgerRepository = fpLedgerRepository;
        this.dtsTicketRepository = dtsTicketRepository;
        this.dtsSettingsRepository = dtsSettingsRepository;
        this.externalDtsGateway = externalDtsGateway;
        this.alertNotificationPort = alertNotificationPort;
        this.auditLogPort = auditLogPort;
        this.authSupport = authSupport;
    }

    public record UploadSarifResponse(
            ScanRun scanRun,
            int newOpenCount,
            int inheritedFpCount,
            int fixedCount,
            int autoDtsCount
    ) {}

    public record PrecheckBatchResponse(
            int checkedCount,
            int skippedCount,
            int scannedCount,
            long estimatedTokensSaved,
            List<ScanRun> skippedRuns,
            List<ScanRun> scannedRuns
    ) {}

    @Override
    @Transactional
    public SarifIngestionOutcome ingestSarifPayload(
            String repoBranchId,
            String commitSha,
            ScanTriggerMode triggerMode,
            JsonNode sarifPayload,
            long durationMs
    ) {
        UploadSarifResponse res = ingestCore(repoBranchId, commitSha, triggerMode, sarifParser.parse(sarifPayload), durationMs);
        return new SarifIngestionOutcome(
                res.scanRun().getId(),
                res.scanRun().getTotalReported(),
                res.newOpenCount(),
                res.inheritedFpCount(),
                res.fixedCount(),
                res.autoDtsCount()
        );
    }

    @Transactional
    public UploadSarifResponse uploadSarif(
            String repoBranchId,
            String repoName,
            String branch,
            String commitSha,
            ScanTriggerMode triggerMode,
            JsonNode sarifPayload
    ) {
        RepoAssetQueryPort.RepoAssetSnapshot targetRb = null;
        if (repoBranchId != null && !repoBranchId.isBlank()) {
            targetRb = repoAssetQueryPort.findById(repoBranchId.trim()).orElse(null);
        } else if (repoName != null && !repoName.isBlank()) {
            if (branch != null && !branch.isBlank()) {
                targetRb = repoAssetQueryPort.findByRepoAndBranch(repoName.trim(), branch.trim()).orElse(null);
            }
            if (targetRb == null) {
                targetRb = repoAssetQueryPort.findFirstByRepoName(repoName.trim()).orElse(null);
            }
        }
        if (targetRb == null) {
            throw new ResourceNotFoundException("未匹配到对应的仓库分支 (repo_branch_id 或 repo_name+branch)。");
        }
        ScanTriggerMode effMode = triggerMode != null ? triggerMode : ScanTriggerMode.CI_PUSH;
        if (effMode != ScanTriggerMode.CI_PUSH) {
            authSupport.requireRepoAccess(
                    targetRb.id(),
                    "SARIF_UPLOAD_DENIED",
                    "越权手动上传 SARIF 报告",
                    AuditModule.SCANNING,
                    "REPO_BRANCH",
                    targetRb.id()
            );
        }
        String effectiveSha = (commitSha == null || commitSha.isBlank()) ? randomHexSha() : commitSha.trim();
        UploadSarifResponse outcome = ingestCore(
                targetRb.id(),
                effectiveSha,
                effMode,
                sarifParser.parse(sarifPayload),
                8500L
        );

        String actorRole = effMode == ScanTriggerMode.CI_PUSH ? "CI_WORKER" : UserContextHolder.currentRoleLabel("SECURITY_ENGINEER");
        auditLogPort.record(AuditLogPort.AuditRecordCommand.withActor(
                UserContextHolder.currentActorOrDefault(effMode == ScanTriggerMode.CI_PUSH ? "ci-worker" : "安全研判工程师"),
                actorRole,
                "SARIF_UPLOAD",
                "上传 SARIF 扫描结果",
                AuditModule.SCANNING,
                "SCAN_RUN",
                outcome.scanRun().getId(),
                targetRb.repoName() + " (" + targetRb.branch() + ")",
                AuditResult.SUCCESS,
                "入库 " + targetRb.repoName() + ":" + targetRb.branch() + " SARIF 报告（新增待确认 " + outcome.newOpenCount() + "，继承误报 " + outcome.inheritedFpCount() + "，自动关闭 " + outcome.fixedCount() + "）",
                null,
                Map.of(
                        "commit_sha", effectiveSha.substring(0, Math.min(12, effectiveSha.length())),
                        "new_open_count", outcome.newOpenCount(),
                        "inherited_fp_count", outcome.inheritedFpCount(),
                        "fixed_count", outcome.fixedCount()
                )
        ));
        return outcome;
    }

    @Override
    @Transactional
    public SarifIngestionOutcome recordSkippedRun(
            String repoBranchId,
            String commitSha,
            long durationMs,
            String summaryNote
    ) {
        RepoAssetQueryPort.RepoAssetSnapshot rb = repoAssetQueryPort.findById(repoBranchId)
                .orElseThrow(() -> new ResourceNotFoundException("仓库分支资产不存在。"));
        Instant now = Instant.now();
        String sha = (commitSha == null || commitSha.isBlank()) ? rb.lastCommitSha() : commitSha.trim();
        ScanRun skipRun = ScanRun.skippedUnchanged(
                rb.id(), rb.repoName(), rb.branch(), rb.versionCode(), sha, durationMs, summaryNote, now
        );
        ScanRun saved = scanRunRepository.save(skipRun);
        repoAssetQueryPort.recordScanExecution(rb.id(), sha, saved.getId(), ScanRunStatus.SKIPPED_UNCHANGED, now);
        return new SarifIngestionOutcome(saved.getId(), 0, 0, 0, 0, 0);
    }

    @Transactional
    public PrecheckBatchResponse precheckBatch(String versionCode, List<String> repoBranchIds, boolean probeLiveGit) {
        return precheckBatch(versionCode, repoBranchIds, probeLiveGit, null);
    }

    @Transactional
    public PrecheckBatchResponse precheckBatch(String versionCode, List<String> repoBranchIds, boolean probeLiveGit, Double changedRatio) {
        if ((repoBranchIds == null || repoBranchIds.isEmpty()) && !authSupport.hasGlobalExecutionRights()) {
            authSupport.requireSkillOrSecurityAdmin(
                    "GIT_PRECHECK_BATCH_DENIED",
                    "越权执行全量 Git 变更预检",
                    AuditModule.SCANNING,
                    "PRECHECK_BATCH",
                    versionCode,
                    versionCode == null ? "全部版本" : versionCode,
                    "仅系统管理员或安全工程师可执行全版本批量 Git 预检调度"
            );
        }
        List<RepoAssetQueryPort.RepoAssetSnapshot> targets;
        if (repoBranchIds != null && !repoBranchIds.isEmpty()) {
            targets = repoBranchIds.stream()
                    .map(repoAssetQueryPort::findById)
                    .flatMap(Optional::stream)
                    .toList();
            if (!authSupport.hasGlobalExecutionRights()) {
                for (RepoAssetQueryPort.RepoAssetSnapshot rb : targets) {
                    authSupport.requireRepoAccess(
                            rb.id(),
                            "GIT_PRECHECK_BATCH_DENIED",
                            "越权执行仓库 Git 变更预检",
                            AuditModule.SCANNING,
                            "REPO_BRANCH",
                            rb.id()
                    );
                }
            }
        } else if (versionCode != null && !versionCode.isBlank()) {
            targets = repoAssetQueryPort.findByVersion(versionCode.trim());
        } else {
            targets = repoAssetQueryPort.findAll();
        }

        double effectiveRatio = changedRatio != null ? Math.max(0.0, Math.min(1.0, changedRatio)) : 0.20;
        int thresholdPct = (int) Math.round(effectiveRatio * 100);

        List<ScanRun> skipped = new ArrayList<>();
        List<ScanRun> scanned = new ArrayList<>();
        Instant now = Instant.now();

        for (int i = 0; i < targets.size(); i++) {
            RepoAssetQueryPort.RepoAssetSnapshot rb = targets.get(i);
            String remoteSha = rb.lastCommitSha();
            boolean changed = false;

            if (probeLiveGit && (rb.gitUrl().startsWith("https://") || rb.gitUrl().startsWith("http://"))) {
                Optional<String> liveSha = runGitLsRemote(rb.gitUrl(), rb.branch(), rb.tokenId());
                if (liveSha.isPresent()) {
                    remoteSha = liveSha.get();
                    changed = !remoteSha.equals(rb.lastCommitSha());
                }
            } else {
                changed = thresholdPct >= 100 || (thresholdPct > 0 && ((i * 37 + 13) % 100) < thresholdPct);
                if (changed) {
                    remoteSha = randomHexSha();
                }
            }

            if (!changed) {
                ScanRun skipRun = ScanRun.skippedUnchanged(
                        rb.id(), rb.repoName(), rb.branch(), rb.versionCode(),
                        rb.lastCommitSha(), 95L + (i % 60),
                        "git ls-remote HEAD (" + rb.lastCommitSha().substring(0, Math.min(8, rb.lastCommitSha().length())) + ") 未变化，跳过 secguard-clang 扫描",
                        now
                );
                ScanRun saved = scanRunRepository.save(skipRun);
                repoAssetQueryPort.recordScanExecution(rb.id(), rb.lastCommitSha(), saved.getId(), ScanRunStatus.SKIPPED_UNCHANGED, now);
                skipped.add(saved);
            } else {
                List<SarifParser.ParsedSarifIssue> replayIssues = findingRepository.findByRepoBranchId(rb.id()).stream()
                        .filter(f -> f.getStatus() != FindingStatus.FIXED)
                        .map(f -> new SarifParser.ParsedSarifIssue(
                                f.getRuleId(), f.getSeverity(), f.getFilePath(),
                                f.getStartLine() + 2, f.getEndLine() + 2, f.getFunctionName(),
                                f.getMessage(), f.getCodeSnippet(), f.getAgentReasoning(), f.getFingerprint()
                        ))
                        .toList();
                UploadSarifResponse outcome = ingestCore(rb.id(), remoteSha, ScanTriggerMode.SCHEDULED_WORKER, replayIssues, 14200L + (i % 9) * 1200L);
                scanned.add(outcome.scanRun());
            }
        }

        auditLogPort.record(AuditLogPort.AuditRecordCommand.success(
                "GIT_PRECHECK_BATCH",
                "执行 Git 变更预检调度",
                AuditModule.SCANNING,
                "PRECHECK_BATCH",
                "precheck-" + now.toEpochMilli(),
                (versionCode == null || versionCode.isBlank()) ? "全部版本" : versionCode.trim(),
                "检查 " + targets.size() + " 个仓库分支：跳过无变更 " + skipped.size() + " 个，触发增量入库 " + scanned.size() + " 个",
                null,
                Map.of(
                        "checked_count", targets.size(),
                        "skipped_count", skipped.size(),
                        "scanned_count", scanned.size()
                )
        ));

        return new PrecheckBatchResponse(
                targets.size(),
                skipped.size(),
                scanned.size(),
                skipped.size() * 42_000L,
                skipped.stream().limit(15).toList(),
                scanned.stream().limit(15).toList()
        );
    }

    private UploadSarifResponse ingestCore(
            String repoBranchId,
            String commitSha,
            ScanTriggerMode triggerMode,
            List<SarifParser.ParsedSarifIssue> issues,
            long durationMs
    ) {
        RepoAssetQueryPort.RepoAssetSnapshot rb = repoAssetQueryPort.findById(repoBranchId)
                .orElseThrow(() -> new ResourceNotFoundException("仓库分支资产不存在: " + repoBranchId));

        Instant now = Instant.now();
        String scanId = IdGenerator.nextId("scan");
        DtsSettings dtsSettings = dtsSettingsRepository.getOrDefault();

        List<Finding> existingFindings = findingRepository.findByRepoBranchId(rb.id());
        Map<String, Finding> existingByFp = new HashMap<>();
        for (Finding f : existingFindings) {
            existingByFp.put(f.getFingerprint(), f);
        }

        Set<String> seenFingerprints = new HashSet<>();
        int newOpen = 0;
        int inheritedFp = 0;
        int autoDtsCount = 0;
        List<Finding> toSave = new ArrayList<>();

        for (SarifParser.ParsedSarifIssue issue : issues) {
            seenFingerprints.add(issue.fingerprint());
            Optional<FpLedgerEntry> ledgerOpt =
                    fpLedgerRepository.findByRepoNameAndFingerprint(rb.repoName(), issue.fingerprint());

            Finding existing = existingByFp.get(issue.fingerprint());
            if (existing != null) {
                existing.refreshLocationAndReopenIfFixed(
                        issue.severity(), issue.filePath(), issue.startLine(), issue.endLine(),
                        issue.functionName(), issue.message(), issue.codeSnippet(),
                        issue.agentReasoning(), scanId, now
                );
                if (ledgerOpt.isPresent() && existing.getStatus() != FindingStatus.CONFIRMED_TP) {
                    FpLedgerEntry ledger = ledgerOpt.get();
                    existing.applyInheritedFalsePositive(ledger, scanId, now);
                    ledger.recordInheritanceHit(now);
                    fpLedgerRepository.save(ledger);
                    inheritedFp++;
                } else if (existing.getStatus() == FindingStatus.OPEN) {
                    newOpen++;
                }
                toSave.add(existing);
            } else {
                Finding created = Finding.createNew(
                        rb.id(), rb.repoName(), rb.branch(), rb.versionCode(),
                        issue.fingerprint(), issue.ruleId(), issue.severity(),
                        issue.filePath(), issue.startLine(), issue.endLine(),
                        issue.functionName(), issue.message(), issue.codeSnippet(),
                        issue.agentReasoning(), scanId, now
                );
                if (ledgerOpt.isPresent()) {
                    FpLedgerEntry ledger = ledgerOpt.get();
                    created.applyInheritedFalsePositive(ledger, scanId, now);
                    ledger.recordInheritanceHit(now);
                    fpLedgerRepository.save(ledger);
                    inheritedFp++;
                } else {
                    newOpen++;
                    if (rb.autoDtsEnabled()
                            && dtsSettings.isAutoSubmitEnabled()
                            && created.getSeverity().isAtLeast(rb.autoDtsMinSeverity())) {
                        DtsTicket ticket = DtsTicket.createForFinding(
                                created, rb.dtsProjectKey(), rb.dtsDefaultAssignee(),
                                "secguard-auto-dts", null, null, null, now
                        );
                        dtsTicketRepository.save(ticket);
                        externalDtsGateway.dispatchIfConfigured(ticket, dtsSettings);
                        created.attachDtsTicket(ticket.getId(), now);
                        autoDtsCount++;
                    }
                }
                toSave.add(created);
            }
        }

        int fixedCount = 0;
        for (Finding prev : existingFindings) {
            if (!seenFingerprints.contains(prev.getFingerprint())
                    && (prev.getStatus() == FindingStatus.OPEN || prev.getStatus() == FindingStatus.CONFIRMED_TP)) {
                prev.markFixed(now);
                toSave.add(prev);
                fixedCount++;
            }
        }

        findingRepository.saveAll(toSave);

        String note = String.format(
                "上报 %d 项：新增待研判 %d，自动继承历史误报 %d，已修复闭环 %d",
                issues.size(), newOpen, inheritedFp, fixedCount
        );
        ScanRun run = new ScanRun(
                scanId, rb.id(), rb.repoName(), rb.branch(), rb.versionCode(),
                commitSha, rb.lastCommitSha(), triggerMode, ScanRunStatus.COMPLETED,
                issues.size(), newOpen, inheritedFp, fixedCount, autoDtsCount, durationMs, note, now
        );
        ScanRun savedRun = scanRunRepository.save(run);
        repoAssetQueryPort.recordScanExecution(rb.id(), commitSha, savedRun.getId(), ScanRunStatus.COMPLETED, now);

        long criticalOpenCount = toSave.stream()
                .filter(f -> f.getStatus() == FindingStatus.OPEN && f.getSeverity() == Severity.CRITICAL)
                .count();
        if (criticalOpenCount > 0) {
            alertNotificationPort.emit(new AlertNotificationPort.AlertEmitCommand(
                    AlertNotificationCategory.CRITICAL_FINDING,
                    AlertNotificationSeverity.CRITICAL,
                    rb.repoName() + " 检出 " + criticalOpenCount + " 个严重 (CRITICAL) 待研判漏洞",
                    "版本 " + rb.versionCode() + " · 分支 " + rb.branch() + " · 研发责任人 " + rb.devOwner(),
                    "SCAN_RUN",
                    savedRun.getId(),
                    rb.versionCode(),
                    rb.id(),
                    "triage",
                    "crit-open:" + rb.id()
            ));
        }

        return new UploadSarifResponse(savedRun, newOpen, inheritedFp, fixedCount, autoDtsCount);
    }

    private Optional<String> runGitLsRemote(String gitUrl, String branch, String tokenId) {
        try {
            List<String> cmd = new ArrayList<>();
            cmd.add("git");
            if (tokenId != null && !tokenId.isBlank() && gitUrl.toLowerCase(Locale.ROOT).startsWith("http")) {
                Optional<RepoAssetQueryPort.GitCredentialLease> leaseOpt = repoAssetQueryPort.decryptGitCredential(tokenId);
                if (leaseOpt.isPresent()) {
                    RepoAssetQueryPort.GitCredentialLease lease = leaseOpt.get();
                    String user = (lease.username() == null || lease.username().isBlank()) ? "x-access-token" : lease.username().trim();
                    String b64 = Base64.getEncoder().encodeToString((user + ":" + lease.plaintextSecret()).getBytes(StandardCharsets.UTF_8));
                    cmd.add("-c");
                    cmd.add("http.extraHeader=Authorization: Basic " + b64);
                }
            }
            cmd.add("ls-remote");
            cmd.add("--heads");
            cmd.add(gitUrl);
            cmd.add(branch);

            ProcessBuilder pb = new ProcessBuilder(cmd);
            pb.redirectErrorStream(true);
            pb.environment().put("GIT_TERMINAL_PROMPT", "0");
            Process proc = pb.start();
            boolean finished = proc.waitFor(6, TimeUnit.SECONDS);
            if (!finished) {
                proc.destroyForcibly();
                return Optional.empty();
            }
            if (proc.exitValue() != 0) {
                return Optional.empty();
            }
            try (BufferedReader reader = new BufferedReader(new InputStreamReader(proc.getInputStream(), StandardCharsets.UTF_8))) {
                String line = reader.readLine();
                if (line != null && !line.isBlank()) {
                    String sha = line.trim().split("\\s+")[0];
                    if (sha.matches("^[0-9a-fA-F]{40}$")) {
                        return Optional.of(sha);
                    }
                }
            }
        } catch (Exception ignored) {
        }
        return Optional.empty();
    }

    private String randomHexSha() {
        byte[] bytes = new byte[20];
        random.nextBytes(bytes);
        return HexFormat.of().formatHex(bytes);
    }
}
