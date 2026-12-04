package com.zhuque.secguard.governance.application;

import com.zhuque.secguard.governance.domain.model.dts.DtsSettings;
import com.zhuque.secguard.governance.domain.model.dts.DtsTicket;
import com.zhuque.secguard.governance.domain.model.finding.Finding;
import com.zhuque.secguard.governance.domain.model.finding.FpLedgerEntry;
import com.zhuque.secguard.governance.domain.repository.DtsSettingsRepository;
import com.zhuque.secguard.governance.domain.repository.DtsTicketRepository;
import com.zhuque.secguard.governance.domain.repository.FindingRepository;
import com.zhuque.secguard.governance.domain.repository.FpLedgerRepository;
import com.zhuque.secguard.shared.domain.DomainException;
import com.zhuque.secguard.shared.domain.ResourceNotFoundException;
import com.zhuque.secguard.shared.kernel.AuditModule;
import com.zhuque.secguard.shared.kernel.AuditResult;
import com.zhuque.secguard.shared.kernel.FindingStatus;
import com.zhuque.secguard.shared.kernel.FpReasonCategory;
import com.zhuque.secguard.shared.kernel.Severity;
import com.zhuque.secguard.shared.port.AuditLogPort;
import com.zhuque.secguard.shared.port.RepoAssetQueryPort;
import com.zhuque.secguard.shared.security.UserContextHolder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.*;
import java.util.stream.Collectors;

@Service
public class FindingTriageService {

    private final FindingRepository findingRepository;
    private final FpLedgerRepository fpLedgerRepository;
    private final DtsTicketRepository dtsTicketRepository;
    private final DtsSettingsRepository dtsSettingsRepository;
    private final RepoAssetQueryPort repoAssetQueryPort;
    private final AuditLogPort auditLogPort;
    private final GovernanceAuthorizationSupport authSupport;

    public FindingTriageService(
            FindingRepository findingRepository,
            FpLedgerRepository fpLedgerRepository,
            DtsTicketRepository dtsTicketRepository,
            DtsSettingsRepository dtsSettingsRepository,
            RepoAssetQueryPort repoAssetQueryPort,
            AuditLogPort auditLogPort,
            GovernanceAuthorizationSupport authSupport
    ) {
        this.findingRepository = findingRepository;
        this.fpLedgerRepository = fpLedgerRepository;
        this.dtsTicketRepository = dtsTicketRepository;
        this.dtsSettingsRepository = dtsSettingsRepository;
        this.repoAssetQueryPort = repoAssetQueryPort;
        this.auditLogPort = auditLogPort;
        this.authSupport = authSupport;
    }

    public record EnrichedFindingDto(
            String id,
            String repoBranchId,
            String repoName,
            String branch,
            String versionCode,
            String fingerprint,
            String ruleId,
            Severity severity,
            String filePath,
            int startLine,
            int endLine,
            String functionName,
            String message,
            String codeSnippet,
            String agentReasoning,
            FindingStatus status,
            FpReasonCategory fpReasonCategory,
            String triageNote,
            String triagedBy,
            Instant triagedAt,
            String inheritedFromScanId,
            String firstSeenScanId,
            String lastSeenScanId,
            String dtsTicketId,
            Instant createdAt,
            Instant updatedAt,
            String devOwner,
            String dtsProjectKey,
            String dtsDefaultAssignee,
            DtsTicket dtsTicket
    ) {}

    public record FindingsQueryResult(int total, List<EnrichedFindingDto> findings) {}

    @Transactional(readOnly = true)
    public FindingsQueryResult queryFindings(
            String version,
            String repoBranchId,
            String status,
            String severity,
            String ruleId,
            String search,
            int limit
    ) {
        List<Finding> base = (version != null && !version.isBlank())
                ? findingRepository.findByVersionCode(version.trim())
                : findingRepository.findAllOrderByUpdatedDesc();

        List<Finding> filtered = base.stream()
                .filter(f -> repoBranchId == null || repoBranchId.isBlank() || repoBranchId.equals(f.getRepoBranchId()))
                .filter(f -> status == null || status.isBlank() || status.equalsIgnoreCase(f.getStatus().name()))
                .filter(f -> severity == null || severity.isBlank() || severity.equalsIgnoreCase(f.getSeverity().name()))
                .filter(f -> ruleId == null || ruleId.isBlank() || ruleId.equals(f.getRuleId()))
                .filter(f -> {
                    if (search == null || search.isBlank()) return true;
                    String q = search.trim().toLowerCase(Locale.ROOT);
                    return f.getRepoName().toLowerCase(Locale.ROOT).contains(q)
                            || f.getFilePath().toLowerCase(Locale.ROOT).contains(q)
                            || f.getFunctionName().toLowerCase(Locale.ROOT).contains(q)
                            || f.getRuleId().toLowerCase(Locale.ROOT).contains(q)
                            || f.getMessage().toLowerCase(Locale.ROOT).contains(q)
                            || f.getFingerprint().toLowerCase(Locale.ROOT).contains(q);
                })
                .toList();

        int effectiveLimit = Math.min(Math.max(1, limit), 2000);
        Map<String, DtsTicket> ticketMap = dtsTicketRepository.findAllOrderByCreatedDesc().stream()
                .collect(Collectors.toMap(DtsTicket::getId, t -> t, (a, b) -> a));
        Map<String, RepoAssetQueryPort.RepoAssetSnapshot> rbMap = repoAssetQueryPort.findAll().stream()
                .collect(Collectors.toMap(RepoAssetQueryPort.RepoAssetSnapshot::id, r -> r, (a, b) -> a));
        DtsSettings dtsSettings = dtsSettingsRepository.getOrDefault();

        List<EnrichedFindingDto> enriched = filtered.stream().limit(effectiveLimit).map(f -> {
            RepoAssetQueryPort.RepoAssetSnapshot rb = rbMap.get(f.getRepoBranchId());
            DtsTicket ticket = f.getDtsTicketId() != null ? ticketMap.get(f.getDtsTicketId()) : null;
            String devOwner = rb != null ? rb.devOwner() : "未指派";
            return new EnrichedFindingDto(
                    f.getId(), f.getRepoBranchId(), f.getRepoName(), f.getBranch(), f.getVersionCode(),
                    f.getFingerprint(), f.getRuleId(), f.getSeverity(), f.getFilePath(),
                    f.getStartLine(), f.getEndLine(), f.getFunctionName(), f.getMessage(),
                    f.getCodeSnippet(), f.getAgentReasoning(), f.getStatus(), f.getFpReasonCategory(),
                    f.getTriageNote(), f.getTriagedBy(), f.getTriagedAt(), f.getInheritedFromScanId(),
                    f.getFirstSeenScanId(), f.getLastSeenScanId(), f.getDtsTicketId(),
                    f.getCreatedAt(), f.getUpdatedAt(),
                    devOwner,
                    rb != null ? rb.dtsProjectKey() : dtsSettings.getDefaultProjectKey(),
                    rb != null ? rb.dtsDefaultAssignee() : devOwner,
                    ticket
            );
        }).toList();

        return new FindingsQueryResult(filtered.size(), enriched);
    }

    @Transactional
    public Finding triageFinding(
            String findingId,
            String action,
            FpReasonCategory reasonCategory,
            String triageNote,
            String triagedBy
    ) {
        Finding finding = findingRepository.findById(findingId)
                .orElseThrow(() -> new ResourceNotFoundException("扫描问题不存在。"));
        authSupport.requireRepoAccess(
                finding.getRepoBranchId(),
                "FINDING_TRIAGE_DENIED",
                "越权研判安全问题",
                AuditModule.DEFECT,
                "FINDING",
                finding.getId()
        );
        String beforeStatus = finding.getStatus().name();
        String effActor = (triagedBy != null && !triagedBy.isBlank())
                ? triagedBy.trim()
                : UserContextHolder.currentActorOrDefault("安全研判工程师");
        Finding saved = triageCore(finding, action, reasonCategory, triageNote, effActor);

        Map<String, Object> afterState = new LinkedHashMap<>();
        afterState.put("status", saved.getStatus().name());
        afterState.put("fp_reason_category", saved.getFpReasonCategory() != null ? saved.getFpReasonCategory().name() : null);

        auditLogPort.record(AuditLogPort.AuditRecordCommand.withActor(
                effActor,
                UserContextHolder.currentRoleLabel("SECURITY_ENGINEER"),
                "FINDING_TRIAGE",
                "安全问题研判",
                AuditModule.DEFECT,
                "FINDING",
                saved.getId(),
                saved.getRepoName() + " · " + saved.getRuleId(),
                AuditResult.SUCCESS,
                "对问题 " + saved.getId() + " 执行研判动作 " + action + " -> 当前状态 " + saved.getStatus().name(),
                Map.of("status", beforeStatus),
                afterState
        ));
        return saved;
    }

    @Transactional
    public int batchTriage(
            List<String> findingIds,
            String action,
            FpReasonCategory reasonCategory,
            String triageNote,
            String triagedBy
    ) {
        if (findingIds == null || findingIds.isEmpty()) {
            throw new DomainException("请至少选择一条扫描问题。");
        }
        String effActor = (triagedBy != null && !triagedBy.isBlank())
                ? triagedBy.trim()
                : UserContextHolder.currentActorOrDefault("安全研判工程师");
        List<Finding> findingsToMutate = new ArrayList<>();
        for (String id : findingIds) {
            Finding finding = findingRepository.findById(id)
                    .orElseThrow(() -> new ResourceNotFoundException("扫描问题不存在: " + id));
            authSupport.requireRepoAccess(
                    finding.getRepoBranchId(),
                    "FINDING_BATCH_TRIAGE_DENIED",
                    "越权批量研判安全问题",
                    AuditModule.DEFECT,
                    "FINDING",
                    finding.getId()
            );
            findingsToMutate.add(finding);
        }
        int count = 0;
        for (Finding finding : findingsToMutate) {
            triageCore(finding, action, reasonCategory, triageNote, effActor);
            count++;
        }

        Map<String, Object> afterState = new LinkedHashMap<>();
        afterState.put("updated_count", count);
        afterState.put("action", action);
        afterState.put("fp_reason_category", reasonCategory != null ? reasonCategory.name() : null);

        auditLogPort.record(AuditLogPort.AuditRecordCommand.withActor(
                effActor,
                UserContextHolder.currentRoleLabel("SECURITY_ENGINEER"),
                "FINDING_BATCH_TRIAGE",
                "批量研判安全问题",
                AuditModule.DEFECT,
                "FINDING_BATCH",
                "batch-" + count,
                "批量研判 (" + count + " 条)",
                AuditResult.SUCCESS,
                "批量执行研判动作 " + action + "，共更新 " + count + " 条问题",
                null,
                afterState
        ));
        return count;
    }

    private Finding triageCore(
            Finding finding,
            String action,
            FpReasonCategory reasonCategory,
            String triageNote,
            String effActor
    ) {
        Instant now = Instant.now();
        if ("CONFIRM_TP".equalsIgnoreCase(action)) {
            finding.confirmTruePositive(triageNote, effActor, now);
        } else if ("MARK_FP".equalsIgnoreCase(action)) {
            finding.markFalsePositive(reasonCategory, triageNote, effActor, now);
            Optional<FpLedgerEntry> existingLedger =
                    fpLedgerRepository.findByRepoNameAndFingerprint(finding.getRepoName(), finding.getFingerprint());
            if (existingLedger.isPresent()) {
                FpLedgerEntry entry = existingLedger.get();
                entry.updateFromTriage(finding.getFpReasonCategory(), finding.getTriageNote(), finding.getTriagedBy(), finding.getLastSeenScanId());
                fpLedgerRepository.save(entry);
            } else {
                fpLedgerRepository.save(FpLedgerEntry.fromFinding(finding, now));
            }
        } else if ("REOPEN".equalsIgnoreCase(action)) {
            finding.reopen(triageNote, effActor, now);
        } else {
            throw new DomainException("不支持的研判动作: " + action);
        }
        return findingRepository.save(finding);
    }
}
