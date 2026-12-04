package com.zhuque.secguard.governance.application;

import com.zhuque.secguard.governance.domain.model.dts.DtsSettings;
import com.zhuque.secguard.governance.domain.model.dts.DtsTicket;
import com.zhuque.secguard.governance.domain.model.finding.Finding;
import com.zhuque.secguard.governance.domain.port.ExternalDtsGateway;
import com.zhuque.secguard.governance.domain.repository.DtsSettingsRepository;
import com.zhuque.secguard.governance.domain.repository.DtsTicketRepository;
import com.zhuque.secguard.governance.domain.repository.FindingRepository;
import com.zhuque.secguard.shared.domain.DomainException;
import com.zhuque.secguard.shared.domain.ResourceNotFoundException;
import com.zhuque.secguard.shared.kernel.AuditModule;
import com.zhuque.secguard.shared.kernel.AuditResult;
import com.zhuque.secguard.shared.kernel.DtsTicketStatus;
import com.zhuque.secguard.shared.kernel.FindingStatus;
import com.zhuque.secguard.shared.port.AuditLogPort;
import com.zhuque.secguard.shared.port.GovernanceQueryPort;
import com.zhuque.secguard.shared.port.RepoAssetQueryPort;
import com.zhuque.secguard.shared.security.SecretCipher;
import com.zhuque.secguard.shared.security.UserContextHolder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

@Service
public class DtsTicketService {

    private final DtsTicketRepository dtsTicketRepository;
    private final DtsSettingsRepository dtsSettingsRepository;
    private final FindingRepository findingRepository;
    private final RepoAssetQueryPort repoAssetQueryPort;
    private final ExternalDtsGateway externalDtsGateway;
    private final SecretCipher secretCipher;
    private final AuditLogPort auditLogPort;
    private final GovernanceAuthorizationSupport authSupport;

    public DtsTicketService(
            DtsTicketRepository dtsTicketRepository,
            DtsSettingsRepository dtsSettingsRepository,
            FindingRepository findingRepository,
            RepoAssetQueryPort repoAssetQueryPort,
            ExternalDtsGateway externalDtsGateway,
            SecretCipher secretCipher,
            AuditLogPort auditLogPort,
            GovernanceAuthorizationSupport authSupport
    ) {
        this.dtsTicketRepository = dtsTicketRepository;
        this.dtsSettingsRepository = dtsSettingsRepository;
        this.findingRepository = findingRepository;
        this.repoAssetQueryPort = repoAssetQueryPort;
        this.externalDtsGateway = externalDtsGateway;
        this.secretCipher = secretCipher;
        this.auditLogPort = auditLogPort;
        this.authSupport = authSupport;
    }

    @Transactional(readOnly = true)
    public List<DtsTicket> listTickets(String version, String status) {
        return dtsTicketRepository.findAllOrderByCreatedDesc().stream()
                .filter(t -> version == null || version.isBlank() || version.equals(t.getVersionCode()))
                .filter(t -> status == null || status.isBlank() || status.equalsIgnoreCase(t.getStatus().name()))
                .toList();
    }

    @Transactional
    public DtsTicket createTicket(
            String findingId,
            String assignee,
            String projectKey,
            String priority,
            String title,
            String description,
            String reporter
    ) {
        DtsTicket saved = createTicketCore(findingId, assignee, projectKey, priority, title, description, reporter);
        auditLogPort.record(AuditLogPort.AuditRecordCommand.withActor(
                saved.getReporter(),
                UserContextHolder.currentRoleLabel("ADMIN"),
                "DTS_TICKET_CREATE",
                "创建 DTS 缺陷单",
                AuditModule.DEFECT,
                "DTS_TICKET",
                saved.getId(),
                saved.getTicketKey(),
                AuditResult.SUCCESS,
                "为问题 " + findingId + " 创建 DTS 缺陷单 " + saved.getTicketKey() + "（指派：" + saved.getAssignee() + "）",
                null,
                Map.of(
                        "ticket_key", saved.getTicketKey(),
                        "priority", saved.getPriority(),
                        "assignee", saved.getAssignee()
                )
        ));
        return saved;
    }

    @Transactional
    public List<DtsTicket> batchCreateTickets(
            List<String> findingIds,
            String assignee,
            String projectKey,
            String priority,
            String reporter
    ) {
        if (findingIds == null || findingIds.isEmpty()) {
            throw new DomainException("请至少选择一条待提单问题。");
        }
        for (String id : findingIds) {
            findingRepository.findById(id).ifPresent(f -> authSupport.requireRepoAccess(
                    f.getRepoBranchId(),
                    "DTS_TICKET_BATCH_CREATE_DENIED",
                    "越权批量创建 DTS 缺陷单",
                    AuditModule.DEFECT,
                    "FINDING",
                    f.getId()
            ));
        }
        List<DtsTicket> created = new ArrayList<>();
        for (String id : findingIds) {
            try {
                created.add(createTicketCore(id, assignee, projectKey, priority, null, null, reporter));
            } catch (Exception ignored) {
                // skip invalid or already ticketed findings
            }
        }
        if (!created.isEmpty()) {
            String actor = (reporter != null && !reporter.isBlank())
                    ? reporter.trim()
                    : UserContextHolder.currentActorOrDefault("安全治理管理员");
            auditLogPort.record(AuditLogPort.AuditRecordCommand.withActor(
                    actor,
                    UserContextHolder.currentRoleLabel("ADMIN"),
                    "DTS_TICKET_BATCH_CREATE",
                    "批量创建 DTS 缺陷单",
                    AuditModule.DEFECT,
                    "DTS_TICKET_BATCH",
                    "dts-batch-" + created.size(),
                    "批量提单 (" + created.size() + " 张)",
                    AuditResult.SUCCESS,
                    "批量提交 DTS 缺陷单 " + created.size() + " 张",
                    null,
                    Map.of("created_count", created.size())
            ));
        }
        return created;
    }

    @Transactional
    public DtsTicket updateTicket(String id, DtsTicketStatus status, String assignee) {
        DtsTicket ticket = dtsTicketRepository.findById(id)
                .orElseThrow(() -> new ResourceNotFoundException("DTS ticket not found."));
        authSupport.requireRepoAccess(
                ticket.getRepoBranchId(),
                "DTS_TICKET_UPDATE_DENIED",
                "越权更新 DTS 缺陷单状态",
                AuditModule.DEFECT,
                "DTS_TICKET",
                ticket.getId()
        );
        Map<String, Object> beforeState = Map.of(
                "status", ticket.getStatus().name(),
                "assignee", ticket.getAssignee()
        );
        Instant now = Instant.now();
        ticket.update(status, assignee, now);
        DtsTicket saved = dtsTicketRepository.save(ticket);

        if (status == DtsTicketStatus.RESOLVED || status == DtsTicketStatus.CLOSED) {
            findingRepository.findById(saved.getFindingId()).ifPresent(finding -> {
                if (finding.getStatus() == FindingStatus.CONFIRMED_TP) {
                    finding.markFixed(now);
                    findingRepository.save(finding);
                }
            });
        }
        auditLogPort.record(AuditLogPort.AuditRecordCommand.success(
                "DTS_TICKET_UPDATE",
                "更新 DTS 问题单状态",
                AuditModule.DEFECT,
                "DTS_TICKET",
                saved.getId(),
                saved.getTicketKey(),
                "更新 DTS 单据 " + saved.getTicketKey() + " 状态为 " + saved.getStatus().name() + "（指派：" + saved.getAssignee() + "）",
                beforeState,
                Map.of(
                        "status", saved.getStatus().name(),
                        "assignee", saved.getAssignee()
                )
        ));
        return saved;
    }

    @Transactional
    public GovernanceQueryPort.DtsSettingsView updateSettings(
            String apiBaseUrl,
            String defaultProjectKey,
            String rawApiToken,
            Boolean autoSubmitEnabled,
            String webhookMode
    ) {
        authSupport.requireSystemAdmin(
                "DTS_SETTINGS_UPDATE_DENIED",
                "越权修改 DTS 集成配置",
                AuditModule.SYSTEM,
                "DTS_SETTINGS",
                "1",
                "DTS 系统配置",
                "仅系统管理员 (ADMIN) 可修改 DTS 系统集成配置"
        );
        DtsSettings settings = dtsSettingsRepository.getOrDefault();
        Map<String, Object> beforeState = Map.of(
                "api_base_url", settings.getApiBaseUrl(),
                "default_project_key", settings.getDefaultProjectKey(),
                "auto_submit_enabled", settings.isAutoSubmitEnabled(),
                "webhook_mode", settings.getWebhookMode()
        );
        settings.update(apiBaseUrl, defaultProjectKey, rawApiToken, autoSubmitEnabled, webhookMode, secretCipher, Instant.now());
        DtsSettings saved = dtsSettingsRepository.save(settings);

        Map<String, Object> afterState = new LinkedHashMap<>();
        afterState.put("api_base_url", saved.getApiBaseUrl());
        afterState.put("default_project_key", saved.getDefaultProjectKey());
        afterState.put("auto_submit_enabled", saved.isAutoSubmitEnabled());
        afterState.put("webhook_mode", saved.getWebhookMode());
        afterState.put("token_rotated", rawApiToken != null && !rawApiToken.isBlank());

        auditLogPort.record(AuditLogPort.AuditRecordCommand.success(
                "DTS_SETTINGS_UPDATE",
                "更新 DTS 系统集成配置",
                AuditModule.SYSTEM,
                "DTS_SETTINGS",
                "1",
                saved.getDefaultProjectKey(),
                "更新 DTS 集成配置（模式：" + saved.getWebhookMode() + "，自动提单：" + saved.isAutoSubmitEnabled() + "）",
                beforeState,
                afterState
        ));

        return new GovernanceQueryPort.DtsSettingsView(
                saved.getApiBaseUrl(),
                saved.getDefaultProjectKey(),
                saved.getMaskedApiToken(),
                saved.isAutoSubmitEnabled(),
                saved.getWebhookMode(),
                saved.getUpdatedAt()
        );
    }

    private DtsTicket createTicketCore(
            String findingId,
            String assignee,
            String projectKey,
            String priority,
            String title,
            String description,
            String reporter
    ) {
        Finding finding = findingRepository.findById(findingId)
                .orElseThrow(() -> new ResourceNotFoundException("关联的扫描问题不存在。"));
        authSupport.requireRepoAccess(
                finding.getRepoBranchId(),
                "DTS_TICKET_CREATE_DENIED",
                "越权创建 DTS 缺陷单",
                AuditModule.DEFECT,
                "FINDING",
                finding.getId()
        );
        if (finding.getDtsTicketId() != null) {
            return dtsTicketRepository.findById(finding.getDtsTicketId())
                    .orElseThrow(() -> new DomainException("关联 DTS 单据已存在。"));
        }

        RepoAssetQueryPort.RepoAssetSnapshot rb = repoAssetQueryPort.findById(finding.getRepoBranchId()).orElse(null);
        DtsSettings settings = dtsSettingsRepository.getOrDefault();
        String effProjectKey = (projectKey != null && !projectKey.isBlank())
                ? projectKey.trim()
                : (rb != null ? rb.dtsProjectKey() : settings.getDefaultProjectKey());
        String effAssignee = (assignee != null && !assignee.isBlank())
                ? assignee.trim()
                : (rb != null ? rb.dtsDefaultAssignee() : "待指派");

        Instant now = Instant.now();
        String effReporter = (reporter != null && !reporter.isBlank())
                ? reporter.trim()
                : UserContextHolder.currentActorOrDefault("安全治理平台");
        DtsTicket ticket = DtsTicket.createForFinding(
                finding, effProjectKey, effAssignee, effReporter, priority, title, description, now
        );
        DtsTicket saved = dtsTicketRepository.save(ticket);
        finding.attachDtsTicket(saved.getId(), now);
        findingRepository.save(finding);

        externalDtsGateway.dispatchIfConfigured(saved, settings);
        return saved;
    }
}
