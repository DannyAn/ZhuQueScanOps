package com.zhuque.secguard.governance.infrastructure.persistence.adapter;

import com.zhuque.secguard.governance.domain.model.dts.DtsSettings;
import com.zhuque.secguard.governance.domain.model.dts.DtsTicket;
import com.zhuque.secguard.governance.domain.repository.DtsSettingsRepository;
import com.zhuque.secguard.governance.domain.repository.DtsTicketRepository;
import com.zhuque.secguard.governance.infrastructure.persistence.entity.DtsSettingsJpaEntity;
import com.zhuque.secguard.governance.infrastructure.persistence.entity.DtsTicketJpaEntity;
import com.zhuque.secguard.governance.infrastructure.persistence.jpa.SpringDataDtsSettingsRepository;
import com.zhuque.secguard.governance.infrastructure.persistence.jpa.SpringDataDtsTicketRepository;
import org.springframework.stereotype.Repository;

import java.util.Collection;
import java.util.List;
import java.util.Optional;

@Repository
public class JpaDtsRepositoryAdapter implements DtsTicketRepository, DtsSettingsRepository {

    private final SpringDataDtsTicketRepository ticketJpa;
    private final SpringDataDtsSettingsRepository settingsJpa;

    public JpaDtsRepositoryAdapter(
            SpringDataDtsTicketRepository ticketJpa,
            SpringDataDtsSettingsRepository settingsJpa
    ) {
        this.ticketJpa = ticketJpa;
        this.settingsJpa = settingsJpa;
    }

    @Override
    public List<DtsTicket> findAllOrderByCreatedDesc() {
        return ticketJpa.findAllByOrderByCreatedAtDesc().stream().map(this::toDomain).toList();
    }

    @Override
    public List<DtsTicket> findByRepoBranchIdIn(Collection<String> repoBranchIds) {
        if (repoBranchIds == null || repoBranchIds.isEmpty()) return List.of();
        return ticketJpa.findByRepoBranchIdIn(repoBranchIds).stream().map(this::toDomain).toList();
    }

    @Override
    public Optional<DtsTicket> findById(String id) {
        return ticketJpa.findById(id).map(this::toDomain);
    }

    @Override
    public DtsTicket save(DtsTicket d) {
        DtsTicketJpaEntity e = new DtsTicketJpaEntity();
        e.setId(d.getId());
        e.setTicketKey(d.getTicketKey());
        e.setFindingId(d.getFindingId());
        e.setRepoBranchId(d.getRepoBranchId());
        e.setRepoName(d.getRepoName());
        e.setBranch(d.getBranch());
        e.setVersionCode(d.getVersionCode());
        e.setProjectKey(d.getProjectKey());
        e.setAssignee(d.getAssignee());
        e.setReporter(d.getReporter());
        e.setPriority(d.getPriority());
        e.setStatus(d.getStatus());
        e.setTitle(d.getTitle());
        e.setDescription(d.getDescription());
        e.setRuleId(d.getRuleId());
        e.setFilePath(d.getFilePath());
        e.setStartLine(d.getStartLine());
        e.setCreatedAt(d.getCreatedAt());
        e.setUpdatedAt(d.getUpdatedAt());
        return toDomain(ticketJpa.save(e));
    }

    @Override
    public DtsSettings getOrDefault() {
        return settingsJpa.findById((short) 1)
                .map(e -> new DtsSettings(
                        e.getApiBaseUrl(), e.getDefaultProjectKey(), e.getMaskedApiToken(),
                        e.getEncryptedApiToken(), e.isAutoSubmitEnabled(), e.getWebhookMode(), e.getUpdatedAt()
                ))
                .orElseGet(() -> save(DtsSettings.defaultSettings()));
    }

    @Override
    public DtsSettings save(DtsSettings d) {
        DtsSettingsJpaEntity e = new DtsSettingsJpaEntity();
        e.setId((short) 1);
        e.setApiBaseUrl(d.getApiBaseUrl());
        e.setDefaultProjectKey(d.getDefaultProjectKey());
        e.setMaskedApiToken(d.getMaskedApiToken());
        e.setEncryptedApiToken(d.getEncryptedApiToken());
        e.setAutoSubmitEnabled(d.isAutoSubmitEnabled());
        e.setWebhookMode(d.getWebhookMode());
        e.setUpdatedAt(d.getUpdatedAt());
        DtsSettingsJpaEntity saved = settingsJpa.save(e);
        return new DtsSettings(
                saved.getApiBaseUrl(), saved.getDefaultProjectKey(), saved.getMaskedApiToken(),
                saved.getEncryptedApiToken(), saved.isAutoSubmitEnabled(), saved.getWebhookMode(), saved.getUpdatedAt()
        );
    }

    private DtsTicket toDomain(DtsTicketJpaEntity e) {
        return new DtsTicket(
                e.getId(), e.getTicketKey(), e.getFindingId(), e.getRepoBranchId(),
                e.getRepoName(), e.getBranch(), e.getVersionCode(), e.getProjectKey(),
                e.getAssignee(), e.getReporter(), e.getPriority(), e.getStatus(),
                e.getTitle(), e.getDescription(), e.getRuleId(), e.getFilePath(),
                e.getStartLine(), e.getCreatedAt(), e.getUpdatedAt()
        );
    }
}
