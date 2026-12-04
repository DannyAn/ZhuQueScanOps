package com.zhuque.secguard.governance.infrastructure.persistence.adapter;

import com.zhuque.secguard.governance.domain.model.finding.Finding;
import com.zhuque.secguard.governance.domain.repository.FindingRepository;
import com.zhuque.secguard.governance.infrastructure.persistence.entity.FindingJpaEntity;
import com.zhuque.secguard.governance.infrastructure.persistence.jpa.SpringDataFindingRepository;
import com.zhuque.secguard.shared.kernel.FpReasonCategory;
import org.springframework.stereotype.Repository;

import java.util.Collection;
import java.util.List;
import java.util.Optional;

@Repository
public class JpaFindingRepositoryAdapter implements FindingRepository {

    private final SpringDataFindingRepository jpaRepo;

    public JpaFindingRepositoryAdapter(SpringDataFindingRepository jpaRepo) {
        this.jpaRepo = jpaRepo;
    }

    @Override
    public List<Finding> findAllOrderByUpdatedDesc() {
        return jpaRepo.findAllByOrderByUpdatedAtDesc().stream().map(this::toDomain).toList();
    }

    @Override
    public List<Finding> findByVersionCode(String versionCode) {
        return jpaRepo.findByVersionCodeOrderByUpdatedAtDesc(versionCode).stream().map(this::toDomain).toList();
    }

    @Override
    public List<Finding> findByRepoBranchId(String repoBranchId) {
        return jpaRepo.findByRepoBranchId(repoBranchId).stream().map(this::toDomain).toList();
    }

    @Override
    public List<Finding> findByRepoBranchIdIn(Collection<String> repoBranchIds) {
        if (repoBranchIds == null || repoBranchIds.isEmpty()) return List.of();
        return jpaRepo.findByRepoBranchIdIn(repoBranchIds).stream().map(this::toDomain).toList();
    }

    @Override
    public Optional<Finding> findById(String id) {
        return jpaRepo.findById(id).map(this::toDomain);
    }

    @Override
    public Optional<Finding> findByRepoBranchIdAndFingerprint(String repoBranchId, String fingerprint) {
        return jpaRepo.findByRepoBranchIdAndFingerprint(repoBranchId, fingerprint).map(this::toDomain);
    }

    @Override
    public Finding save(Finding finding) {
        return toDomain(jpaRepo.save(toEntity(finding)));
    }

    @Override
    public List<Finding> saveAll(List<Finding> findings) {
        return jpaRepo.saveAll(findings.stream().map(this::toEntity).toList())
                .stream().map(this::toDomain).toList();
    }

    private Finding toDomain(FindingJpaEntity e) {
        return new Finding(
                e.getId(), e.getRepoBranchId(), e.getRepoName(), e.getBranch(), e.getVersionCode(),
                e.getFingerprint(), e.getRuleId(), e.getSeverity(), e.getFilePath(),
                e.getStartLine(), e.getEndLine(), e.getFunctionName(), e.getMessage(),
                e.getCodeSnippet(), e.getAgentReasoning(), e.getStatus(),
                e.getFpReasonCategory() != null ? FpReasonCategory.fromCode(e.getFpReasonCategory()) : null,
                e.getTriageNote(), e.getTriagedBy(), e.getTriagedAt(),
                e.getInheritedFromScanId(), e.getFirstSeenScanId(), e.getLastSeenScanId(),
                e.getDtsTicketId(), e.getCreatedAt(), e.getUpdatedAt()
        );
    }

    private FindingJpaEntity toEntity(Finding d) {
        FindingJpaEntity e = new FindingJpaEntity();
        e.setId(d.getId());
        e.setRepoBranchId(d.getRepoBranchId());
        e.setRepoName(d.getRepoName());
        e.setBranch(d.getBranch());
        e.setVersionCode(d.getVersionCode());
        e.setFingerprint(d.getFingerprint());
        e.setRuleId(d.getRuleId());
        e.setSeverity(d.getSeverity());
        e.setFilePath(d.getFilePath());
        e.setStartLine(d.getStartLine());
        e.setEndLine(d.getEndLine());
        e.setFunctionName(d.getFunctionName());
        e.setMessage(d.getMessage());
        e.setCodeSnippet(d.getCodeSnippet());
        e.setAgentReasoning(d.getAgentReasoning());
        e.setStatus(d.getStatus());
        e.setFpReasonCategory(d.getFpReasonCategory() != null ? d.getFpReasonCategory().getCode() : null);
        e.setTriageNote(d.getTriageNote());
        e.setTriagedBy(d.getTriagedBy());
        e.setTriagedAt(d.getTriagedAt());
        e.setInheritedFromScanId(d.getInheritedFromScanId());
        e.setFirstSeenScanId(d.getFirstSeenScanId());
        e.setLastSeenScanId(d.getLastSeenScanId());
        e.setDtsTicketId(d.getDtsTicketId());
        e.setCreatedAt(d.getCreatedAt());
        e.setUpdatedAt(d.getUpdatedAt());
        return e;
    }
}
