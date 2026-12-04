package com.zhuque.secguard.governance.infrastructure.persistence.adapter;

import com.zhuque.secguard.governance.domain.model.finding.FpLedgerEntry;
import com.zhuque.secguard.governance.domain.repository.FpLedgerRepository;
import com.zhuque.secguard.governance.infrastructure.persistence.entity.FpLedgerJpaEntity;
import com.zhuque.secguard.governance.infrastructure.persistence.jpa.SpringDataFpLedgerRepository;
import com.zhuque.secguard.shared.kernel.FpReasonCategory;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;

@Repository
public class JpaFpLedgerRepositoryAdapter implements FpLedgerRepository {

    private final SpringDataFpLedgerRepository jpaRepo;

    public JpaFpLedgerRepositoryAdapter(SpringDataFpLedgerRepository jpaRepo) {
        this.jpaRepo = jpaRepo;
    }

    @Override
    public List<FpLedgerEntry> findAllOrderByCreatedDesc() {
        return jpaRepo.findAllByOrderByCreatedAtDesc().stream().map(this::toDomain).toList();
    }

    @Override
    public Optional<FpLedgerEntry> findByRepoNameAndFingerprint(String repoName, String fingerprint) {
        return jpaRepo.findByRepoNameAndFingerprint(repoName, fingerprint).map(this::toDomain);
    }

    @Override
    public FpLedgerEntry save(FpLedgerEntry d) {
        FpLedgerJpaEntity e = new FpLedgerJpaEntity();
        e.setId(d.getId());
        e.setRepoName(d.getRepoName());
        e.setBranch(d.getBranch());
        e.setFingerprint(d.getFingerprint());
        e.setRuleId(d.getRuleId());
        e.setFilePath(d.getFilePath());
        e.setFunctionName(d.getFunctionName());
        e.setFpReasonCategory(d.getFpReasonCategory().getCode());
        e.setTriageNote(d.getTriageNote());
        e.setTriagedBy(d.getTriagedBy());
        e.setSourceScanId(d.getSourceScanId());
        e.setHitCount(d.getHitCount());
        e.setCreatedAt(d.getCreatedAt());
        e.setLastInheritedAt(d.getLastInheritedAt());
        return toDomain(jpaRepo.save(e));
    }

    @Override
    public long count() {
        return jpaRepo.count();
    }

    private FpLedgerEntry toDomain(FpLedgerJpaEntity e) {
        return new FpLedgerEntry(
                e.getId(), e.getRepoName(), e.getBranch(), e.getFingerprint(), e.getRuleId(),
                e.getFilePath(), e.getFunctionName(), FpReasonCategory.fromCode(e.getFpReasonCategory()),
                e.getTriageNote(), e.getTriagedBy(), e.getSourceScanId(), e.getHitCount(),
                e.getCreatedAt(), e.getLastInheritedAt()
        );
    }
}
