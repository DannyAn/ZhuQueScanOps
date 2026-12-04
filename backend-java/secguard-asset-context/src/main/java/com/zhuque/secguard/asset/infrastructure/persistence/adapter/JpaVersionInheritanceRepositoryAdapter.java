package com.zhuque.secguard.asset.infrastructure.persistence.adapter;

import com.zhuque.secguard.asset.domain.model.inheritance.VersionInheritanceRecord;
import com.zhuque.secguard.asset.domain.repository.VersionInheritanceRepository;
import com.zhuque.secguard.asset.infrastructure.persistence.entity.VersionInheritanceJpaEntity;
import com.zhuque.secguard.asset.infrastructure.persistence.jpa.SpringDataVersionInheritanceRepository;
import org.springframework.stereotype.Repository;

import java.util.List;

@Repository
public class JpaVersionInheritanceRepositoryAdapter implements VersionInheritanceRepository {

    private final SpringDataVersionInheritanceRepository jpaRepo;

    public JpaVersionInheritanceRepositoryAdapter(SpringDataVersionInheritanceRepository jpaRepo) {
        this.jpaRepo = jpaRepo;
    }

    @Override
    public List<VersionInheritanceRecord> findAllOrderByCreatedDesc() {
        return jpaRepo.findAllByOrderByCreatedAtDesc().stream().map(this::toDomain).toList();
    }

    @Override
    public VersionInheritanceRecord save(VersionInheritanceRecord d) {
        VersionInheritanceJpaEntity e = new VersionInheritanceJpaEntity();
        e.setId(d.getId());
        e.setSourceVersion(d.getSourceVersion());
        e.setTargetVersion(d.getTargetVersion());
        e.setTotalRequested(d.getTotalRequested());
        e.setCreatedCount(d.getCreatedCount());
        e.setFailedCount(d.getFailedCount());
        e.setStatus(d.getStatus());
        e.setCreatedBy(d.getCreatedBy());
        e.setResults(d.getResults());
        e.setCreatedAt(d.getCreatedAt());
        return toDomain(jpaRepo.save(e));
    }

    private VersionInheritanceRecord toDomain(VersionInheritanceJpaEntity e) {
        return new VersionInheritanceRecord(
                e.getId(), e.getSourceVersion(), e.getTargetVersion(), e.getTotalRequested(),
                e.getCreatedCount(), e.getFailedCount(), e.getStatus(), e.getCreatedBy(),
                e.getCreatedAt(), e.getResults()
        );
    }
}
