package com.zhuque.secguard.governance.infrastructure.persistence.adapter;

import com.zhuque.secguard.governance.domain.model.scan.ScanRun;
import com.zhuque.secguard.governance.domain.repository.ScanRunRepository;
import com.zhuque.secguard.governance.infrastructure.persistence.entity.ScanRunJpaEntity;
import com.zhuque.secguard.governance.infrastructure.persistence.jpa.SpringDataScanRunRepository;
import org.springframework.stereotype.Repository;

import java.util.List;

@Repository
public class JpaScanRunRepositoryAdapter implements ScanRunRepository {

    private final SpringDataScanRunRepository jpaRepo;

    public JpaScanRunRepositoryAdapter(SpringDataScanRunRepository jpaRepo) {
        this.jpaRepo = jpaRepo;
    }

    @Override
    public List<ScanRun> findAllOrderByCreatedDesc() {
        return jpaRepo.findAllByOrderByCreatedAtDesc().stream().map(this::toDomain).toList();
    }

    @Override
    public List<ScanRun> findByVersionCodeOrderByCreatedDesc(String versionCode) {
        return jpaRepo.findByVersionCodeOrderByCreatedAtDesc(versionCode).stream().map(this::toDomain).toList();
    }

    @Override
    public ScanRun save(ScanRun d) {
        ScanRunJpaEntity e = new ScanRunJpaEntity();
        e.setId(d.getId());
        e.setRepoBranchId(d.getRepoBranchId());
        e.setRepoName(d.getRepoName());
        e.setBranch(d.getBranch());
        e.setVersionCode(d.getVersionCode());
        e.setCommitSha(d.getCommitSha());
        e.setPreviousCommitSha(d.getPreviousCommitSha());
        e.setTriggerMode(d.getTriggerMode());
        e.setStatus(d.getStatus());
        e.setTotalReported(d.getTotalReported());
        e.setNewOpenCount(d.getNewOpenCount());
        e.setInheritedFpCount(d.getInheritedFpCount());
        e.setFixedCount(d.getFixedCount());
        e.setAutoDtsCount(d.getAutoDtsCount());
        e.setDurationMs(d.getDurationMs());
        e.setSummaryNote(d.getSummaryNote());
        e.setCreatedAt(d.getCreatedAt());
        return toDomain(jpaRepo.save(e));
    }

    private ScanRun toDomain(ScanRunJpaEntity e) {
        return new ScanRun(
                e.getId(), e.getRepoBranchId(), e.getRepoName(), e.getBranch(), e.getVersionCode(),
                e.getCommitSha(), e.getPreviousCommitSha(), e.getTriggerMode(), e.getStatus(),
                e.getTotalReported(), e.getNewOpenCount(), e.getInheritedFpCount(), e.getFixedCount(),
                e.getAutoDtsCount(), e.getDurationMs(), e.getSummaryNote(), e.getCreatedAt()
        );
    }
}
