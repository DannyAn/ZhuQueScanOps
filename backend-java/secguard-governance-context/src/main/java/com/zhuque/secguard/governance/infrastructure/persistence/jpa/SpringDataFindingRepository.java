package com.zhuque.secguard.governance.infrastructure.persistence.jpa;

import com.zhuque.secguard.governance.infrastructure.persistence.entity.FindingJpaEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.Collection;
import java.util.List;
import java.util.Optional;

public interface SpringDataFindingRepository extends JpaRepository<FindingJpaEntity, String> {
    List<FindingJpaEntity> findAllByOrderByUpdatedAtDesc();
    List<FindingJpaEntity> findByVersionCodeOrderByUpdatedAtDesc(String versionCode);
    List<FindingJpaEntity> findByRepoBranchId(String repoBranchId);
    List<FindingJpaEntity> findByRepoBranchIdIn(Collection<String> repoBranchIds);
    Optional<FindingJpaEntity> findByRepoBranchIdAndFingerprint(String repoBranchId, String fingerprint);
}
