package com.zhuque.secguard.governance.infrastructure.persistence.jpa;

import com.zhuque.secguard.governance.infrastructure.persistence.entity.FpLedgerJpaEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;

public interface SpringDataFpLedgerRepository extends JpaRepository<FpLedgerJpaEntity, String> {
    List<FpLedgerJpaEntity> findAllByOrderByCreatedAtDesc();
    Optional<FpLedgerJpaEntity> findByRepoNameAndFingerprint(String repoName, String fingerprint);
}
