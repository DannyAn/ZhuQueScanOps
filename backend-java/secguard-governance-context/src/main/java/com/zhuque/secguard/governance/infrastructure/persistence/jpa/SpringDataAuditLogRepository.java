package com.zhuque.secguard.governance.infrastructure.persistence.jpa;

import com.zhuque.secguard.governance.infrastructure.persistence.entity.AuditLogJpaEntity;
import com.zhuque.secguard.shared.kernel.AuditResult;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.JpaSpecificationExecutor;

import java.time.Instant;

public interface SpringDataAuditLogRepository
        extends JpaRepository<AuditLogJpaEntity, String>, JpaSpecificationExecutor<AuditLogJpaEntity> {

    long countByResult(AuditResult result);

    long countByCreatedAtGreaterThanEqual(Instant since);
}
