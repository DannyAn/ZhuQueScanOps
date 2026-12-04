package com.zhuque.secguard.governance.infrastructure.persistence.jpa;

import com.zhuque.secguard.governance.infrastructure.persistence.entity.DtsTicketJpaEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.Collection;
import java.util.List;

public interface SpringDataDtsTicketRepository extends JpaRepository<DtsTicketJpaEntity, String> {
    List<DtsTicketJpaEntity> findAllByOrderByCreatedAtDesc();
    List<DtsTicketJpaEntity> findByRepoBranchIdIn(Collection<String> repoBranchIds);
}
