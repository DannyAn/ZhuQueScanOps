package com.zhuque.secguard.asset.infrastructure.persistence.jpa;

import com.zhuque.secguard.asset.infrastructure.persistence.entity.VersionInheritanceJpaEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;

public interface SpringDataVersionInheritanceRepository extends JpaRepository<VersionInheritanceJpaEntity, String> {
    List<VersionInheritanceJpaEntity> findAllByOrderByCreatedAtDesc();
}
