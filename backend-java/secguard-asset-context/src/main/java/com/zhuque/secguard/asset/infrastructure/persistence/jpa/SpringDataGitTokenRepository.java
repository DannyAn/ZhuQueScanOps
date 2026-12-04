package com.zhuque.secguard.asset.infrastructure.persistence.jpa;

import com.zhuque.secguard.asset.infrastructure.persistence.entity.GitTokenJpaEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;

public interface SpringDataGitTokenRepository extends JpaRepository<GitTokenJpaEntity, String> {
    List<GitTokenJpaEntity> findAllByOrderByCreatedAtDesc();
}
