package com.zhuque.secguard.governance.infrastructure.persistence.jpa;

import com.zhuque.secguard.governance.infrastructure.persistence.entity.DtsSettingsJpaEntity;
import org.springframework.data.jpa.repository.JpaRepository;

public interface SpringDataDtsSettingsRepository extends JpaRepository<DtsSettingsJpaEntity, Short> {
}
