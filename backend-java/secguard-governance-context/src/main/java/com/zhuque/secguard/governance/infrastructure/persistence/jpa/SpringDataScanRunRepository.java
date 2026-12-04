package com.zhuque.secguard.governance.infrastructure.persistence.jpa;

import com.zhuque.secguard.governance.infrastructure.persistence.entity.ScanRunJpaEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;

public interface SpringDataScanRunRepository extends JpaRepository<ScanRunJpaEntity, String> {
    List<ScanRunJpaEntity> findAllByOrderByCreatedAtDesc();
    List<ScanRunJpaEntity> findByVersionCodeOrderByCreatedAtDesc(String versionCode);
}
