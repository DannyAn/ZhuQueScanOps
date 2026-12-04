package com.zhuque.secguard.orchestration.infrastructure.persistence.jpa;

import com.zhuque.secguard.orchestration.infrastructure.persistence.entity.ScanScheduleJpaEntity;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.time.Instant;
import java.util.List;

public interface SpringDataScanScheduleRepository extends JpaRepository<ScanScheduleJpaEntity, String> {

    List<ScanScheduleJpaEntity> findAllByOrderByCreatedAtDesc();

    List<ScanScheduleJpaEntity> findByVersionCodeOrderByCreatedAtDesc(String versionCode);

    List<ScanScheduleJpaEntity> findByEnabledTrue();

    /**
     * Atomic conditional slot reservation preventing duplicate triggers within the same minute
     * across horizontal replicas or restarts.
     */
    @Modifying
    @Query("""
            update ScanScheduleJpaEntity s
            set s.lastTriggeredSlot = :slotKey,
                s.lastRunAt = :now,
                s.nextRunAt = :nextRunAt,
                s.updatedAt = :now
            where s.id = :id
              and s.enabled = true
              and (s.lastTriggeredSlot is null or s.lastTriggeredSlot <> :slotKey)
            """)
    int tryClaimSlot(
            @Param("id") String id,
            @Param("slotKey") String slotKey,
            @Param("now") Instant now,
            @Param("nextRunAt") Instant nextRunAt
    );
}
