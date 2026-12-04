package com.zhuque.secguard.orchestration.infrastructure.persistence.jpa;

import com.zhuque.secguard.orchestration.infrastructure.persistence.entity.ScanTaskJpaEntity;
import com.zhuque.secguard.shared.kernel.ScanTaskStatus;
import jakarta.persistence.LockModeType;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.time.Instant;
import java.util.Collection;
import java.util.List;
import java.util.Optional;

public interface SpringDataScanTaskRepository extends JpaRepository<ScanTaskJpaEntity, String> {

    List<ScanTaskJpaEntity> findAllByOrderByCreatedAtDesc();

    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("select t from ScanTaskJpaEntity t where t.id = :id")
    Optional<ScanTaskJpaEntity> findByIdForUpdate(@Param("id") String id);

    List<ScanTaskJpaEntity> findByParentTaskIdOrderByCreatedAtAsc(String parentTaskId);

    List<ScanTaskJpaEntity> findByBatchParentFalseAndRepoBranchIdInAndStatusIn(
            Collection<String> repoBranchIds,
            Collection<ScanTaskStatus> statuses
    );

    boolean existsByScheduleIdAndStatusIn(String scheduleId, Collection<ScanTaskStatus> statuses);

    long countByBatchParentFalseAndStatus(ScanTaskStatus status);

    long countByBatchParentFalseAndStatusAndExecutionBackend(ScanTaskStatus status, String executionBackend);

    List<ScanTaskJpaEntity> findByBatchParentFalseAndStatus(ScanTaskStatus status);

    List<ScanTaskJpaEntity> findByBatchParentFalseAndStatusAndExecutionBackend(ScanTaskStatus status, String executionBackend);

    List<ScanTaskJpaEntity> findByBatchParentFalseAndStatusInOrderByCreatedAtAsc(Collection<ScanTaskStatus> statuses);

    long countByBatchParentFalseAndStatusIn(Collection<ScanTaskStatus> statuses);

    @Query("""
            select t from ScanTaskJpaEntity t
            where t.batchParent = false
              and t.status = com.zhuque.secguard.shared.kernel.ScanTaskStatus.RUNNING
              and ((t.timeoutAt is not null and t.timeoutAt < :now)
                   or (t.lastHeartbeatAt is not null and t.lastHeartbeatAt < :staleHeartbeat))
            """)
    List<ScanTaskJpaEntity> findTimedOutOrStaleRunningLeaves(
            @Param("now") Instant now,
            @Param("staleHeartbeat") Instant staleHeartbeat
    );

    /**
     * Portable JPQL: find batch parent task IDs that have reached their concurrency_limit on RUNNING subtasks.
     */
    @Query("""
            select t.parentTaskId
            from ScanTaskJpaEntity t
            where t.batchParent = false
              and t.status = com.zhuque.secguard.shared.kernel.ScanTaskStatus.RUNNING
              and t.parentTaskId is not null
            group by t.parentTaskId, t.concurrencyLimit
            having count(t) >= max(t.concurrencyLimit)
            """)
    List<String> findSaturatedParentTaskIds();

    /**
     * MySQL 8.0+ single-table FOR UPDATE SKIP LOCKED claim query (no saturated parents).
     */
    @Query(value = """
            SELECT *
            FROM scan_tasks
            WHERE is_batch_parent = 0
              AND status IN ('QUEUED', 'PENDING')
            ORDER BY created_at ASC
            LIMIT 1
            FOR UPDATE SKIP LOCKED
            """, nativeQuery = true)
    Optional<ScanTaskJpaEntity> lockNextClaimableLeafAny();

    /**
     * MySQL 8.0+ single-table FOR UPDATE SKIP LOCKED claim query excluding saturated parent batches.
     */
    @Query(value = """
            SELECT *
            FROM scan_tasks
            WHERE is_batch_parent = 0
              AND status IN ('QUEUED', 'PENDING')
              AND (parent_task_id IS NULL OR parent_task_id NOT IN (:excludedParentIds))
            ORDER BY created_at ASC
            LIMIT 1
            FOR UPDATE SKIP LOCKED
            """, nativeQuery = true)
    Optional<ScanTaskJpaEntity> lockNextClaimableLeafExcluding(
            @Param("excludedParentIds") Collection<String> excludedParentIds
    );

    /**
     * Portable PESSIMISTIC_WRITE claim query for H2 / local in-memory mode (no SKIP LOCKED).
     */
    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("""
            select t from ScanTaskJpaEntity t
            where t.batchParent = false
              and t.status in :statuses
            order by t.createdAt asc
            """)
    List<ScanTaskJpaEntity> lockNextClaimableLeavesAnyPortable(
            @Param("statuses") Collection<ScanTaskStatus> statuses,
            Pageable pageable
    );

    /**
     * Portable PESSIMISTIC_WRITE claim query excluding saturated parent batches (for H2 / local mode).
     */
    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("""
            select t from ScanTaskJpaEntity t
            where t.batchParent = false
              and t.status in :statuses
              and (t.parentTaskId is null or t.parentTaskId not in :excludedParentIds)
            order by t.createdAt asc
            """)
    List<ScanTaskJpaEntity> lockNextClaimableLeavesExcludingPortable(
            @Param("statuses") Collection<ScanTaskStatus> statuses,
            @Param("excludedParentIds") Collection<String> excludedParentIds,
            Pageable pageable
    );
}
