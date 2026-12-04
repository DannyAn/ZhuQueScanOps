package com.zhuque.secguard.orchestration.domain.repository;

import com.zhuque.secguard.orchestration.domain.model.task.ScanTask;

import java.time.Instant;
import java.util.List;
import java.util.Optional;

public interface ScanTaskRepository {
    List<ScanTask> findAllOrderByCreatedDesc();
    Optional<ScanTask> findById(String id);
    Optional<ScanTask> findByIdForUpdate(String id);
    List<ScanTask> findByParentTaskId(String parentTaskId);
    List<ScanTask> findActiveLeafTasksByRepoBranchIds(List<String> repoBranchIds);
    boolean hasActiveTaskForSchedule(String scheduleId);
    Optional<ScanTask> claimNextQueuedLeaf(String workerId, int maxGlobalConcurrency, Instant now);
    List<ScanTask> findTimedOutOrStaleRunningLeaves(Instant now, Instant staleHeartbeatThreshold);
    List<ScanTask> findRunningLeaves();
    List<ScanTask> findRunningSshLeaves();
    List<ScanTask> findQueuedLeaves();
    long countRunningLeaves();
    long countRunningSshLeaves();
    long countQueuedLeaves();
    ScanTask save(ScanTask task);
    List<ScanTask> saveAll(List<ScanTask> tasks);
}
