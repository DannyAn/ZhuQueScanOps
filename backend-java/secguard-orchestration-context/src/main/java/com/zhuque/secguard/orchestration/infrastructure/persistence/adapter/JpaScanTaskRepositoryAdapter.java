package com.zhuque.secguard.orchestration.infrastructure.persistence.adapter;

import com.zhuque.secguard.orchestration.domain.model.task.ScanTask;
import com.zhuque.secguard.orchestration.domain.repository.ScanTaskRepository;
import com.zhuque.secguard.orchestration.infrastructure.persistence.entity.ScanTaskJpaEntity;
import com.zhuque.secguard.orchestration.infrastructure.persistence.jpa.SpringDataScanTaskRepository;
import com.zhuque.secguard.shared.kernel.ScanTaskStatus;
import org.springframework.data.domain.PageRequest;
import org.springframework.stereotype.Repository;

import javax.sql.DataSource;
import java.sql.Connection;
import java.time.Instant;
import java.util.List;
import java.util.Locale;
import java.util.Optional;

@Repository
public class JpaScanTaskRepositoryAdapter implements ScanTaskRepository {

    private static final List<ScanTaskStatus> ACTIVE_STATUSES =
            List.of(ScanTaskStatus.PENDING, ScanTaskStatus.QUEUED, ScanTaskStatus.RUNNING);

    private static final List<ScanTaskStatus> QUEUED_STATUSES =
            List.of(ScanTaskStatus.PENDING, ScanTaskStatus.QUEUED);

    private final SpringDataScanTaskRepository jpaRepo;
    private final DataSource dataSource;
    private volatile Boolean skipLockedSupported;

    public JpaScanTaskRepositoryAdapter(SpringDataScanTaskRepository jpaRepo, DataSource dataSource) {
        this.jpaRepo = jpaRepo;
        this.dataSource = dataSource;
    }

    @Override
    public List<ScanTask> findAllOrderByCreatedDesc() {
        return jpaRepo.findAllByOrderByCreatedAtDesc().stream().map(this::toDomain).toList();
    }

    @Override
    public Optional<ScanTask> findById(String id) {
        return jpaRepo.findById(id).map(this::toDomain);
    }

    @Override
    public Optional<ScanTask> findByIdForUpdate(String id) {
        return jpaRepo.findByIdForUpdate(id).map(this::toDomain);
    }

    @Override
    public List<ScanTask> findByParentTaskId(String parentTaskId) {
        return jpaRepo.findByParentTaskIdOrderByCreatedAtAsc(parentTaskId).stream().map(this::toDomain).toList();
    }

    @Override
    public List<ScanTask> findActiveLeafTasksByRepoBranchIds(List<String> repoBranchIds) {
        if (repoBranchIds == null || repoBranchIds.isEmpty()) {
            return List.of();
        }
        return jpaRepo.findByBatchParentFalseAndRepoBranchIdInAndStatusIn(repoBranchIds, ACTIVE_STATUSES)
                .stream().map(this::toDomain).toList();
    }

    @Override
    public boolean hasActiveTaskForSchedule(String scheduleId) {
        return jpaRepo.existsByScheduleIdAndStatusIn(scheduleId, ACTIVE_STATUSES);
    }

    @Override
    public Optional<ScanTask> claimNextQueuedLeaf(String workerId, int maxGlobalConcurrency, Instant now) {
        if (jpaRepo.countByBatchParentFalseAndStatus(ScanTaskStatus.RUNNING) >= maxGlobalConcurrency) {
            return Optional.empty();
        }
        List<String> saturatedParents = jpaRepo.findSaturatedParentTaskIds();
        Optional<ScanTaskJpaEntity> locked;
        if (isSkipLockedSupported()) {
            locked = saturatedParents.isEmpty()
                    ? jpaRepo.lockNextClaimableLeafAny()
                    : jpaRepo.lockNextClaimableLeafExcluding(saturatedParents);
        } else {
            List<ScanTaskJpaEntity> candidates = saturatedParents.isEmpty()
                    ? jpaRepo.lockNextClaimableLeavesAnyPortable(QUEUED_STATUSES, PageRequest.of(0, 1))
                    : jpaRepo.lockNextClaimableLeavesExcludingPortable(QUEUED_STATUSES, saturatedParents, PageRequest.of(0, 1));
            locked = candidates.stream().findFirst();
        }
        if (locked.isEmpty()) {
            return Optional.empty();
        }
        ScanTask task = toDomain(locked.get());
        task.claim(workerId, now);
        return Optional.of(save(task));
    }

    private boolean isSkipLockedSupported() {
        Boolean cached = this.skipLockedSupported;
        if (cached != null) {
            return cached;
        }
        boolean supported = false;
        try (Connection conn = dataSource.getConnection()) {
            String product = conn.getMetaData().getDatabaseProductName();
            String lower = product == null ? "" : product.toLowerCase(Locale.ROOT);
            supported = lower.contains("mysql") || lower.contains("postgresql");
        } catch (Exception ignored) {
            supported = false;
        }
        this.skipLockedSupported = supported;
        return supported;
    }

    @Override
    public List<ScanTask> findTimedOutOrStaleRunningLeaves(Instant now, Instant staleHeartbeatThreshold) {
        return jpaRepo.findTimedOutOrStaleRunningLeaves(now, staleHeartbeatThreshold)
                .stream().map(this::toDomain).toList();
    }

    @Override
    public List<ScanTask> findRunningLeaves() {
        return jpaRepo.findByBatchParentFalseAndStatus(ScanTaskStatus.RUNNING)
                .stream().map(this::toDomain).toList();
    }

    @Override
    public List<ScanTask> findRunningSshLeaves() {
        return jpaRepo.findByBatchParentFalseAndStatusAndExecutionBackend(ScanTaskStatus.RUNNING, "SSH_CONTAINER")
                .stream().map(this::toDomain).toList();
    }

    @Override
    public List<ScanTask> findQueuedLeaves() {
        return jpaRepo.findByBatchParentFalseAndStatusInOrderByCreatedAtAsc(QUEUED_STATUSES)
                .stream().map(this::toDomain).toList();
    }

    @Override
    public long countRunningLeaves() {
        return jpaRepo.countByBatchParentFalseAndStatus(ScanTaskStatus.RUNNING);
    }

    @Override
    public long countRunningSshLeaves() {
        return jpaRepo.countByBatchParentFalseAndStatusAndExecutionBackend(ScanTaskStatus.RUNNING, "SSH_CONTAINER");
    }

    @Override
    public long countQueuedLeaves() {
        return jpaRepo.countByBatchParentFalseAndStatusIn(QUEUED_STATUSES);
    }

    @Override
    public ScanTask save(ScanTask task) {
        return toDomain(jpaRepo.save(toEntity(task)));
    }

    @Override
    public List<ScanTask> saveAll(List<ScanTask> tasks) {
        return jpaRepo.saveAll(tasks.stream().map(this::toEntity).toList())
                .stream().map(this::toDomain).toList();
    }

    private ScanTask toDomain(ScanTaskJpaEntity e) {
        return new ScanTask(
                e.getId(), e.getTaskName(), e.isBatchParent(), e.getParentTaskId(), e.getScheduleId(),
                e.getExecutionMode(), e.getStatus(), e.getVersionCode(), e.getRepoBranchId(),
                e.getRepoName(), e.getGitUrl(), e.getTargetBranch(), e.getTargetSnapshot(),
                e.getTokenId(), e.getTokenName(), e.getComputeAccountId(), e.getComputeAccountName(),
                e.getComputeResolveMode(), e.getScanRunId(), e.getPreviousScanRunId(),
                e.getFindingsTotalReported(), e.getFindingsNewOpen(), e.getFindingsInheritedFp(),
                e.getFindingsFixed(), e.getTotalSubtasks(), e.getCompletedSubtasks(),
                e.getFailedSubtasks(), e.getCancelledSubtasks(), e.getRetryCount(), e.getMaxRetries(),
                e.getConcurrencyLimit(), e.getTimeoutMinutes(), e.getTimeoutAt(), e.getDurationMs(),
                e.getExecutionBackend(), e.getExecutionPhase(), e.getSshHost(), e.getAgentCli(),
                e.getRemotePid(), e.getRemoteWorkDir(), e.getLogOffset(), e.getExecutionLogTail(),
                e.isForceFullScan(), e.getWorkerId(), e.getLastHeartbeatAt(),
                e.getStatusMessage(), e.getErrorMessage(), e.getCreatedBy(),
                e.getCreatedAt(), e.getStartedAt(), e.getCompletedAt()
        );
    }

    private ScanTaskJpaEntity toEntity(ScanTask d) {
        ScanTaskJpaEntity e = new ScanTaskJpaEntity();
        e.setId(d.getId());
        e.setTaskName(d.getTaskName());
        e.setBatchParent(d.isBatchParent());
        e.setParentTaskId(d.getParentTaskId());
        e.setScheduleId(d.getScheduleId());
        e.setExecutionMode(d.getExecutionMode());
        e.setStatus(d.getStatus());
        e.setVersionCode(d.getVersionCode());
        e.setRepoBranchId(d.getRepoBranchId());
        e.setRepoName(d.getRepoName());
        e.setGitUrl(d.getGitUrl());
        e.setTargetBranch(d.getTargetBranch());
        e.setTargetSnapshot(d.getTargetSnapshot());
        e.setTokenId(d.getTokenId());
        e.setTokenName(d.getTokenName());
        e.setComputeAccountId(d.getComputeAccountId());
        e.setComputeAccountName(d.getComputeAccountName());
        e.setComputeResolveMode(d.getComputeResolveMode());
        e.setScanRunId(d.getScanRunId());
        e.setPreviousScanRunId(d.getPreviousScanRunId());
        e.setFindingsTotalReported(d.getFindingsTotalReported());
        e.setFindingsNewOpen(d.getFindingsNewOpen());
        e.setFindingsInheritedFp(d.getFindingsInheritedFp());
        e.setFindingsFixed(d.getFindingsFixed());
        e.setTotalSubtasks(d.getTotalSubtasks());
        e.setCompletedSubtasks(d.getCompletedSubtasks());
        e.setFailedSubtasks(d.getFailedSubtasks());
        e.setCancelledSubtasks(d.getCancelledSubtasks());
        e.setRetryCount(d.getRetryCount());
        e.setMaxRetries(d.getMaxRetries());
        e.setConcurrencyLimit(d.getConcurrencyLimit());
        e.setTimeoutMinutes(d.getTimeoutMinutes());
        e.setTimeoutAt(d.getTimeoutAt());
        e.setDurationMs(d.getDurationMs());
        e.setExecutionBackend(d.getExecutionBackend());
        e.setExecutionPhase(d.getExecutionPhase());
        e.setSshHost(d.getSshHost());
        e.setAgentCli(d.getAgentCli());
        e.setRemotePid(d.getRemotePid());
        e.setRemoteWorkDir(d.getRemoteWorkDir());
        e.setLogOffset(d.getLogOffset());
        e.setExecutionLogTail(d.getExecutionLogTail());
        e.setForceFullScan(d.isForceFullScan());
        e.setWorkerId(d.getWorkerId());
        e.setLastHeartbeatAt(d.getLastHeartbeatAt());
        e.setStatusMessage(d.getStatusMessage());
        e.setErrorMessage(d.getErrorMessage());
        e.setCreatedBy(d.getCreatedBy());
        e.setCreatedAt(d.getCreatedAt());
        e.setStartedAt(d.getStartedAt());
        e.setCompletedAt(d.getCompletedAt());
        return e;
    }
}
