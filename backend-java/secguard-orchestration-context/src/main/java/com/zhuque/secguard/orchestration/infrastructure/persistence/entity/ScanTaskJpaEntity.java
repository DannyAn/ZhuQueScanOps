package com.zhuque.secguard.orchestration.infrastructure.persistence.entity;

import com.zhuque.secguard.orchestration.domain.model.task.TargetSnapshot;
import com.zhuque.secguard.shared.kernel.ComputeResolveMode;
import com.zhuque.secguard.shared.kernel.ScanExecutionMode;
import com.zhuque.secguard.shared.kernel.ScanTaskStatus;
import jakarta.persistence.*;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;

import java.time.Instant;

@Entity
@Table(name = "scan_tasks")
public class ScanTaskJpaEntity {

    @Id
    @Column(length = 32)
    private String id;

    @Column(name = "task_name", nullable = false, length = 255)
    private String taskName;

    @Column(name = "is_batch_parent", nullable = false)
    private boolean batchParent;

    @Column(name = "parent_task_id", length = 32)
    private String parentTaskId;

    @Column(name = "schedule_id", length = 32)
    private String scheduleId;

    @Enumerated(EnumType.STRING)
    @Column(name = "execution_mode", nullable = false, length = 24)
    private ScanExecutionMode executionMode;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 24)
    private ScanTaskStatus status;

    @Column(name = "version_code", nullable = false, length = 64)
    private String versionCode;

    @Column(name = "repo_branch_id", length = 32)
    private String repoBranchId;

    @Column(name = "repo_name", nullable = false, length = 128)
    private String repoName;

    @Column(name = "git_url", nullable = false, length = 512)
    private String gitUrl;

    @Column(name = "target_branch", nullable = false, length = 128)
    private String targetBranch;

    @JdbcTypeCode(SqlTypes.JSON)
    @Column(name = "target_snapshot", columnDefinition = "json")
    private TargetSnapshot targetSnapshot;

    @Column(name = "token_id", length = 32)
    private String tokenId;

    @Column(name = "token_name", length = 128)
    private String tokenName;

    @Column(name = "compute_account_id", length = 32)
    private String computeAccountId;

    @Column(name = "compute_account_name", length = 128)
    private String computeAccountName;

    @Enumerated(EnumType.STRING)
    @Column(name = "compute_resolve_mode", length = 24)
    private ComputeResolveMode computeResolveMode;

    @Column(name = "scan_run_id", length = 32)
    private String scanRunId;

    @Column(name = "previous_scan_run_id", length = 32)
    private String previousScanRunId;

    @Column(name = "findings_total_reported")
    private Integer findingsTotalReported;

    @Column(name = "findings_new_open")
    private Integer findingsNewOpen;

    @Column(name = "findings_inherited_fp")
    private Integer findingsInheritedFp;

    @Column(name = "findings_fixed")
    private Integer findingsFixed;

    @Column(name = "total_subtasks", nullable = false)
    private int totalSubtasks;

    @Column(name = "completed_subtasks", nullable = false)
    private int completedSubtasks;

    @Column(name = "failed_subtasks", nullable = false)
    private int failedSubtasks;

    @Column(name = "cancelled_subtasks", nullable = false)
    private int cancelledSubtasks;

    @Column(name = "retry_count", nullable = false)
    private int retryCount;

    @Column(name = "max_retries", nullable = false)
    private int maxRetries;

    @Column(name = "concurrency_limit", nullable = false)
    private int concurrencyLimit;

    @Column(name = "timeout_minutes", nullable = false)
    private int timeoutMinutes;

    @Column(name = "timeout_at")
    private Instant timeoutAt;

    @Column(name = "duration_ms")
    private Long durationMs;

    @Column(name = "execution_backend", nullable = false, length = 32)
    private String executionBackend;

    @Column(name = "execution_phase", length = 32)
    private String executionPhase;

    @Column(name = "ssh_host", length = 255)
    private String sshHost;

    @Column(name = "agent_cli", length = 32)
    private String agentCli;

    @Column(name = "remote_pid")
    private Long remotePid;

    @Column(name = "remote_work_dir", length = 512)
    private String remoteWorkDir;

    @Column(name = "log_offset", nullable = false)
    private long logOffset = 0L;

    @Column(name = "execution_log_tail", columnDefinition = "MEDIUMTEXT")
    private String executionLogTail;

    @Column(name = "force_full_scan", nullable = false)
    private boolean forceFullScan = false;

    @Column(name = "worker_id", length = 128)
    private String workerId;

    @Column(name = "last_heartbeat_at")
    private Instant lastHeartbeatAt;

    @Column(name = "status_message", nullable = false, columnDefinition = "TEXT")
    private String statusMessage;

    @Column(name = "error_message", columnDefinition = "TEXT")
    private String errorMessage;

    @Column(name = "created_by", nullable = false, length = 128)
    private String createdBy;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt;

    @Column(name = "started_at")
    private Instant startedAt;

    @Column(name = "completed_at")
    private Instant completedAt;

    public String getId() { return id; }
    public void setId(String id) { this.id = id; }
    public String getTaskName() { return taskName; }
    public void setTaskName(String taskName) { this.taskName = taskName; }
    public boolean isBatchParent() { return batchParent; }
    public void setBatchParent(boolean batchParent) { this.batchParent = batchParent; }
    public String getParentTaskId() { return parentTaskId; }
    public void setParentTaskId(String parentTaskId) { this.parentTaskId = parentTaskId; }
    public String getScheduleId() { return scheduleId; }
    public void setScheduleId(String scheduleId) { this.scheduleId = scheduleId; }
    public ScanExecutionMode getExecutionMode() { return executionMode; }
    public void setExecutionMode(ScanExecutionMode executionMode) { this.executionMode = executionMode; }
    public ScanTaskStatus getStatus() { return status; }
    public void setStatus(ScanTaskStatus status) { this.status = status; }
    public String getVersionCode() { return versionCode; }
    public void setVersionCode(String versionCode) { this.versionCode = versionCode; }
    public String getRepoBranchId() { return repoBranchId; }
    public void setRepoBranchId(String repoBranchId) { this.repoBranchId = repoBranchId; }
    public String getRepoName() { return repoName; }
    public void setRepoName(String repoName) { this.repoName = repoName; }
    public String getGitUrl() { return gitUrl; }
    public void setGitUrl(String gitUrl) { this.gitUrl = gitUrl; }
    public String getTargetBranch() { return targetBranch; }
    public void setTargetBranch(String targetBranch) { this.targetBranch = targetBranch; }
    public TargetSnapshot getTargetSnapshot() { return targetSnapshot; }
    public void setTargetSnapshot(TargetSnapshot targetSnapshot) { this.targetSnapshot = targetSnapshot; }
    public String getTokenId() { return tokenId; }
    public void setTokenId(String tokenId) { this.tokenId = tokenId; }
    public String getTokenName() { return tokenName; }
    public void setTokenName(String tokenName) { this.tokenName = tokenName; }
    public String getComputeAccountId() { return computeAccountId; }
    public void setComputeAccountId(String computeAccountId) { this.computeAccountId = computeAccountId; }
    public String getComputeAccountName() { return computeAccountName; }
    public void setComputeAccountName(String computeAccountName) { this.computeAccountName = computeAccountName; }
    public ComputeResolveMode getComputeResolveMode() { return computeResolveMode; }
    public void setComputeResolveMode(ComputeResolveMode computeResolveMode) { this.computeResolveMode = computeResolveMode; }
    public String getScanRunId() { return scanRunId; }
    public void setScanRunId(String scanRunId) { this.scanRunId = scanRunId; }
    public String getPreviousScanRunId() { return previousScanRunId; }
    public void setPreviousScanRunId(String previousScanRunId) { this.previousScanRunId = previousScanRunId; }
    public Integer getFindingsTotalReported() { return findingsTotalReported; }
    public void setFindingsTotalReported(Integer findingsTotalReported) { this.findingsTotalReported = findingsTotalReported; }
    public Integer getFindingsNewOpen() { return findingsNewOpen; }
    public void setFindingsNewOpen(Integer findingsNewOpen) { this.findingsNewOpen = findingsNewOpen; }
    public Integer getFindingsInheritedFp() { return findingsInheritedFp; }
    public void setFindingsInheritedFp(Integer findingsInheritedFp) { this.findingsInheritedFp = findingsInheritedFp; }
    public Integer getFindingsFixed() { return findingsFixed; }
    public void setFindingsFixed(Integer findingsFixed) { this.findingsFixed = findingsFixed; }
    public int getTotalSubtasks() { return totalSubtasks; }
    public void setTotalSubtasks(int totalSubtasks) { this.totalSubtasks = totalSubtasks; }
    public int getCompletedSubtasks() { return completedSubtasks; }
    public void setCompletedSubtasks(int completedSubtasks) { this.completedSubtasks = completedSubtasks; }
    public int getFailedSubtasks() { return failedSubtasks; }
    public void setFailedSubtasks(int failedSubtasks) { this.failedSubtasks = failedSubtasks; }
    public int getCancelledSubtasks() { return cancelledSubtasks; }
    public void setCancelledSubtasks(int cancelledSubtasks) { this.cancelledSubtasks = cancelledSubtasks; }
    public int getRetryCount() { return retryCount; }
    public void setRetryCount(int retryCount) { this.retryCount = retryCount; }
    public int getMaxRetries() { return maxRetries; }
    public void setMaxRetries(int maxRetries) { this.maxRetries = maxRetries; }
    public int getConcurrencyLimit() { return concurrencyLimit; }
    public void setConcurrencyLimit(int concurrencyLimit) { this.concurrencyLimit = concurrencyLimit; }
    public int getTimeoutMinutes() { return timeoutMinutes; }
    public void setTimeoutMinutes(int timeoutMinutes) { this.timeoutMinutes = timeoutMinutes; }
    public Instant getTimeoutAt() { return timeoutAt; }
    public void setTimeoutAt(Instant timeoutAt) { this.timeoutAt = timeoutAt; }
    public Long getDurationMs() { return durationMs; }
    public void setDurationMs(Long durationMs) { this.durationMs = durationMs; }
    public String getExecutionBackend() { return executionBackend; }
    public void setExecutionBackend(String executionBackend) { this.executionBackend = executionBackend; }
    public String getExecutionPhase() { return executionPhase; }
    public void setExecutionPhase(String executionPhase) { this.executionPhase = executionPhase; }
    public String getSshHost() { return sshHost; }
    public void setSshHost(String sshHost) { this.sshHost = sshHost; }
    public String getAgentCli() { return agentCli; }
    public void setAgentCli(String agentCli) { this.agentCli = agentCli; }
    public Long getRemotePid() { return remotePid; }
    public void setRemotePid(Long remotePid) { this.remotePid = remotePid; }
    public String getRemoteWorkDir() { return remoteWorkDir; }
    public void setRemoteWorkDir(String remoteWorkDir) { this.remoteWorkDir = remoteWorkDir; }
    public long getLogOffset() { return logOffset; }
    public void setLogOffset(long logOffset) { this.logOffset = logOffset; }
    public String getExecutionLogTail() { return executionLogTail; }
    public void setExecutionLogTail(String executionLogTail) { this.executionLogTail = executionLogTail; }
    public boolean isForceFullScan() { return forceFullScan; }
    public void setForceFullScan(boolean forceFullScan) { this.forceFullScan = forceFullScan; }
    public String getWorkerId() { return workerId; }
    public void setWorkerId(String workerId) { this.workerId = workerId; }
    public Instant getLastHeartbeatAt() { return lastHeartbeatAt; }
    public void setLastHeartbeatAt(Instant lastHeartbeatAt) { this.lastHeartbeatAt = lastHeartbeatAt; }
    public String getStatusMessage() { return statusMessage; }
    public void setStatusMessage(String statusMessage) { this.statusMessage = statusMessage; }
    public String getErrorMessage() { return errorMessage; }
    public void setErrorMessage(String errorMessage) { this.errorMessage = errorMessage; }
    public String getCreatedBy() { return createdBy; }
    public void setCreatedBy(String createdBy) { this.createdBy = createdBy; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
    public Instant getStartedAt() { return startedAt; }
    public void setStartedAt(Instant startedAt) { this.startedAt = startedAt; }
    public Instant getCompletedAt() { return completedAt; }
    public void setCompletedAt(Instant completedAt) { this.completedAt = completedAt; }
}
