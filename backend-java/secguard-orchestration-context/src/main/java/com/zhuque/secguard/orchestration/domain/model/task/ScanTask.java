package com.zhuque.secguard.orchestration.domain.model.task;

import com.fasterxml.jackson.annotation.JsonProperty;
import com.zhuque.secguard.shared.domain.AggregateRoot;
import com.zhuque.secguard.shared.domain.DomainException;
import com.zhuque.secguard.shared.domain.IdGenerator;
import com.zhuque.secguard.shared.kernel.ComputeResolveMode;
import com.zhuque.secguard.shared.kernel.ScanExecutionMode;
import com.zhuque.secguard.shared.kernel.ScanTaskStatus;

import java.time.Duration;
import java.time.Instant;
import java.util.List;

/**
 * ScanTask Aggregate Root: models both batch parent tasks (isBatchParent=true)
 * and individual repository scan subtasks, enforcing strict state transitions.
 */
public class ScanTask extends AggregateRoot<String> {

    private final String id;
    private String taskName;
    private final boolean isBatchParent;
    private final String parentTaskId;
    private final String scheduleId;
    private final ScanExecutionMode executionMode;
    private ScanTaskStatus status;
    private final String versionCode;
    private final String repoBranchId;
    private final String repoName;
    private final String gitUrl;
    private final String targetBranch;
    private final TargetSnapshot targetSnapshot;
    private final String tokenId;
    private final String tokenName;
    private String computeAccountId;
    private String computeAccountName;
    private ComputeResolveMode computeResolveMode;
    private String scanRunId;
    private String previousScanRunId;
    private Integer findingsTotalReported;
    private Integer findingsNewOpen;
    private Integer findingsInheritedFp;
    private Integer findingsFixed;
    private int totalSubtasks;
    private int completedSubtasks;
    private int failedSubtasks;
    private int cancelledSubtasks;
    private int retryCount;
    private final int maxRetries;
    private final int concurrencyLimit;
    private final int timeoutMinutes;
    private Instant timeoutAt;
    private Long durationMs;
    private String executionBackend; // QUEUE_ADAPTER | SSH_CONTAINER | SARIF_CALLBACK
    private String executionPhase;
    private String sshHost;
    private String agentCli;
    private Long remotePid;
    private String remoteWorkDir;
    private long logOffset;
    private String executionLogTail;
    private boolean forceFullScan;
    private String workerId;
    private Instant lastHeartbeatAt;
    private String statusMessage;
    private String errorMessage;
    private final String createdBy;
    private final Instant createdAt;
    private Instant startedAt;
    private Instant completedAt;

    public ScanTask(
            String id, String taskName, boolean isBatchParent, String parentTaskId, String scheduleId,
            ScanExecutionMode executionMode, ScanTaskStatus status, String versionCode, String repoBranchId,
            String repoName, String gitUrl, String targetBranch, TargetSnapshot targetSnapshot,
            String tokenId, String tokenName, String computeAccountId, String computeAccountName,
            ComputeResolveMode computeResolveMode, String scanRunId, String previousScanRunId,
            Integer findingsTotalReported, Integer findingsNewOpen, Integer findingsInheritedFp,
            Integer findingsFixed, int totalSubtasks, int completedSubtasks, int failedSubtasks,
            int cancelledSubtasks, int retryCount, int maxRetries, int concurrencyLimit,
            int timeoutMinutes, Instant timeoutAt, Long durationMs, String executionBackend,
            String executionPhase, String sshHost, String agentCli, Long remotePid,
            String remoteWorkDir, long logOffset, String executionLogTail, boolean forceFullScan,
            String workerId, Instant lastHeartbeatAt, String statusMessage, String errorMessage,
            String createdBy, Instant createdAt, Instant startedAt, Instant completedAt
    ) {
        this.id = id;
        this.taskName = taskName;
        this.isBatchParent = isBatchParent;
        this.parentTaskId = parentTaskId;
        this.scheduleId = scheduleId;
        this.executionMode = executionMode;
        this.status = status;
        this.versionCode = versionCode;
        this.repoBranchId = repoBranchId;
        this.repoName = repoName;
        this.gitUrl = gitUrl;
        this.targetBranch = targetBranch;
        this.targetSnapshot = targetSnapshot;
        this.tokenId = tokenId;
        this.tokenName = tokenName;
        this.computeAccountId = computeAccountId;
        this.computeAccountName = computeAccountName;
        this.computeResolveMode = computeResolveMode;
        this.scanRunId = scanRunId;
        this.previousScanRunId = previousScanRunId;
        this.findingsTotalReported = findingsTotalReported;
        this.findingsNewOpen = findingsNewOpen;
        this.findingsInheritedFp = findingsInheritedFp;
        this.findingsFixed = findingsFixed;
        this.totalSubtasks = totalSubtasks;
        this.completedSubtasks = completedSubtasks;
        this.failedSubtasks = failedSubtasks;
        this.cancelledSubtasks = cancelledSubtasks;
        this.retryCount = retryCount;
        this.maxRetries = maxRetries;
        this.concurrencyLimit = concurrencyLimit;
        this.timeoutMinutes = timeoutMinutes;
        this.timeoutAt = timeoutAt;
        this.durationMs = durationMs;
        this.executionBackend = executionBackend;
        this.executionPhase = executionPhase == null ? "QUEUED" : executionPhase;
        this.sshHost = sshHost;
        this.agentCli = agentCli;
        this.remotePid = remotePid;
        this.remoteWorkDir = remoteWorkDir;
        this.logOffset = logOffset;
        this.executionLogTail = executionLogTail;
        this.forceFullScan = forceFullScan;
        this.workerId = workerId;
        this.lastHeartbeatAt = lastHeartbeatAt;
        this.statusMessage = statusMessage;
        this.errorMessage = errorMessage;
        this.createdBy = createdBy;
        this.createdAt = createdAt;
        this.startedAt = startedAt;
        this.completedAt = completedAt;
    }

    public static ScanTask createBatchParent(
            String taskName,
            String scheduleId,
            ScanExecutionMode mode,
            String versionCode,
            int totalSubtasks,
            int maxRetries,
            int concurrencyLimit,
            int timeoutMinutes,
            String createdBy,
            Instant now
    ) {
        return new ScanTask(
                IdGenerator.nextId("batch"),
                taskName,
                true,
                null,
                scheduleId,
                mode,
                ScanTaskStatus.QUEUED,
                versionCode,
                null,
                versionCode + " (" + totalSubtasks + " 个仓库)",
                "-",
                "各资产绑定分支",
                null,
                null,
                null,
                null,
                null,
                null,
                null,
                null,
                0, 0, 0, 0,
                totalSubtasks,
                0, 0, 0,
                0,
                Math.max(0, maxRetries),
                Math.max(1, concurrencyLimit),
                Math.max(5, timeoutMinutes),
                null,
                null,
                "QUEUE_ADAPTER",
                "QUEUED",
                null,
                null,
                null,
                null,
                0L,
                null,
                false,
                null,
                null,
                "已创建批量扫描父任务，等待 Go secguard-clang Worker 领取子任务",
                null,
                (createdBy == null || createdBy.isBlank()) ? "安全治理管理员" : createdBy.trim(),
                now,
                now,
                null
        );
    }

    public static ScanTask createLeaf(
            String taskName,
            String parentTaskId,
            String scheduleId,
            ScanExecutionMode mode,
            String versionCode,
            String repoBranchId,
            String repoName,
            String gitUrl,
            String targetBranch,
            String commitShaAtCreation,
            String tokenId,
            String tokenName,
            String computeAccountId,
            String computeAccountName,
            ComputeResolveMode computeResolveMode,
            String previousScanRunId,
            int maxRetries,
            int concurrencyLimit,
            int timeoutMinutes,
            boolean forceFullScan,
            String createdBy,
            Instant now
    ) {
        TargetSnapshot snapshot = new TargetSnapshot(gitUrl, targetBranch, versionCode, commitShaAtCreation, now);
        return new ScanTask(
                IdGenerator.nextId("task"),
                taskName,
                false,
                parentTaskId,
                scheduleId,
                mode,
                ScanTaskStatus.QUEUED,
                versionCode,
                repoBranchId,
                repoName,
                gitUrl,
                targetBranch,
                snapshot,
                tokenId,
                tokenName,
                computeAccountId,
                computeAccountName,
                computeResolveMode,
                null,
                previousScanRunId,
                null, null, null, null,
                0, 0, 0, 0,
                0,
                Math.max(0, maxRetries),
                Math.max(1, concurrencyLimit),
                Math.max(5, timeoutMinutes),
                null,
                null,
                "QUEUE_ADAPTER",
                "QUEUED",
                null,
                null,
                null,
                null,
                0L,
                null,
                forceFullScan,
                null,
                null,
                "已入队，等待 secguard-clang Worker 节点拉取执行",
                null,
                (createdBy == null || createdBy.isBlank()) ? "安全治理管理员" : createdBy.trim(),
                now,
                null,
                null
        );
    }

    public void claim(String workerId, Instant now) {
        if (this.isBatchParent) {
            throw new DomainException("父批次任务不可被 Worker 直接领取。");
        }
        if (this.status != ScanTaskStatus.QUEUED && this.status != ScanTaskStatus.PENDING) {
            throw new DomainException("任务当前状态不允许领取: " + this.status);
        }
        this.status = ScanTaskStatus.RUNNING;
        this.workerId = workerId;
        this.startedAt = now;
        this.lastHeartbeatAt = now;
        this.timeoutAt = now.plus(Duration.ofMinutes(Math.max(5, this.timeoutMinutes)));
        this.statusMessage = "Worker (" + workerId + ") 正在克隆源码并执行 secguard-clang 分析";
    }

    public void applyClaimedCompute(
            String computeAccountId,
            String computeAccountName,
            ComputeResolveMode computeResolveMode
    ) {
        this.computeAccountId = computeAccountId;
        this.computeAccountName = computeAccountName;
        this.computeResolveMode = computeResolveMode;
    }

    public boolean recordHeartbeat(String workerId, Instant now) {
        if (this.status == ScanTaskStatus.CANCELLED) {
            return false; // signal worker to abort
        }
        if (this.status == ScanTaskStatus.RUNNING) {
            this.lastHeartbeatAt = now;
            if (this.workerId == null) {
                this.workerId = workerId;
            }
        }
        return this.status == ScanTaskStatus.RUNNING;
    }

    public void markSshLaunching(
            String sshHost,
            String agentCli,
            String computeAccountId,
            String computeAccountName,
            Instant now
    ) {
        if (this.isBatchParent) {
            throw new DomainException("父批次任务不可作为 SSH 单仓任务启动。");
        }
        this.status = ScanTaskStatus.RUNNING;
        this.executionBackend = "SSH_CONTAINER";
        this.executionPhase = "GIT_CLONE";
        this.sshHost = sshHost;
        this.agentCli = agentCli;
        this.computeAccountId = computeAccountId;
        this.computeAccountName = computeAccountName;
        this.workerId = sshHost;
        if (this.startedAt == null) {
            this.startedAt = now;
        }
        this.lastHeartbeatAt = now;
        this.timeoutAt = now.plus(Duration.ofMinutes(Math.max(5, this.timeoutMinutes)));
        this.statusMessage = "正在 SSH 登录容器 " + sshHost + " 并启动 " + agentCli + " 扫描流程...";
    }

    public void markSshDispatched(
            long remotePid,
            String remoteWorkDir,
            String executionPhase,
            String logTail,
            Instant now
    ) {
        this.remotePid = remotePid;
        this.remoteWorkDir = remoteWorkDir;
        if (executionPhase != null && !executionPhase.isBlank()) {
            this.executionPhase = executionPhase;
        }
        if (logTail != null && !logTail.isEmpty()) {
            this.executionLogTail = logTail;
        }
        this.lastHeartbeatAt = now;
        this.statusMessage = "已拉起容器进程 PID=" + remotePid + "，正在实时同步 SFTP 日志";
    }

    public void updateSshProgress(
            long logOffset,
            String executionPhase,
            String statusMessage,
            String logTail,
            Instant now
    ) {
        if (this.status != ScanTaskStatus.RUNNING) {
            return;
        }
        this.logOffset = Math.max(this.logOffset, logOffset);
        this.lastHeartbeatAt = now;
        if (executionPhase != null && !executionPhase.isBlank()) {
            this.executionPhase = executionPhase;
        }
        if (statusMessage != null && !statusMessage.isBlank()) {
            this.statusMessage = statusMessage;
        }
        if (logTail != null && !logTail.isEmpty()) {
            this.executionLogTail = logTail;
        }
    }

    public void updateLogTail(String logTail) {
        if (logTail != null && !logTail.isEmpty()) {
            this.executionLogTail = logTail;
        }
    }

    public void markSshFailedOrAutoRetry(String error, String logTail, Instant now) {
        if (logTail != null && !logTail.isEmpty()) {
            this.executionLogTail = logTail;
        }
        this.timeoutAt = null;
        this.lastHeartbeatAt = now;
        this.remotePid = null;
        this.remoteWorkDir = null;
        this.durationMs = this.startedAt != null ? Math.max(0L, Duration.between(this.startedAt, now).toMillis()) : null;

        if (this.retryCount < this.maxRetries) {
            this.retryCount++;
            this.status = ScanTaskStatus.QUEUED;
            this.executionPhase = "QUEUED";
            this.workerId = null;
            this.startedAt = null;
            this.completedAt = null;
            this.logOffset = 0L;
            this.errorMessage = error != null ? error.trim() : null;
            String shortErr = error != null ? error.substring(0, Math.min(error.length(), 60)) : "";
            this.statusMessage = "SSH 执行异常，已排入第 " + this.retryCount + "/" + this.maxRetries + " 次自动重试 (" + shortErr + ")";
            return;
        }
        this.status = ScanTaskStatus.FAILED;
        this.executionPhase = "FAILED";
        this.completedAt = now;
        this.errorMessage = (error == null || error.isBlank()) ? "容器扫描执行失败" : error.trim();
        this.statusMessage = "SSH 容器扫描失败（已耗尽重试次数）";
    }

    public void markSucceeded(
            String scanRunId,
            int totalReported,
            int newOpen,
            int inheritedFp,
            int fixed,
            Long durationMs,
            String message,
            Instant now
    ) {
        this.status = ScanTaskStatus.SUCCEEDED;
        this.executionPhase = "COMPLETED";
        this.remotePid = null;
        this.remoteWorkDir = null;
        this.scanRunId = scanRunId;
        this.findingsTotalReported = totalReported;
        this.findingsNewOpen = newOpen;
        this.findingsInheritedFp = inheritedFp;
        this.findingsFixed = fixed;
        this.durationMs = durationMs != null ? durationMs
                : (this.startedAt != null ? Math.max(0L, Duration.between(this.startedAt, now).toMillis()) : 0L);
        this.completedAt = now;
        this.timeoutAt = null;
        this.errorMessage = null;
        this.statusMessage = (message == null || message.isBlank()) ? "扫描完成并已触发误报继承入库" : message;
    }

    public void markFailedOrAutoRetry(String error, Long durationMs, Instant now) {
        this.remotePid = null;
        this.remoteWorkDir = null;
        if (this.retryCount < this.maxRetries) {
            this.retryCount++;
            this.status = ScanTaskStatus.QUEUED;
            this.executionPhase = "QUEUED";
            this.workerId = null;
            this.timeoutAt = null;
            this.errorMessage = error;
            this.statusMessage = "执行失败，自动重试第 " + this.retryCount + "/" + this.maxRetries + " 次排队中";
            return;
        }
        this.status = ScanTaskStatus.FAILED;
        this.executionPhase = "FAILED";
        this.completedAt = now;
        this.timeoutAt = null;
        this.durationMs = durationMs != null ? durationMs
                : (this.startedAt != null ? Math.max(0L, Duration.between(this.startedAt, now).toMillis()) : 0L);
        this.errorMessage = (error == null || error.isBlank()) ? "secguard-clang 执行失败" : error;
        this.statusMessage = "扫描失败（已耗尽重试次数）";
    }

    public void cancel(Instant now) {
        if (this.status.isTerminal()) {
            throw new DomainException("终态任务不可取消: " + this.status);
        }
        this.status = ScanTaskStatus.CANCELLED;
        this.executionPhase = "CANCELLED";
        this.remotePid = null;
        this.remoteWorkDir = null;
        this.completedAt = now;
        this.timeoutAt = null;
        this.statusMessage = "已被管理员手工取消";
    }

    public void manualRetry(Instant now) {
        if (this.isBatchParent) {
            throw new DomainException("请针对失败的子任务发起重试，或通过计划重新触发批次。");
        }
        if (this.status != ScanTaskStatus.FAILED && this.status != ScanTaskStatus.CANCELLED) {
            throw new DomainException("仅 FAILED 或 CANCELLED 状态任务支持重试。");
        }
        this.retryCount++;
        this.status = ScanTaskStatus.QUEUED;
        this.executionBackend = "QUEUE_ADAPTER";
        this.executionPhase = "QUEUED";
        this.remotePid = null;
        this.remoteWorkDir = null;
        this.logOffset = 0L;
        this.workerId = null;
        this.errorMessage = null;
        this.completedAt = null;
        this.startedAt = null;
        this.timeoutAt = null;
        this.statusMessage = "已手工重新入队等待调度引擎或 Worker 领取（第 " + this.retryCount + " 次重试）";
    }

    public void rollupFromChildren(List<ScanTask> children, Instant now) {
        if (!this.isBatchParent) {
            return;
        }
        int total = children.size();
        int succeeded = 0;
        int failed = 0;
        int cancelled = 0;
        int active = 0;
        int rep = 0;
        int newOpen = 0;
        int inhFp = 0;
        int fixed = 0;

        for (ScanTask c : children) {
            switch (c.getStatus()) {
                case SUCCEEDED -> succeeded++;
                case FAILED -> failed++;
                case CANCELLED -> cancelled++;
                default -> active++;
            }
            if (c.getFindingsTotalReported() != null) rep += c.getFindingsTotalReported();
            if (c.getFindingsNewOpen() != null) newOpen += c.getFindingsNewOpen();
            if (c.getFindingsInheritedFp() != null) inhFp += c.getFindingsInheritedFp();
            if (c.getFindingsFixed() != null) fixed += c.getFindingsFixed();
        }

        this.totalSubtasks = total;
        this.completedSubtasks = succeeded;
        this.failedSubtasks = failed;
        this.cancelledSubtasks = cancelled;
        this.findingsTotalReported = rep;
        this.findingsNewOpen = newOpen;
        this.findingsInheritedFp = inhFp;
        this.findingsFixed = fixed;

        if (active > 0) {
            boolean anyRunning = children.stream().anyMatch(c -> c.getStatus() == ScanTaskStatus.RUNNING);
            this.status = anyRunning ? ScanTaskStatus.RUNNING : ScanTaskStatus.QUEUED;
            this.completedAt = null;
            this.statusMessage = String.format("批次执行中：已完成 %d/%d（失败 %d）", succeeded, total, failed);
        } else {
            this.completedAt = now;
            if (this.startedAt != null) {
                this.durationMs = Math.max(0L, Duration.between(this.startedAt, now).toMillis());
            }
            if (failed == 0 && cancelled == total) {
                this.status = ScanTaskStatus.CANCELLED;
                this.statusMessage = "批次任务已全部取消";
            } else if (failed == 0) {
                this.status = ScanTaskStatus.SUCCEEDED;
                this.statusMessage = String.format("全部 %d 个仓库扫描完成，共发现 %d 个新问题", total, newOpen);
            } else if (succeeded == 0) {
                this.status = ScanTaskStatus.FAILED;
                this.statusMessage = String.format("批次执行失败：%d/%d 个仓库失败", failed, total);
            } else {
                this.status = ScanTaskStatus.PARTIAL_FAILED;
                this.statusMessage = String.format("部分完成：成功 %d，失败 %d，共 %d 个仓库", succeeded, failed, total);
            }
        }
    }

    @Override
    public String getId() { return id; }
    public String getTaskName() { return taskName; }
    @JsonProperty("is_batch_parent")
    public boolean isBatchParent() { return isBatchParent; }
    public String getParentTaskId() { return parentTaskId; }
    public String getScheduleId() { return scheduleId; }
    public ScanExecutionMode getExecutionMode() { return executionMode; }
    public ScanTaskStatus getStatus() { return status; }
    public String getVersionCode() { return versionCode; }
    public String getRepoBranchId() { return repoBranchId; }
    public String getRepoName() { return repoName; }
    public String getGitUrl() { return gitUrl; }
    public String getTargetBranch() { return targetBranch; }
    public TargetSnapshot getTargetSnapshot() { return targetSnapshot; }
    public String getTokenId() { return tokenId; }
    public String getTokenName() { return tokenName; }
    public String getComputeAccountId() { return computeAccountId; }
    public String getComputeAccountName() { return computeAccountName; }
    public ComputeResolveMode getComputeResolveMode() { return computeResolveMode; }
    public String getScanRunId() { return scanRunId; }
    public String getPreviousScanRunId() { return previousScanRunId; }
    public Integer getFindingsTotalReported() { return findingsTotalReported; }
    public Integer getFindingsNewOpen() { return findingsNewOpen; }
    public Integer getFindingsInheritedFp() { return findingsInheritedFp; }
    public Integer getFindingsFixed() { return findingsFixed; }
    public int getTotalSubtasks() { return totalSubtasks; }
    public int getCompletedSubtasks() { return completedSubtasks; }
    public int getFailedSubtasks() { return failedSubtasks; }
    public int getCancelledSubtasks() { return cancelledSubtasks; }
    public int getRetryCount() { return retryCount; }
    public int getMaxRetries() { return maxRetries; }
    public int getConcurrencyLimit() { return concurrencyLimit; }
    public int getTimeoutMinutes() { return timeoutMinutes; }
    public Instant getTimeoutAt() { return timeoutAt; }
    public Long getDurationMs() { return durationMs; }
    public String getExecutionBackend() { return executionBackend; }
    public String getExecutionPhase() { return executionPhase; }
    public String getSshHost() { return sshHost; }
    public String getAgentCli() { return agentCli; }
    public Long getRemotePid() { return remotePid; }
    public String getRemoteWorkDir() { return remoteWorkDir; }
    public long getLogOffset() { return logOffset; }
    public String getExecutionLogTail() { return executionLogTail; }
    public boolean isForceFullScan() { return forceFullScan; }
    public String getWorkerId() { return workerId; }
    @JsonProperty("assigned_worker_id")
    public String getAssignedWorkerId() { return workerId; }
    public Instant getLastHeartbeatAt() { return lastHeartbeatAt; }
    public String getStatusMessage() { return statusMessage; }
    public String getErrorMessage() { return errorMessage; }
    public String getCreatedBy() { return createdBy; }
    public Instant getCreatedAt() { return createdAt; }
    public Instant getStartedAt() { return startedAt; }
    public Instant getCompletedAt() { return completedAt; }
}
