package com.zhuque.secguard.orchestration.application;

import com.fasterxml.jackson.databind.JsonNode;
import com.zhuque.secguard.orchestration.domain.model.task.ScanTask;
import com.zhuque.secguard.orchestration.domain.repository.ScanScheduleRepository;
import com.zhuque.secguard.orchestration.domain.repository.ScanTaskRepository;
import com.zhuque.secguard.shared.domain.DomainException;
import com.zhuque.secguard.shared.domain.ResourceNotFoundException;
import com.zhuque.secguard.shared.kernel.AlertNotificationCategory;
import com.zhuque.secguard.shared.kernel.AlertNotificationSeverity;
import com.zhuque.secguard.shared.kernel.AuditModule;
import com.zhuque.secguard.shared.kernel.AuditResult;
import com.zhuque.secguard.shared.kernel.ComputeResolveMode;
import com.zhuque.secguard.shared.kernel.ScanExecutionMode;
import com.zhuque.secguard.shared.kernel.ScanTaskStatus;
import com.zhuque.secguard.shared.kernel.ScanTriggerMode;
import com.zhuque.secguard.shared.port.AlertNotificationPort;
import com.zhuque.secguard.shared.port.AuditLogPort;
import com.zhuque.secguard.shared.port.RepoAssetQueryPort;
import com.zhuque.secguard.shared.port.SarifIngestionPort;
import com.zhuque.secguard.shared.security.SafeUrlValidator;
import com.zhuque.secguard.shared.security.UserContextHolder;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.*;

@Service
public class ScanOrchestrationApplicationService {

    private final ScanTaskRepository scanTaskRepository;
    private final ScanScheduleRepository scanScheduleRepository;
    private final RepoAssetQueryPort repoAssetQueryPort;
    private final SarifIngestionPort sarifIngestionPort;
    private final AlertNotificationPort alertNotificationPort;
    private final AuditLogPort auditLogPort;
    private final OrchestrationAuthorizationSupport authSupport;
    private final SshScanOrchestratorService sshScanOrchestratorService;
    private final int maxGlobalConcurrency;

    public ScanOrchestrationApplicationService(
            ScanTaskRepository scanTaskRepository,
            ScanScheduleRepository scanScheduleRepository,
            RepoAssetQueryPort repoAssetQueryPort,
            SarifIngestionPort sarifIngestionPort,
            AlertNotificationPort alertNotificationPort,
            AuditLogPort auditLogPort,
            OrchestrationAuthorizationSupport authSupport,
            SshScanOrchestratorService sshScanOrchestratorService,
            @Value("${secguard.scheduler.max-global-concurrency:4}") int maxGlobalConcurrency
    ) {
        this.scanTaskRepository = scanTaskRepository;
        this.scanScheduleRepository = scanScheduleRepository;
        this.repoAssetQueryPort = repoAssetQueryPort;
        this.sarifIngestionPort = sarifIngestionPort;
        this.alertNotificationPort = alertNotificationPort;
        this.auditLogPort = auditLogPort;
        this.authSupport = authSupport;
        this.sshScanOrchestratorService = sshScanOrchestratorService;
        this.maxGlobalConcurrency = Math.max(1, maxGlobalConcurrency);
    }

    public record PrecheckItemDto(
            String repoBranchId,
            String repoName,
            String versionCode,
            String branch,
            String gitUrl,
            boolean eligible,
            String status, // READY | RUNNING_CONFLICT | INVALID
            String reason,
            String activeTaskId
    ) {}

    public record PrecheckResultDto(
            int totalSelected,
            int submittableCount,
            int runningConflictCount,
            int invalidCount,
            List<PrecheckItemDto> items
    ) {}

    public record SkippedOrFailedItem(String repoBranchId, String repoName, String branch, String reason) {}

    public record CreateTasksOutcomeDto(
            ScanTask parentTask,
            List<ScanTask> createdTasks,
            List<SkippedOrFailedItem> skipped,
            List<SkippedOrFailedItem> failed
    ) {}

    public record ClaimedTaskPayload(
            String taskId,
            String parentTaskId,
            String repoBranchId,
            String repoName,
            String gitUrl,
            String targetBranch,
            String versionCode,
            String lastCommitSha,
            int timeoutMinutes,
            RepoAssetQueryPort.GitCredentialLease gitCredential,
            RepoAssetQueryPort.ComputeCredentialLease computeCredential
    ) {}

    public record TaskListStats(
            long total,
            long pendingOrQueued,
            long running,
            long succeeded,
            long partialFailed,
            long failed,
            long cancelled
    ) {}

    public record SchedulerStatusDto(
            boolean running,
            String engineType,
            int tickIntervalSeconds,
            Instant lastTickAt,
            Instant recoveredOnBootAt,
            int recoveredRunningTasks,
            int timedOutTasksMarked,
            long activeSchedulesCount,
            int maxGlobalConcurrency,
            long activeRunningSlots,
            long queuedWaitingCount,
            boolean workerAdapterConnected,
            long sshReadyAccountsCount,
            long sshActiveTasksCount,
            List<String> pendingWorkerEndpoints
    ) {}

    @Transactional(readOnly = true)
    public PrecheckResultDto precheck(List<String> repoBranchIds, String versionCode) {
        if ((repoBranchIds == null || repoBranchIds.isEmpty()) && !authSupport.hasGlobalExecutionRights()) {
            authSupport.requireGlobalExecution(
                    "SCAN_PRECHECK_DENIED",
                    "越权执行全版本扫描预检",
                    "SCAN_TASK",
                    versionCode,
                    versionCode,
                    "仅系统管理员或安全工程师可执行全版本批量预检"
            );
        }
        List<String> targetIds = resolveRepoBranchIds(repoBranchIds, versionCode);
        if (!authSupport.hasGlobalExecutionRights()) {
            for (String rbId : targetIds) {
                authSupport.requireRepoExecution(
                        rbId, "SCAN_PRECHECK_DENIED", "越权执行仓库扫描预检", "REPO_BRANCH", rbId
                );
            }
        }
        Map<String, ScanTask> activeByRb = new HashMap<>();
        for (ScanTask t : scanTaskRepository.findActiveLeafTasksByRepoBranchIds(targetIds)) {
            if (t.getRepoBranchId() != null) {
                activeByRb.putIfAbsent(t.getRepoBranchId(), t);
            }
        }

        List<PrecheckItemDto> items = new ArrayList<>();
        int ready = 0;
        int conflicts = 0;
        int invalid = 0;

        for (String id : targetIds) {
            Optional<RepoAssetQueryPort.RepoAssetSnapshot> snapOpt = repoAssetQueryPort.findById(id);
            if (snapOpt.isEmpty()) {
                invalid++;
                items.add(new PrecheckItemDto(id, "未知仓库", "", "", "", false, "INVALID", "仓库资产不存在。", null));
                continue;
            }
            RepoAssetQueryPort.RepoAssetSnapshot rb = snapOpt.get();
            SafeUrlValidator.ValidationResult urlCheck = SafeUrlValidator.validateRepoUrl(rb.gitUrl());
            if (!urlCheck.valid() || rb.branch() == null || rb.branch().isBlank()) {
                invalid++;
                items.add(new PrecheckItemDto(
                        rb.id(), rb.repoName(), rb.versionCode(), rb.branch(), rb.gitUrl(),
                        false, "INVALID", urlCheck.valid() ? "分支配置为空。" : urlCheck.reason(), null
                ));
                continue;
            }
            ScanTask active = activeByRb.get(rb.id());
            if (active != null) {
                conflicts++;
                items.add(new PrecheckItemDto(
                        rb.id(), rb.repoName(), rb.versionCode(), rb.branch(), rb.gitUrl(),
                        false, "RUNNING_CONFLICT", "存在未完成的扫描任务 (" + active.getStatus() + ")", active.getId()
                ));
                continue;
            }
            ready++;
            items.add(new PrecheckItemDto(
                    rb.id(), rb.repoName(), rb.versionCode(), rb.branch(), rb.gitUrl(),
                    true, "READY", null, null
            ));
        }

        return new PrecheckResultDto(targetIds.size(), ready, conflicts, invalid, items);
    }

    @Transactional
    public CreateTasksOutcomeDto createScanTasks(
            ScanExecutionMode mode,
            List<String> repoBranchIds,
            String versionCode,
            String taskName,
            String createdBy,
            Integer concurrencyLimit,
            Integer timeoutMinutes,
            String scheduleId,
            Integer maxRetries
    ) {
        return createScanTasks(
                mode, repoBranchIds, versionCode, taskName, createdBy,
                concurrencyLimit, timeoutMinutes, scheduleId, maxRetries, false
        );
    }

    @Transactional
    public CreateTasksOutcomeDto createScanTasks(
            ScanExecutionMode mode,
            List<String> repoBranchIds,
            String versionCode,
            String taskName,
            String createdBy,
            Integer concurrencyLimit,
            Integer timeoutMinutes,
            String scheduleId,
            Integer maxRetries,
            boolean forceFullScan
    ) {
        if (scheduleId == null || scheduleId.isBlank()) {
            if (repoBranchIds == null || repoBranchIds.isEmpty()) {
                authSupport.requireGlobalExecution(
                        "SCAN_TASK_CREATE_DENIED",
                        "越权发起全版本批量扫描",
                        "SCAN_TASK",
                        versionCode,
                        versionCode,
                        "仅系统管理员或安全工程师可发起整版本全仓扫描任务"
                );
            }
        }
        List<String> targetIds = resolveRepoBranchIds(repoBranchIds, versionCode);
        if (targetIds.isEmpty()) {
            throw new DomainException("请至少选择一个有效仓库资产或版本。");
        }
        if ((scheduleId == null || scheduleId.isBlank()) && !authSupport.hasGlobalExecutionRights()) {
            for (String rbId : targetIds) {
                authSupport.requireRepoExecution(
                        rbId, "SCAN_TASK_CREATE_DENIED", "越权发起仓库扫描任务", "REPO_BRANCH", rbId
                );
            }
        }

        PrecheckResultDto check = precheck(targetIds, null);
        List<PrecheckItemDto> readyItems = check.items().stream().filter(PrecheckItemDto::eligible).toList();

        List<SkippedOrFailedItem> skipped = check.items().stream()
                .filter(i -> "RUNNING_CONFLICT".equals(i.status()))
                .map(i -> new SkippedOrFailedItem(i.repoBranchId(), i.repoName(), i.branch(), i.reason()))
                .toList();
        List<SkippedOrFailedItem> failed = check.items().stream()
                .filter(i -> "INVALID".equals(i.status()))
                .map(i -> new SkippedOrFailedItem(i.repoBranchId(), i.repoName(), i.branch(), i.reason()))
                .toList();

        if (readyItems.isEmpty()) {
            throw new DomainException("所选仓库均存在运行冲突或配置无效，未创建新任务。");
        }

        Instant now = Instant.now();
        int effConc = concurrencyLimit != null ? Math.max(1, concurrencyLimit) : 3;
        int effTimeout = timeoutMinutes != null ? Math.max(5, timeoutMinutes) : 60;
        int effRetries = maxRetries != null ? Math.max(0, maxRetries) : 2;
        ScanExecutionMode effMode = mode != null ? mode : ScanExecutionMode.MANUAL;
        String effActor = (createdBy != null && !createdBy.isBlank())
                ? createdBy.trim()
                : UserContextHolder.currentActorOrDefault("安全治理管理员");

        boolean createParent = readyItems.size() > 1 || effMode == ScanExecutionMode.BATCH || effMode == ScanExecutionMode.SCHEDULED;
        ScanTask parent = null;
        if (createParent) {
            Set<String> versions = new LinkedHashSet<>();
            readyItems.forEach(i -> versions.add(i.versionCode()));
            String parentVersion = versions.size() == 1 ? versions.iterator().next() : "多版本";
            String parentName = (taskName != null && !taskName.isBlank())
                    ? taskName.trim()
                    : String.format("%s · %s (%d 仓)", effMode == ScanExecutionMode.SCHEDULED ? "计划触发" : "批量扫描", parentVersion, readyItems.size());

            parent = ScanTask.createBatchParent(
                    parentName, scheduleId, effMode, parentVersion,
                    readyItems.size(), effRetries, effConc, effTimeout, effActor, now
            );
            parent = scanTaskRepository.save(parent);
        }

        List<ScanTask> leaves = new ArrayList<>();
        for (PrecheckItemDto item : readyItems) {
            RepoAssetQueryPort.RepoAssetSnapshot rb = repoAssetQueryPort.findById(item.repoBranchId()).orElseThrow();
            RepoAssetQueryPort.ComputeResolutionSnapshot computeSnap = repoAssetQueryPort
                    .resolveEffectiveCompute(rb.id(), true)
                    .orElse(new RepoAssetQueryPort.ComputeResolutionSnapshot(
                            null, null, null, null, ComputeResolveMode.UNCONFIGURED
                    ));
            String leafName = (parent == null && taskName != null && !taskName.isBlank())
                    ? taskName.trim()
                    : (effMode == ScanExecutionMode.SCHEDULED ? "定期扫描 · " : "立即扫描 · ") + rb.repoName();
            leaves.add(ScanTask.createLeaf(
                    leafName,
                    parent != null ? parent.getId() : null,
                    scheduleId,
                    effMode,
                    rb.versionCode(),
                    rb.id(),
                    rb.repoName(),
                    rb.gitUrl(),
                    rb.branch(),
                    rb.lastCommitSha(),
                    rb.tokenId(),
                    rb.tokenName(),
                    computeSnap.computeAccountId(),
                    computeSnap.accountName(),
                    computeSnap.resolveMode(),
                    rb.lastScanId(),
                    effRetries,
                    effConc,
                    effTimeout,
                    forceFullScan,
                    effActor,
                    now
            ));
        }
        List<ScanTask> savedLeaves = scanTaskRepository.saveAll(leaves);
        if (scheduleId == null || scheduleId.isBlank()) {
            String targetId = parent != null ? parent.getId() : savedLeaves.get(0).getId();
            String targetName = parent != null ? parent.getTaskName() : savedLeaves.get(0).getTaskName();
            String effVer = parent != null ? parent.getVersionCode() : savedLeaves.get(0).getVersionCode();
            auditLogPort.record(AuditLogPort.AuditRecordCommand.withActor(
                    effActor,
                    UserContextHolder.currentRoleLabel("ADMIN"),
                    "SCAN_TASK_CREATE",
                    "发起 AI Agent 扫描任务",
                    AuditModule.SCANNING,
                    "SCAN_TASK",
                    targetId,
                    targetName,
                    AuditResult.SUCCESS,
                    "创建 " + effMode.name() + " 扫描任务（覆盖 " + savedLeaves.size() + " 个仓库分支，冲突跳过 " + skipped.size() + " 个）",
                    null,
                    Map.of(
                            "execution_mode", effMode.name(),
                            "created_count", savedLeaves.size(),
                            "version_code", effVer
                    )
            ));
        }
        sshScanOrchestratorService.triggerDispatchSoon(200L);
        return new CreateTasksOutcomeDto(parent, savedLeaves, skipped, failed);
    }

    @Transactional
    public Optional<ClaimedTaskPayload> claimNextTaskForWorker(String workerId) {
        if (workerId == null || workerId.isBlank()) {
            throw new DomainException("worker_id 不能为空。");
        }
        Optional<ScanTask> claimedOpt = scanTaskRepository.claimNextQueuedLeaf(
                workerId.trim(), maxGlobalConcurrency, Instant.now()
        );
        if (claimedOpt.isEmpty()) {
            return Optional.empty();
        }
        ScanTask task = claimedOpt.get();
        rollupParentIfPresent(task.getParentTaskId(), Instant.now());

        RepoAssetQueryPort.RepoAssetSnapshot rb = task.getRepoBranchId() != null
                ? repoAssetQueryPort.findById(task.getRepoBranchId()).orElse(null)
                : null;
        RepoAssetQueryPort.GitCredentialLease lease = task.getTokenId() != null
                ? repoAssetQueryPort.decryptGitCredential(task.getTokenId()).orElse(null)
                : null;
        RepoAssetQueryPort.ComputeCredentialLease computeLease = task.getRepoBranchId() != null
                ? repoAssetQueryPort.resolveAndLeaseComputeCredential(task.getRepoBranchId()).orElse(null)
                : null;

        if (computeLease != null) {
            task.applyClaimedCompute(
                    computeLease.computeAccountId(),
                    computeLease.accountName(),
                    computeLease.resolveMode()
            );
            task = scanTaskRepository.save(task);
        }

        return Optional.of(new ClaimedTaskPayload(
                task.getId(),
                task.getParentTaskId(),
                task.getRepoBranchId(),
                task.getRepoName(),
                task.getGitUrl(),
                task.getTargetBranch(),
                task.getVersionCode(),
                rb != null ? rb.lastCommitSha() : "0000000000000000000000000000000000000000",
                task.getTimeoutMinutes(),
                lease,
                computeLease
        ));
    }

    @Transactional
    public boolean heartbeatFromWorker(String taskId, String workerId) {
        ScanTask task = scanTaskRepository.findByIdForUpdate(taskId)
                .orElseThrow(() -> new ResourceNotFoundException("扫描任务不存在。"));
        boolean shouldContinue = task.recordHeartbeat(workerId, Instant.now());
        scanTaskRepository.save(task);
        return shouldContinue;
    }

    @Transactional
    public ScanTask completeTaskCallback(
            String taskId,
            String statusRaw,
            String commitSha,
            JsonNode sarifPayload,
            String errorMessage,
            Long durationMs
    ) {
        ScanTask task = scanTaskRepository.findByIdForUpdate(taskId)
                .orElseThrow(() -> new ResourceNotFoundException("扫描任务不存在。"));
        Instant now = Instant.now();

        if ("FAILED".equalsIgnoreCase(statusRaw)) {
            task.markFailedOrAutoRetry(errorMessage, durationMs, now);
            ScanTask saved = scanTaskRepository.save(task);
            rollupParentIfPresent(saved.getParentTaskId(), now);
            if (saved.getStatus() == ScanTaskStatus.FAILED) {
                String msg = saved.getErrorMessage() != null && !saved.getErrorMessage().isBlank()
                        ? saved.getErrorMessage()
                        : saved.getStatusMessage();
                alertNotificationPort.emit(new AlertNotificationPort.AlertEmitCommand(
                        AlertNotificationCategory.SCAN_FAILED,
                        AlertNotificationSeverity.HIGH,
                        "扫描任务失败：" + saved.getRepoName() + " (" + saved.getTargetBranch() + ")",
                        msg,
                        "SCAN_TASK",
                        saved.getId(),
                        saved.getVersionCode(),
                        saved.getRepoBranchId(),
                        "scan-tasks",
                        "task-failed:" + saved.getId()
                ));
            }
            return saved;
        }

        if ("SKIPPED_UNCHANGED".equalsIgnoreCase(statusRaw) && task.getRepoBranchId() != null) {
            SarifIngestionPort.SarifIngestionOutcome skipOutcome = sarifIngestionPort.recordSkippedRun(
                    task.getRepoBranchId(),
                    commitSha,
                    durationMs != null ? durationMs : 120L,
                    "git ls-remote HEAD 未变化，跳过 secguard-clang 扫描"
            );
            task.markSucceeded(skipOutcome.scanRunId(), 0, 0, 0, 0, durationMs, "代码未变更，已快速跳过扫描", now);
            ScanTask saved = scanTaskRepository.save(task);
            rollupParentIfPresent(saved.getParentTaskId(), now);
            return saved;
        }

        if (task.getRepoBranchId() != null && sarifPayload != null) {
            SarifIngestionPort.SarifIngestionOutcome outcome = sarifIngestionPort.ingestSarifPayload(
                    task.getRepoBranchId(),
                    commitSha,
                    task.getExecutionMode() == ScanExecutionMode.SCHEDULED
                            ? ScanTriggerMode.SCHEDULED_WORKER
                            : ScanTriggerMode.MANUAL_UPLOAD,
                    sarifPayload,
                    durationMs != null ? durationMs : 0L
            );
            task.markSucceeded(
                    outcome.scanRunId(),
                    outcome.totalReported(),
                    outcome.newOpenCount(),
                    outcome.inheritedFpCount(),
                    outcome.fixedCount(),
                    durationMs,
                    "已完成 SARIF 扫描与误报继承入库",
                    now
            );
        } else {
            task.markSucceeded(null, 0, 0, 0, 0, durationMs, "扫描完成（无新增 SARIF 报告）", now);
        }

        ScanTask saved = scanTaskRepository.save(task);
        rollupParentIfPresent(saved.getParentTaskId(), now);
        return saved;
    }

    @Transactional
    public ScanTask cancelTask(String taskId) {
        ScanTask task = scanTaskRepository.findByIdForUpdate(taskId)
                .orElseThrow(() -> new ResourceNotFoundException("扫描任务不存在。"));
        if (task.isBatchParent()) {
            authSupport.requireGlobalExecution(
                    "SCAN_TASK_CANCEL_DENIED", "越权取消批量扫描任务", "SCAN_TASK", task.getId(), task.getTaskName(),
                    "仅系统管理员或安全工程师可取消批量父任务"
            );
        } else {
            authSupport.requireRepoExecution(
                    task.getRepoBranchId(), "SCAN_TASK_CANCEL_DENIED", "越权取消扫描任务", "SCAN_TASK", task.getId()
            );
        }
        String beforeStatus = task.getStatus().name();
        Instant now = Instant.now();
        if (task.isBatchParent()) {
            List<ScanTask> children = scanTaskRepository.findByParentTaskId(task.getId());
            List<Runnable> sshAbortActions = new ArrayList<>();
            for (ScanTask child : children) {
                if (!child.getStatus().isTerminal()) {
                    String computeId = child.getComputeAccountId();
                    String backend = child.getExecutionBackend();
                    Long remotePid = child.getRemotePid();
                    String remoteWorkDir = child.getRemoteWorkDir();
                    if ("SSH_CONTAINER".equals(backend)) {
                        sshAbortActions.add(() -> sshScanOrchestratorService.abortSshProcess(computeId, backend, remotePid, remoteWorkDir));
                    }
                    child.cancel(now);
                }
            }
            scanTaskRepository.saveAll(children);
            task.rollupFromChildren(children, now);
            ScanTask savedParent = scanTaskRepository.save(task);
            sshAbortActions.forEach(Runnable::run);
            auditLogPort.record(AuditLogPort.AuditRecordCommand.success(
                    "SCAN_TASK_CANCEL",
                    "取消批量扫描任务",
                    AuditModule.SCANNING,
                    "SCAN_TASK",
                    savedParent.getId(),
                    savedParent.getTaskName(),
                    "取消批量扫描任务 " + savedParent.getTaskName(),
                    Map.of("status", beforeStatus),
                    Map.of("status", savedParent.getStatus().name())
            ));
            return savedParent;
        }
        String computeId = task.getComputeAccountId();
        String backend = task.getExecutionBackend();
        Long remotePid = task.getRemotePid();
        String remoteWorkDir = task.getRemoteWorkDir();
        task.cancel(now);
        ScanTask saved = scanTaskRepository.save(task);
        rollupParentIfPresent(saved.getParentTaskId(), now);
        sshScanOrchestratorService.abortSshProcess(computeId, backend, remotePid, remoteWorkDir);
        auditLogPort.record(AuditLogPort.AuditRecordCommand.success(
                "SCAN_TASK_CANCEL",
                "取消扫描任务",
                AuditModule.SCANNING,
                "SCAN_TASK",
                saved.getId(),
                saved.getTaskName(),
                "取消扫描任务 " + saved.getTaskName(),
                Map.of("status", beforeStatus),
                Map.of("status", saved.getStatus().name())
        ));
        return saved;
    }

    @Transactional
    public ScanTask retryTask(String taskId) {
        ScanTask task = scanTaskRepository.findByIdForUpdate(taskId)
                .orElseThrow(() -> new ResourceNotFoundException("扫描任务不存在。"));
        if (task.isBatchParent()) {
            authSupport.requireGlobalExecution(
                    "SCAN_TASK_RETRY_DENIED", "越权重试批量扫描任务", "SCAN_TASK", task.getId(), task.getTaskName(),
                    "仅系统管理员或安全工程师可重试批量父任务"
            );
        } else {
            authSupport.requireRepoExecution(
                    task.getRepoBranchId(), "SCAN_TASK_RETRY_DENIED", "越权重试扫描任务", "SCAN_TASK", task.getId()
            );
        }
        String beforeStatus = task.getStatus().name();
        Instant now = Instant.now();
        task.manualRetry(now);
        ScanTask saved = scanTaskRepository.save(task);
        rollupParentIfPresent(saved.getParentTaskId(), now);
        sshScanOrchestratorService.triggerDispatchSoon(200L);
        auditLogPort.record(AuditLogPort.AuditRecordCommand.success(
                "SCAN_TASK_RETRY",
                "重试扫描任务",
                AuditModule.SCANNING,
                "SCAN_TASK",
                saved.getId(),
                saved.getTaskName(),
                "重新将失败/取消的任务 " + saved.getTaskName() + " 放回执行队列",
                Map.of("status", beforeStatus),
                Map.of("status", saved.getStatus().name())
        ));
        return saved;
    }

    @Transactional
    public void rollupParentIfPresent(String parentTaskId, Instant now) {
        if (parentTaskId == null || parentTaskId.isBlank()) {
            return;
        }
        scanTaskRepository.findByIdForUpdate(parentTaskId).ifPresent(parent -> {
            List<ScanTask> children = scanTaskRepository.findByParentTaskId(parentTaskId);
            parent.rollupFromChildren(children, now);
            scanTaskRepository.save(parent);
        });
    }

    @Transactional(readOnly = true)
    public Map<String, Object> queryTasks(
            String version,
            String executionMode,
            String status,
            String kind,
            String parentTaskId,
            String scheduleId,
            String search,
            boolean topLevelOnly,
            SchedulerStatusDto schedulerStatus
    ) {
        List<ScanTask> all = scanTaskRepository.findAllOrderByCreatedDesc();
        List<ScanTask> filtered = all.stream().filter(t -> {
            if (parentTaskId != null && !parentTaskId.isBlank()) {
                return parentTaskId.equals(t.getParentTaskId());
            }
            if ("batches".equals(kind)) {
                return t.isBatchParent();
            }
            if ("tasks".equals(kind)) {
                return !t.isBatchParent();
            }
            if (scheduleId != null && !scheduleId.isBlank()) {
                return scheduleId.equals(t.getScheduleId()) && (!topLevelOnly || t.getParentTaskId() == null);
            }
            return !topLevelOnly || t.getParentTaskId() == null;
        }).filter(t -> {
            if (scheduleId != null && !scheduleId.isBlank() && ("batches".equals(kind) || "tasks".equals(kind))) {
                return scheduleId.equals(t.getScheduleId());
            }
            return true;
        }).filter(t -> version == null || version.isBlank() || version.equals(t.getVersionCode()) || "多版本".equals(t.getVersionCode()))
          .filter(t -> executionMode == null || executionMode.isBlank() || executionMode.equalsIgnoreCase(t.getExecutionMode().name()))
          .filter(t -> status == null || status.isBlank() || status.equalsIgnoreCase(t.getStatus().name()))
          .filter(t -> {
              if (search == null || search.isBlank()) return true;
              String q = search.trim().toLowerCase(Locale.ROOT);
              return t.getId().toLowerCase(Locale.ROOT).contains(q)
                      || t.getTaskName().toLowerCase(Locale.ROOT).contains(q)
                      || t.getRepoName().toLowerCase(Locale.ROOT).contains(q)
                      || t.getTargetBranch().toLowerCase(Locale.ROOT).contains(q);
          })
          .toList();

        List<ScanTask> topLevel = all.stream().filter(t -> t.getParentTaskId() == null).toList();
        TaskListStats stats = new TaskListStats(
                topLevel.size(),
                topLevel.stream().filter(t -> t.getStatus() == ScanTaskStatus.PENDING || t.getStatus() == ScanTaskStatus.QUEUED).count(),
                topLevel.stream().filter(t -> t.getStatus() == ScanTaskStatus.RUNNING).count(),
                topLevel.stream().filter(t -> t.getStatus() == ScanTaskStatus.SUCCEEDED).count(),
                topLevel.stream().filter(t -> t.getStatus() == ScanTaskStatus.PARTIAL_FAILED).count(),
                topLevel.stream().filter(t -> t.getStatus() == ScanTaskStatus.FAILED).count(),
                topLevel.stream().filter(t -> t.getStatus() == ScanTaskStatus.CANCELLED).count()
        );

        Map<String, Object> adapterInfo = new LinkedHashMap<>();
        adapterInfo.put("connected", schedulerStatus.workerAdapterConnected());
        adapterInfo.put("max_concurrency", maxGlobalConcurrency);
        adapterInfo.put("active_running_slots", schedulerStatus.activeRunningSlots());
        adapterInfo.put("queued_waiting_count", schedulerStatus.queuedWaitingCount());
        adapterInfo.put("ssh_ready_accounts_count", schedulerStatus.sshReadyAccountsCount());
        adapterInfo.put("ssh_active_tasks_count", schedulerStatus.sshActiveTasksCount());
        adapterInfo.put("pending_endpoints", schedulerStatus.pendingWorkerEndpoints());

        Map<String, Object> resp = new LinkedHashMap<>();
        resp.put("tasks", filtered);
        resp.put("stats", stats);
        resp.put("scheduler_status", schedulerStatus);
        resp.put("adapter_info", adapterInfo);
        return resp;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> getTaskDetail(String taskId) {
        ScanTask task = scanTaskRepository.findById(taskId)
                .orElseThrow(() -> new ResourceNotFoundException("扫描任务不存在。"));
        List<ScanTask> subtasks = task.isBatchParent()
                ? scanTaskRepository.findByParentTaskId(task.getId())
                : List.of();
        return Map.of("task", task, "subtasks", subtasks);
    }

    public Map<String, Object> getTaskLogs(String taskId) {
        ScanTask task = scanTaskRepository.findById(taskId)
                .orElseThrow(() -> new ResourceNotFoundException("扫描任务不存在。"));
        authSupport.requireTaskLogReadAccess(
                task.isBatchParent(),
                task.getRepoBranchId(),
                task.getId(),
                task.getTaskName()
        );

        sshScanOrchestratorService.syncTaskLogsOnDemand(taskId);

        ScanTask refreshed = scanTaskRepository.findById(taskId).orElse(task);
        SshScanOrchestratorService.TaskLogReadResult fileLog =
                sshScanOrchestratorService.readTaskLog(taskId, 256 * 1024);
        String logContent = (fileLog.content() != null && !fileLog.content().isEmpty())
                ? fileLog.content()
                : (refreshed.getExecutionLogTail() != null ? refreshed.getExecutionLogTail() : "");
        long logBytes = fileLog.totalBytes() > 0L
                ? fileLog.totalBytes()
                : logContent.getBytes(StandardCharsets.UTF_8).length;

        Instant updatedAt = refreshed.getLastHeartbeatAt() != null
                ? refreshed.getLastHeartbeatAt()
                : (refreshed.getCompletedAt() != null
                        ? refreshed.getCompletedAt()
                        : (refreshed.getStartedAt() != null ? refreshed.getStartedAt() : refreshed.getCreatedAt()));

        Map<String, Object> resp = new LinkedHashMap<>();
        resp.put("task_id", refreshed.getId());
        resp.put("status", refreshed.getStatus().name());
        resp.put("execution_backend", refreshed.getExecutionBackend());
        resp.put("execution_phase", refreshed.getExecutionPhase() != null ? refreshed.getExecutionPhase() : "QUEUED");
        resp.put("ssh_host", refreshed.getSshHost());
        resp.put("agent_cli", refreshed.getAgentCli());
        resp.put("remote_pid", refreshed.getRemotePid());
        resp.put("log_content", logContent);
        resp.put("log_bytes", logBytes);
        resp.put("updated_at", updatedAt);
        return resp;
    }

    private List<String> resolveRepoBranchIds(List<String> repoBranchIds, String versionCode) {
        if (repoBranchIds != null && !repoBranchIds.isEmpty()) {
            return repoBranchIds;
        }
        if (versionCode != null && !versionCode.isBlank()) {
            return repoAssetQueryPort.findByVersion(versionCode.trim()).stream()
                    .map(RepoAssetQueryPort.RepoAssetSnapshot::id)
                    .toList();
        }
        return List.of();
    }
}
