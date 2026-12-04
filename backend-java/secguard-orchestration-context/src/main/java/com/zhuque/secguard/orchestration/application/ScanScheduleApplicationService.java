package com.zhuque.secguard.orchestration.application;

import com.zhuque.secguard.orchestration.domain.model.schedule.ScanSchedule;
import com.zhuque.secguard.orchestration.domain.model.task.ScanTask;
import com.zhuque.secguard.orchestration.domain.repository.ScanScheduleRepository;
import com.zhuque.secguard.orchestration.domain.repository.ScanTaskRepository;
import com.zhuque.secguard.shared.domain.DomainException;
import com.zhuque.secguard.shared.domain.ResourceNotFoundException;
import com.zhuque.secguard.shared.kernel.AlertNotificationCategory;
import com.zhuque.secguard.shared.kernel.AlertNotificationSeverity;
import com.zhuque.secguard.shared.kernel.AuditModule;
import com.zhuque.secguard.shared.kernel.AuditResult;
import com.zhuque.secguard.shared.kernel.FiveFieldCronSupport;
import com.zhuque.secguard.shared.kernel.OverlapPolicy;
import com.zhuque.secguard.shared.kernel.ScanExecutionMode;
import com.zhuque.secguard.shared.kernel.ScanTaskStatus;
import com.zhuque.secguard.shared.kernel.ScheduleFrequency;
import com.zhuque.secguard.shared.port.AlertNotificationPort;
import com.zhuque.secguard.shared.port.AuditLogPort;
import com.zhuque.secguard.shared.port.RepoAssetQueryPort;
import com.zhuque.secguard.shared.security.UserContextHolder;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

@Service
public class ScanScheduleApplicationService {

    private final ScanScheduleRepository scheduleRepository;
    private final ScanTaskRepository taskRepository;
    private final ScanOrchestrationApplicationService orchestrationService;
    private final RepoAssetQueryPort repoAssetQueryPort;
    private final AlertNotificationPort alertNotificationPort;
    private final AuditLogPort auditLogPort;
    private final OrchestrationAuthorizationSupport authSupport;
    private final SshScanOrchestratorService sshScanOrchestratorService;
    private final int maxGlobalConcurrency;
    private final int tickIntervalSeconds;
    private final boolean workerAdapterConnected;

    private final AtomicReference<Instant> lastTickAt = new AtomicReference<>();
    private final AtomicReference<Instant> recoveredOnBootAt = new AtomicReference<>();
    private final AtomicInteger recoveredRunningTasks = new AtomicInteger(0);
    private final AtomicInteger timedOutTasksMarked = new AtomicInteger(0);

    public ScanScheduleApplicationService(
            ScanScheduleRepository scheduleRepository,
            ScanTaskRepository taskRepository,
            ScanOrchestrationApplicationService orchestrationService,
            RepoAssetQueryPort repoAssetQueryPort,
            AlertNotificationPort alertNotificationPort,
            AuditLogPort auditLogPort,
            OrchestrationAuthorizationSupport authSupport,
            SshScanOrchestratorService sshScanOrchestratorService,
            @Value("${secguard.scheduler.max-global-concurrency:4}") int maxGlobalConcurrency,
            @Value("${secguard.scheduler.tick-ms:15000}") long tickMs,
            @Value("${secguard.worker.connected:true}") boolean workerAdapterConnected
    ) {
        this.scheduleRepository = scheduleRepository;
        this.taskRepository = taskRepository;
        this.orchestrationService = orchestrationService;
        this.repoAssetQueryPort = repoAssetQueryPort;
        this.alertNotificationPort = alertNotificationPort;
        this.auditLogPort = auditLogPort;
        this.authSupport = authSupport;
        this.sshScanOrchestratorService = sshScanOrchestratorService;
        this.maxGlobalConcurrency = Math.max(1, maxGlobalConcurrency);
        this.tickIntervalSeconds = (int) Math.max(1, tickMs / 1000);
        this.workerAdapterConnected = workerAdapterConnected;
    }

    public record TriggerScheduleOutcome(
            ScanSchedule schedule,
            ScanTask parentTask,
            List<ScanTask> createdTasks,
            List<ScanOrchestrationApplicationService.SkippedOrFailedItem> skipped,
            List<ScanOrchestrationApplicationService.SkippedOrFailedItem> failed
    ) {}

    @Transactional(readOnly = true)
    public List<ScanSchedule> listSchedules(String version) {
        return (version != null && !version.isBlank())
                ? scheduleRepository.findByVersionCode(version.trim())
                : scheduleRepository.findAllOrderByCreatedDesc();
    }

    @Transactional
    public ScanSchedule createSchedule(
            String name,
            ScanSchedule.ScopeType scopeType,
            String versionCode,
            String repoBranchId,
            ScheduleFrequency frequency,
            String cronExpression,
            String runTime,
            Integer dayOfWeek,
            String timezone,
            Integer concurrencyLimit,
            Integer timeoutMinutes,
            Integer staggerSeconds,
            OverlapPolicy overlapPolicy,
            Integer maxRetries,
            Boolean enabled,
            String createdBy
    ) {
        RepoAssetQueryPort.RepoAssetSnapshot repoSnap = null;
        if (scopeType == ScanSchedule.ScopeType.SINGLE_REPO && repoBranchId != null && !repoBranchId.isBlank()) {
            repoSnap = repoAssetQueryPort.findById(repoBranchId)
                    .orElseThrow(() -> new ResourceNotFoundException("指定的仓库资产不存在。"));
            authSupport.requireRepoExecution(
                    repoSnap.id(), "SCAN_SCHEDULE_CREATE_DENIED", "越权创建单仓库扫描计划", "SCAN_SCHEDULE", repoSnap.id()
            );
        } else {
            authSupport.requireGlobalExecution(
                    "SCAN_SCHEDULE_CREATE_DENIED", "越权创建全版本扫描计划", "SCAN_SCHEDULE", versionCode, name,
                    "仅系统管理员或安全工程师可创建整版本级定期扫描计划"
            );
        }
        String effActor = (createdBy != null && !createdBy.isBlank())
                ? createdBy.trim()
                : UserContextHolder.currentActorOrDefault("安全治理管理员");
        ScanSchedule schedule = ScanSchedule.create(
                name,
                scopeType,
                repoSnap != null ? repoSnap.versionCode() : versionCode,
                repoSnap != null ? repoSnap.id() : null,
                repoSnap != null ? repoSnap.repoName() : null,
                repoSnap != null ? repoSnap.branch() : null,
                frequency,
                cronExpression,
                runTime,
                dayOfWeek,
                timezone,
                concurrencyLimit,
                timeoutMinutes,
                staggerSeconds,
                overlapPolicy,
                maxRetries,
                enabled == null || enabled,
                effActor,
                Instant.now()
        );
        ScanSchedule saved = scheduleRepository.save(schedule);
        auditLogPort.record(AuditLogPort.AuditRecordCommand.withActor(
                effActor,
                UserContextHolder.currentRoleLabel("ADMIN"),
                "SCAN_SCHEDULE_CREATE",
                "新建定期扫描计划",
                AuditModule.SCANNING,
                "SCAN_SCHEDULE",
                saved.getId(),
                saved.getName(),
                AuditResult.SUCCESS,
                "创建扫描计划「" + saved.getName() + "」（版本 " + saved.getVersionCode() + " · " + saved.getCronExpression() + "）",
                null,
                Map.of(
                        "version_code", saved.getVersionCode(),
                        "cron_expression", saved.getCronExpression(),
                        "enabled", saved.isEnabled()
                )
        ));
        return saved;
    }

    @Transactional
    public ScanSchedule updateSchedule(
            String id,
            String name,
            ScanSchedule.ScopeType scopeType,
            String versionCode,
            String repoBranchId,
            Boolean enabled,
            ScheduleFrequency frequency,
            String cronExpression,
            String runTime,
            Integer dayOfWeek,
            String timezone,
            Integer concurrencyLimit,
            Integer timeoutMinutes,
            Integer staggerSeconds,
            OverlapPolicy overlapPolicy,
            Integer maxRetries
    ) {
        ScanSchedule schedule = scheduleRepository.findById(id)
                .orElseThrow(() -> new ResourceNotFoundException("扫描计划不存在。"));
        ScanSchedule.ScopeType effScope = scopeType != null ? scopeType : schedule.getScopeType();
        if (effScope == ScanSchedule.ScopeType.VERSION_ALL || schedule.getScopeType() == ScanSchedule.ScopeType.VERSION_ALL) {
            authSupport.requireGlobalExecution(
                    "SCAN_SCHEDULE_UPDATE_DENIED", "越权修改整版本扫描计划", "SCAN_SCHEDULE", schedule.getId(), schedule.getName(),
                    "仅系统管理员或安全工程师可修改整版本级扫描计划"
            );
        } else {
            String targetRb = (repoBranchId != null && !repoBranchId.isBlank()) ? repoBranchId : schedule.getRepoBranchId();
            authSupport.requireRepoExecution(
                    targetRb, "SCAN_SCHEDULE_UPDATE_DENIED", "越权修改单仓库扫描计划", "SCAN_SCHEDULE", schedule.getId()
            );
        }
        Map<String, Object> beforeState = Map.of(
                "enabled", schedule.isEnabled(),
                "cron_expression", schedule.getCronExpression(),
                "run_time", schedule.getRunTime()
        );

        RepoAssetQueryPort.RepoAssetSnapshot repoSnap = null;
        if (repoBranchId != null && !repoBranchId.isBlank()) {
            repoSnap = repoAssetQueryPort.findById(repoBranchId)
                    .orElseThrow(() -> new ResourceNotFoundException("指定的仓库资产不存在。"));
        }

        schedule.updateConfiguration(
                name,
                scopeType,
                versionCode,
                repoSnap != null ? repoSnap.id() : repoBranchId,
                repoSnap != null ? repoSnap.repoName() : null,
                repoSnap != null ? repoSnap.branch() : null,
                enabled,
                frequency,
                cronExpression,
                runTime,
                dayOfWeek,
                timezone,
                concurrencyLimit,
                timeoutMinutes,
                staggerSeconds,
                overlapPolicy,
                maxRetries,
                Instant.now()
        );
        ScanSchedule saved = scheduleRepository.save(schedule);
        auditLogPort.record(AuditLogPort.AuditRecordCommand.success(
                "SCAN_SCHEDULE_UPDATE",
                "更新定期扫描计划",
                AuditModule.SCANNING,
                "SCAN_SCHEDULE",
                saved.getId(),
                saved.getName(),
                "修改扫描计划「" + saved.getName() + "」配置（启用：" + saved.isEnabled() + "，cron：" + saved.getCronExpression() + "）",
                beforeState,
                Map.of(
                        "enabled", saved.isEnabled(),
                        "cron_expression", saved.getCronExpression(),
                        "run_time", saved.getRunTime()
                )
        ));
        return saved;
    }

    @Transactional
    public TriggerScheduleOutcome triggerManually(String scheduleId, String actor) {
        ScanSchedule schedule = scheduleRepository.findById(scheduleId)
                .orElseThrow(() -> new ResourceNotFoundException("扫描计划不存在。"));
        if (schedule.getScopeType() == ScanSchedule.ScopeType.VERSION_ALL) {
            authSupport.requireGlobalExecution(
                    "SCAN_SCHEDULE_TRIGGER_DENIED", "越权触发整版本扫描计划", "SCAN_SCHEDULE", schedule.getId(), schedule.getName(),
                    "仅系统管理员或安全工程师可手动触发整版本扫描计划"
            );
        } else {
            authSupport.requireRepoExecution(
                    schedule.getRepoBranchId(), "SCAN_SCHEDULE_TRIGGER_DENIED", "越权触发单仓库扫描计划", "SCAN_SCHEDULE", schedule.getId()
            );
        }
        String effActor = (actor != null && !actor.isBlank())
                ? actor.trim()
                : UserContextHolder.currentActorOrDefault("安全治理管理员");
        TriggerScheduleOutcome outcome = executeScheduleDispatch(schedule, null, effActor);
        auditLogPort.record(AuditLogPort.AuditRecordCommand.withActor(
                effActor,
                UserContextHolder.currentRoleLabel("ADMIN"),
                "SCAN_SCHEDULE_TRIGGER",
                "手工触发定期扫描计划",
                AuditModule.SCANNING,
                "SCAN_SCHEDULE",
                schedule.getId(),
                schedule.getName(),
                AuditResult.SUCCESS,
                "立即执行扫描计划「" + schedule.getName() + "」（创建 " + outcome.createdTasks().size() + " 个子任务）",
                null,
                Map.of("created_count", outcome.createdTasks().size())
        ));
        return outcome;
    }

    @Transactional
    public void deleteSchedule(String id) {
        ScanSchedule removed = scheduleRepository.findById(id)
                .orElseThrow(() -> new ResourceNotFoundException("扫描计划不存在。"));
        if (removed.getScopeType() == ScanSchedule.ScopeType.VERSION_ALL) {
            authSupport.requireGlobalExecution(
                    "SCAN_SCHEDULE_DELETE_DENIED", "越权删除整版本扫描计划", "SCAN_SCHEDULE", removed.getId(), removed.getName(),
                    "仅系统管理员或安全工程师可删除整版本级扫描计划"
            );
        } else {
            authSupport.requireRepoExecution(
                    removed.getRepoBranchId(), "SCAN_SCHEDULE_DELETE_DENIED", "越权删除单仓库扫描计划", "SCAN_SCHEDULE", removed.getId()
            );
        }
        scheduleRepository.deleteById(id);
        auditLogPort.record(AuditLogPort.AuditRecordCommand.success(
                "SCAN_SCHEDULE_DELETE",
                "删除定期扫描计划",
                AuditModule.SCANNING,
                "SCAN_SCHEDULE",
                removed.getId(),
                removed.getName(),
                "删除扫描计划「" + removed.getName() + "」",
                Map.of("version_code", removed.getVersionCode(), "cron_expression", removed.getCronExpression()),
                null
        ));
    }

    @Transactional
    public void recoverOnBoot() {
        Instant now = Instant.now();
        recoveredOnBootAt.set(now);
        // Mark orphaned RUNNING tasks with stale heartbeats (>3m for Worker, >5m for SSH_CONTAINER)
        Instant workerCutoff = now.minus(Duration.ofMinutes(3));
        Instant sshCutoff = now.minus(Duration.ofMinutes(5));
        List<ScanTask> candidates = taskRepository.findTimedOutOrStaleRunningLeaves(now, workerCutoff);
        int count = 0;
        for (ScanTask leaf : candidates) {
            boolean timedOut = leaf.getTimeoutAt() != null && leaf.getTimeoutAt().isBefore(now);
            boolean isSsh = "SSH_CONTAINER".equals(leaf.getExecutionBackend());
            boolean stale = leaf.getLastHeartbeatAt() != null && (isSsh
                    ? leaf.getLastHeartbeatAt().isBefore(sshCutoff)
                    : leaf.getLastHeartbeatAt().isBefore(workerCutoff));
            if (!timedOut && !stale) {
                continue;
            }
            String computeId = leaf.getComputeAccountId();
            String backend = leaf.getExecutionBackend();
            Long remotePid = leaf.getRemotePid();
            String remoteWorkDir = leaf.getRemoteWorkDir();
            leaf.markFailedOrAutoRetry("管控面重启恢复：Worker 心跳中断或执行超时，触发恢复重排", null, now);
            ScanTask savedLeaf = taskRepository.save(leaf);
            orchestrationService.rollupParentIfPresent(savedLeaf.getParentTaskId(), now);
            emitFailureAlertIfTerminal(savedLeaf);
            sshScanOrchestratorService.abortSshProcess(computeId, backend, remotePid, remoteWorkDir);
            count++;
        }
        recoveredRunningTasks.set(count);
        sshScanOrchestratorService.triggerDispatchSoon(500L);
    }

    @Transactional
    public void runSchedulerTick() {
        Instant now = Instant.now();
        lastTickAt.set(now);

        // 1. Timeout & stale-heartbeat watchdog (5m grace for SSH_CONTAINER, 3m for QUEUE_ADAPTER)
        Instant workerCutoff = now.minus(Duration.ofMinutes(3));
        Instant sshCutoff = now.minus(Duration.ofMinutes(5));
        List<ScanTask> candidates = taskRepository.findTimedOutOrStaleRunningLeaves(now, workerCutoff);
        int markedCount = 0;
        for (ScanTask leaf : candidates) {
            boolean timedOut = leaf.getTimeoutAt() != null && leaf.getTimeoutAt().isBefore(now);
            boolean isSsh = "SSH_CONTAINER".equals(leaf.getExecutionBackend());
            boolean stale = leaf.getLastHeartbeatAt() != null && (isSsh
                    ? leaf.getLastHeartbeatAt().isBefore(sshCutoff)
                    : leaf.getLastHeartbeatAt().isBefore(workerCutoff));
            if (!timedOut && !stale) {
                continue;
            }
            String computeId = leaf.getComputeAccountId();
            String backend = leaf.getExecutionBackend();
            Long remotePid = leaf.getRemotePid();
            String remoteWorkDir = leaf.getRemoteWorkDir();
            leaf.markFailedOrAutoRetry("执行超时或心跳失联（超过 " + leaf.getTimeoutMinutes() + " 分钟阈值）", null, now);
            ScanTask savedLeaf = taskRepository.save(leaf);
            orchestrationService.rollupParentIfPresent(savedLeaf.getParentTaskId(), now);
            emitFailureAlertIfTerminal(savedLeaf);
            sshScanOrchestratorService.abortSshProcess(computeId, backend, remotePid, remoteWorkDir);
            markedCount++;
        }
        if (markedCount > 0) {
            timedOutTasksMarked.addAndGet(markedCount);
        }

        // 2. Evaluate due schedules with atomic slot reservation
        for (ScanSchedule sched : scheduleRepository.findEnabledSchedules()) {
            String slotKey = FiveFieldCronSupport.slotKey(sched.getTimezone(), now);
            if (!sched.isDueForSlot(now, slotKey)) {
                continue;
            }
            if (sched.getOverlapPolicy() == OverlapPolicy.SKIP_IF_RUNNING
                    && taskRepository.hasActiveTaskForSchedule(sched.getId())) {
                continue;
            }
            Instant nextRun = sched.computeNextRunAfter(now.plusSeconds(60));
            boolean reserved = scheduleRepository.tryClaimTriggerSlot(sched.getId(), slotKey, now, nextRun);
            if (!reserved) {
                continue; // another instance claimed this minute slot
            }
            TriggerScheduleOutcome outcome = executeScheduleDispatch(sched, slotKey, "调度引擎 (ShedLock)");
            auditLogPort.record(new AuditLogPort.AuditRecordCommand(
                    "调度引擎 (ShedLock)",
                    "SYSTEM_SCHEDULER",
                    "SCAN_SCHEDULE_TRIGGER",
                    "定时扫描计划自动触发",
                    AuditModule.SCANNING,
                    "SCAN_SCHEDULE",
                    sched.getId(),
                    sched.getName(),
                    AuditResult.SUCCESS,
                    "127.0.0.1",
                    "SCHEDULER /tick",
                    "按计划触发扫描批次（覆盖 " + outcome.createdTasks().size() + " 个仓库分支）",
                    null,
                    Map.of(
                            "version_code", sched.getVersionCode(),
                            "total_subtasks", outcome.createdTasks().size(),
                            "concurrency_limit", sched.getConcurrencyLimit()
                    )
            ));
        }
    }

    private void emitFailureAlertIfTerminal(ScanTask task) {
        if (task.getStatus() != ScanTaskStatus.FAILED) {
            return;
        }
        String msg = (task.getErrorMessage() != null && !task.getErrorMessage().isBlank())
                ? task.getErrorMessage()
                : task.getStatusMessage();
        alertNotificationPort.emit(new AlertNotificationPort.AlertEmitCommand(
                AlertNotificationCategory.SCAN_FAILED,
                AlertNotificationSeverity.HIGH,
                "定时扫描失败：" + task.getRepoName() + " (" + task.getTargetBranch() + ")",
                msg,
                "SCAN_TASK",
                task.getId(),
                task.getVersionCode(),
                task.getRepoBranchId(),
                "scan-tasks",
                "task-failed:" + task.getId()
        ));
    }

    @Transactional(readOnly = true)
    public ScanOrchestrationApplicationService.SchedulerStatusDto getSchedulerStatus() {
        long activeSchedules = scheduleRepository.findEnabledSchedules().size();
        long sshReadyCount = repoAssetQueryPort.countSshReadyAccounts();
        long sshActiveCount = taskRepository.countRunningSshLeaves();
        return new ScanOrchestrationApplicationService.SchedulerStatusDto(
                true,
                "BACKEND_PERSISTENT_LOOP",
                tickIntervalSeconds,
                lastTickAt.get(),
                recoveredOnBootAt.get(),
                recoveredRunningTasks.get(),
                timedOutTasksMarked.get(),
                activeSchedules,
                maxGlobalConcurrency,
                taskRepository.countRunningLeaves(),
                taskRepository.countQueuedLeaves(),
                workerAdapterConnected || sshReadyCount > 0,
                sshReadyCount,
                sshActiveCount,
                List.of(
                        "POST /api/compute-accounts/:id/probe-ssh (Phase 1 SSH 固定容器连通性与 codeagent 探测)",
                        "GET /api/scan-tasks/:id/logs (Phase 1 SFTP 增量实时日志流读取)",
                        "POST /api/scan-tasks/claim (Worker/Jenkins 算力感知公平调度出队)",
                        "POST /api/scan-tasks/:id/complete (回传 SARIF / SKIPPED_UNCHANGED)"
                )
        );
    }

    private TriggerScheduleOutcome executeScheduleDispatch(ScanSchedule schedule, String slotKey, String actor) {
        List<String> targetIds;
        if (schedule.getScopeType() == ScanSchedule.ScopeType.SINGLE_REPO) {
            if (schedule.getRepoBranchId() == null) {
                throw new DomainException("单仓库计划未绑定仓库资产。");
            }
            targetIds = List.of(schedule.getRepoBranchId());
        } else {
            targetIds = repoAssetQueryPort.findByVersion(schedule.getVersionCode()).stream()
                    .map(RepoAssetQueryPort.RepoAssetSnapshot::id)
                    .toList();
        }
        if (targetIds.isEmpty()) {
            throw new DomainException("计划目标范围内暂无可扫描仓库资产。");
        }

        ScanOrchestrationApplicationService.CreateTasksOutcomeDto created = orchestrationService.createScanTasks(
                ScanExecutionMode.SCHEDULED,
                targetIds,
                schedule.getVersionCode(),
                "计划触发 · " + schedule.getName(),
                actor,
                schedule.getConcurrencyLimit(),
                schedule.getTimeoutMinutes(),
                schedule.getId(),
                schedule.getMaxRetries()
        );

        String lastTaskId = created.parentTask() != null
                ? created.parentTask().getId()
                : created.createdTasks().get(0).getId();
        schedule.recordTriggered(lastTaskId, slotKey, Instant.now());
        ScanSchedule savedSchedule = scheduleRepository.save(schedule);

        return new TriggerScheduleOutcome(
                savedSchedule,
                created.parentTask(),
                created.createdTasks(),
                created.skipped(),
                created.failed()
        );
    }
}
