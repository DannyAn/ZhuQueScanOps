package com.zhuque.secguard.orchestration.application;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.zhuque.secguard.orchestration.domain.model.task.ScanTask;
import com.zhuque.secguard.orchestration.domain.repository.ScanTaskRepository;
import com.zhuque.secguard.shared.kernel.AlertNotificationCategory;
import com.zhuque.secguard.shared.kernel.AlertNotificationSeverity;
import com.zhuque.secguard.shared.kernel.ScanExecutionMode;
import com.zhuque.secguard.shared.kernel.ScanTaskStatus;
import com.zhuque.secguard.shared.kernel.ScanTriggerMode;
import com.zhuque.secguard.shared.port.AlertNotificationPort;
import com.zhuque.secguard.shared.port.GovernanceQueryPort;
import com.zhuque.secguard.shared.port.RepoAssetQueryPort;
import com.zhuque.secguard.shared.port.SarifIngestionPort;
import com.zhuque.secguard.shared.ssh.SshContainerClient;
import jakarta.annotation.PreDestroy;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import java.io.IOException;
import java.io.RandomAccessFile;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.Duration;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.regex.Pattern;

/**
 * Phase 1 SSH Fixed-Container Orchestrator Service:
 * - Dispatches queued tasks to ACTIVE compute accounts with ssh_host configured (Compute-Aware Fair Dispatch)
 * - Polls running SSH_CONTAINER tasks via SFTP for incremental logs, phase tracking, and SARIF collection
 * - Supports on-demand SFTP log sync when UI opens/polls live task logs, and PGID cancellation on abort.
 */
@Service
public class SshScanOrchestratorService {

    private static final Logger log = LoggerFactory.getLogger(SshScanOrchestratorService.class);
    private static final Pattern SAFE_TASK_ID_PATTERN = Pattern.compile("^[a-zA-Z0-9_-]{3,64}$");
    private static final Pattern ERROR_LINE_PATTERN = Pattern.compile("\\[ERROR]|fatal:|error:", Pattern.CASE_INSENSITIVE);
    private static final int DEFAULT_MAX_LOG_BYTES = 256 * 1024;
    private static final int TAIL_DB_BYTES = 8192;

    private final ScanTaskRepository scanTaskRepository;
    private final RepoAssetQueryPort repoAssetQueryPort;
    private final GovernanceQueryPort governanceQueryPort;
    private final SarifIngestionPort sarifIngestionPort;
    private final AlertNotificationPort alertNotificationPort;
    private final ObjectMapper objectMapper;
    private final TransactionTemplate txTemplate;
    private final int maxGlobalConcurrency;
    private final Path taskLogDir;

    private final AtomicBoolean inFlightTick = new AtomicBoolean(false);
    private final AtomicBoolean dispatchSoonScheduled = new AtomicBoolean(false);
    private final ConcurrentHashMap<String, CompletableFuture<Void>> inFlightTaskPolls = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, Long> lastOnDemandSyncMs = new ConcurrentHashMap<>();

    private final ScheduledExecutorService triggerScheduler = Executors.newSingleThreadScheduledExecutor(r -> {
        Thread t = new Thread(r, "secguard-ssh-trigger");
        t.setDaemon(true);
        return t;
    });

    private final ExecutorService pollExecutor = Executors.newFixedThreadPool(4, r -> {
        Thread t = new Thread(r, "secguard-ssh-poller");
        t.setDaemon(true);
        return t;
    });

    public record TaskLogReadResult(String content, long totalBytes, boolean truncated) {}

    private record DispatchCandidate(
            ScanTask task,
            RepoAssetQueryPort.RepoAssetSnapshot repoBranch,
            RepoAssetQueryPort.SshDispatchAccount dispatchAccount,
            double score
    ) {}

    public SshScanOrchestratorService(
            ScanTaskRepository scanTaskRepository,
            RepoAssetQueryPort repoAssetQueryPort,
            GovernanceQueryPort governanceQueryPort,
            SarifIngestionPort sarifIngestionPort,
            AlertNotificationPort alertNotificationPort,
            ObjectMapper objectMapper,
            PlatformTransactionManager transactionManager,
            @Value("${secguard.scheduler.max-global-concurrency:4}") int maxGlobalConcurrency,
            @Value("${secguard.logs.dir:data/task-logs}") String taskLogDirRaw
    ) {
        this.scanTaskRepository = scanTaskRepository;
        this.repoAssetQueryPort = repoAssetQueryPort;
        this.governanceQueryPort = governanceQueryPort;
        this.sarifIngestionPort = sarifIngestionPort;
        this.alertNotificationPort = alertNotificationPort;
        this.objectMapper = objectMapper;
        this.txTemplate = new TransactionTemplate(transactionManager);
        this.maxGlobalConcurrency = Math.max(1, maxGlobalConcurrency);
        this.taskLogDir = Path.of(taskLogDirRaw).toAbsolutePath().normalize();
        try {
            Files.createDirectories(this.taskLogDir);
        } catch (IOException e) {
            log.warn("Failed to initialize task log directory {}: {}", this.taskLogDir, e.getMessage());
        }
    }

    @PreDestroy
    public void shutdown() {
        triggerScheduler.shutdownNow();
        pollExecutor.shutdownNow();
    }

    public void triggerDispatchSoon(long delayMs) {
        if (!dispatchSoonScheduled.compareAndSet(false, true)) {
            return;
        }
        triggerScheduler.schedule(() -> {
            dispatchSoonScheduled.set(false);
            runSshTick();
        }, Math.max(50L, delayMs), TimeUnit.MILLISECONDS);
    }

    public void runSshTick() {
        if (!inFlightTick.compareAndSet(false, true)) {
            return;
        }
        try {
            List<ScanTask> runningSsh = scanTaskRepository.findRunningSshLeaves();
            if (!runningSsh.isEmpty()) {
                List<CompletableFuture<Void>> futures = runningSsh.stream()
                        .filter(t -> t.getComputeAccountId() != null && !t.getComputeAccountId().isBlank()
                                && t.getRemoteWorkDir() != null && !t.getRemoteWorkDir().isBlank())
                        .map(t -> CompletableFuture.runAsync(() -> pollSingleRunningTask(t.getId()), pollExecutor))
                        .toList();
                if (!futures.isEmpty()) {
                    CompletableFuture.allOf(futures.toArray(new CompletableFuture[0]))
                            .orTimeout(30, TimeUnit.SECONDS)
                            .exceptionally(ex -> null)
                            .join();
                }
            }
            dispatchQueuedSshTasks();
        } catch (Exception ex) {
            log.warn("SSH orchestrator tick error: {}", ex.getMessage());
        } finally {
            inFlightTick.set(false);
        }
    }

    public void syncTaskLogsOnDemand(String taskId) {
        Optional<ScanTask> taskOpt = scanTaskRepository.findById(taskId);
        if (taskOpt.isEmpty()) {
            return;
        }
        ScanTask task = taskOpt.get();
        if (task.isBatchParent()
                || task.getStatus() != ScanTaskStatus.RUNNING
                || !"SSH_CONTAINER".equals(task.getExecutionBackend())) {
            return;
        }
        long nowMs = System.currentTimeMillis();
        Long prev = lastOnDemandSyncMs.get(taskId);
        if (prev != null && (nowMs - prev) < 2500L) {
            return;
        }
        lastOnDemandSyncMs.put(taskId, nowMs);
        pollSingleRunningTask(taskId);
    }

    public void abortTaskIfSsh(ScanTask task) {
        if (task == null || task.isBatchParent()) {
            return;
        }
        abortSshProcess(
                task.getComputeAccountId(),
                task.getExecutionBackend(),
                task.getRemotePid(),
                task.getRemoteWorkDir()
        );
    }

    public void abortSshProcess(
            String computeAccountId,
            String executionBackend,
            Long remotePid,
            String remoteWorkDir
    ) {
        if (!"SSH_CONTAINER".equals(executionBackend) || computeAccountId == null || computeAccountId.isBlank()) {
            return;
        }
        if ((remotePid == null || remotePid <= 0) && (remoteWorkDir == null || remoteWorkDir.isBlank())) {
            return;
        }
        repoAssetQueryPort.getDecryptedComputeSshConfig(computeAccountId).ifPresent(ssh -> {
            try {
                SshContainerClient.abortDetachedScan(ssh, remotePid, remoteWorkDir);
            } catch (Exception ex) {
                log.warn("Best-effort SSH abort warning on {}: {}", ssh.sshHost(), ex.getMessage());
            }
        });
    }

    public TaskLogReadResult readTaskLog(String taskId, int maxBytes) {
        int effectiveMax = maxBytes > 0 ? maxBytes : DEFAULT_MAX_LOG_BYTES;
        try {
            Path filePath = getSafeTaskLogPath(taskId);
            if (!Files.exists(filePath)) {
                return new TaskLogReadResult("", 0L, false);
            }
            long totalBytes = Files.size(filePath);
            if (totalBytes == 0L) {
                return new TaskLogReadResult("", 0L, false);
            }
            int readLen = (int) Math.min(totalBytes, effectiveMax);
            long startOffset = Math.max(0L, totalBytes - readLen);
            byte[] buf = new byte[readLen];
            try (RandomAccessFile raf = new RandomAccessFile(filePath.toFile(), "r")) {
                raf.seek(startOffset);
                raf.readFully(buf);
            }
            return new TaskLogReadResult(
                    new String(buf, StandardCharsets.UTF_8),
                    totalBytes,
                    startOffset > 0L
            );
        } catch (Exception ex) {
            return new TaskLogReadResult("", 0L, false);
        }
    }

    public void appendTaskLog(String taskId, String chunk) {
        if (chunk == null || chunk.isEmpty()) {
            return;
        }
        String sanitized = SshContainerClient.sanitizeLogText(chunk, List.of());
        if (sanitized.isEmpty()) {
            return;
        }
        try {
            Files.createDirectories(taskLogDir);
            Path filePath = getSafeTaskLogPath(taskId);
            Files.writeString(
                    filePath,
                    sanitized,
                    StandardCharsets.UTF_8,
                    StandardOpenOption.CREATE,
                    StandardOpenOption.WRITE,
                    StandardOpenOption.APPEND
            );
        } catch (IOException ex) {
            log.warn("Failed to append task log for {}: {}", taskId, ex.getMessage());
        }
    }

    private void pollSingleRunningTask(String taskId) {
        CompletableFuture<Void> existing = inFlightTaskPolls.get(taskId);
        if (existing != null) {
            existing.join();
            return;
        }
        CompletableFuture<Void> future = new CompletableFuture<>();
        CompletableFuture<Void> prev = inFlightTaskPolls.putIfAbsent(taskId, future);
        if (prev != null) {
            prev.join();
            return;
        }

        try {
            ScanTask task = scanTaskRepository.findById(taskId).orElse(null);
            if (task == null
                    || task.isBatchParent()
                    || task.getStatus() != ScanTaskStatus.RUNNING
                    || !"SSH_CONTAINER".equals(task.getExecutionBackend())
                    || task.getComputeAccountId() == null
                    || task.getRemoteWorkDir() == null) {
                return;
            }

            SshContainerClient.ComputeSshConfig ssh = repoAssetQueryPort
                    .getDecryptedComputeSshConfig(task.getComputeAccountId())
                    .orElse(null);
            if (ssh == null) {
                markSshFailedOrRetry(task.getId(), "关联的算力账号 SSH 配置已失效或被清除。", null);
                return;
            }

            List<String> extraSecrets = new ArrayList<>();
            if (task.getTokenId() != null) {
                repoAssetQueryPort.decryptGitCredential(task.getTokenId())
                        .ifPresent(cred -> {
                            if (cred.plaintextSecret() != null && !cred.plaintextSecret().isBlank()) {
                                extraSecrets.add(cred.plaintextSecret());
                            }
                        });
            }

            try {
                SshContainerClient.PollDetachedResult poll = SshContainerClient.pollDetachedScan(
                        new SshContainerClient.PollDetachedRequest(
                                task.getId(),
                                task.getRemotePid() != null ? task.getRemotePid() : 0L,
                                task.getRemoteWorkDir(),
                                task.getLogOffset(),
                                extraSecrets,
                                ssh
                        )
                );

                ScanTask fresh = scanTaskRepository.findById(task.getId()).orElse(null);
                if (fresh == null || fresh.getStatus() != ScanTaskStatus.RUNNING) {
                    return;
                }

                if (!poll.finished()) {
                    if (poll.newLogChunk() != null && !poll.newLogChunk().isEmpty()) {
                        appendTaskLog(task.getId(), poll.newLogChunk());
                    }
                    String logTail = readTailText(task.getId());
                    String statusMsg = describePhase(
                            poll.executionPhase(),
                            fresh.getAgentCli() != null ? fresh.getAgentCli() : ssh.agentCli()
                    );
                    txTemplate.executeWithoutResult(status -> {
                        scanTaskRepository.findByIdForUpdate(task.getId()).ifPresent(locked -> {
                            if (locked.getStatus() == ScanTaskStatus.RUNNING) {
                                locked.updateSshProgress(
                                        poll.nextOffset(),
                                        poll.executionPhase(),
                                        statusMsg,
                                        logTail,
                                        Instant.now()
                                );
                                scanTaskRepository.save(locked);
                            }
                        });
                    });
                    return;
                }

                if (poll.newLogChunk() != null && !poll.newLogChunk().isEmpty()) {
                    appendTaskLog(task.getId(), poll.newLogChunk());
                }

                if (Integer.valueOf(0).equals(poll.exitCode()) && poll.sarifRaw() != null && !poll.sarifRaw().isBlank()) {
                    JsonNode sarifNode;
                    try {
                        sarifNode = objectMapper.readTree(poll.sarifRaw());
                    } catch (Exception parseErr) {
                        String msg = "SARIF 结果文件 JSON 解析失败: " + parseErr.getMessage();
                        markSshFailedOrRetry(task.getId(), msg, "\n[ERROR] " + msg + "\n");
                        return;
                    }

                    try {
                        String tail = readTailText(task.getId());
                        txTemplate.executeWithoutResult(status -> {
                            ScanTask locked = scanTaskRepository.findByIdForUpdate(task.getId()).orElse(null);
                            if (locked == null || locked.getStatus() != ScanTaskStatus.RUNNING) {
                                return;
                            }
                            Instant now = Instant.now();
                            long durationMs = locked.getStartedAt() != null
                                    ? Math.max(0L, Duration.between(locked.getStartedAt(), now).toMillis())
                                    : 0L;
                            if (locked.getRepoBranchId() != null) {
                                SarifIngestionPort.SarifIngestionOutcome outcome = sarifIngestionPort.ingestSarifPayload(
                                        locked.getRepoBranchId(),
                                        poll.commitSha(),
                                        locked.getExecutionMode() == ScanExecutionMode.SCHEDULED
                                                ? ScanTriggerMode.SCHEDULED_WORKER
                                                : ScanTriggerMode.MANUAL_UPLOAD,
                                        sarifNode,
                                        durationMs
                                );
                                locked.updateLogTail(tail);
                                locked.markSucceeded(
                                        outcome.scanRunId(),
                                        outcome.totalReported(),
                                        outcome.newOpenCount(),
                                        outcome.inheritedFpCount(),
                                        outcome.fixedCount(),
                                        durationMs,
                                        "容器扫描完成，SARIF 报告与误报继承已入库",
                                        now
                                );
                            } else {
                                locked.updateLogTail(tail);
                                locked.markSucceeded(null, 0, 0, 0, 0, durationMs, "扫描完成（无关联仓库资产）", now);
                            }
                            scanTaskRepository.save(locked);
                            rollupParentIfPresent(locked.getParentTaskId(), now);
                        });
                    } catch (Exception ingestErr) {
                        String msg = "SARIF 入库校验失败: " + ingestErr.getMessage();
                        markSshFailedOrRetry(task.getId(), msg, "\n[ERROR] " + msg + "\n");
                    }
                    return;
                }

                String fullLogTail = readTaskLog(task.getId(), 32 * 1024).content();
                String reason = Integer.valueOf(0).equals(poll.exitCode())
                        ? "secguard 返回 exit_code=0，但未在工作区产出合法 result.sarif 文件。"
                        : "容器扫描异常退出 (exit_code=" + (poll.exitCode() != null ? poll.exitCode() : "unknown")
                                + "): " + extractTailErrorReason(fullLogTail);
                markSshFailedOrRetry(task.getId(), reason, "\n[ERROR] " + reason + "\n");
            } catch (Exception ex) {
                String msg = ex.getMessage() != null ? ex.getMessage() : "SSH SFTP 异常";
                appendTaskLog(task.getId(), "\n[WARN " + Instant.now() + "] SFTP 日志轮询暂不可达 (" + msg + ")，将在下一轮重试...\n");
                long staleMs = task.getLastHeartbeatAt() != null
                        ? Math.max(0L, Duration.between(task.getLastHeartbeatAt(), Instant.now()).toMillis())
                        : 0L;
                if (staleMs > 240_000L) {
                    markSshFailedOrRetry(task.getId(), "SSH 轮询连续失联超过 4 分钟: " + msg, null);
                }
            }
        } finally {
            future.complete(null);
            inFlightTaskPolls.remove(taskId);
        }
    }

    private void dispatchQueuedSshTasks() {
        List<DispatchCandidate> candidates = selectDispatchableCandidates();
        if (candidates.isEmpty()) {
            return;
        }

        GovernanceQueryPort.SkillPolicySnapshot skillPolicySnapshot = governanceQueryPort.getSkillPolicySnapshot();
        SshContainerClient.SkillPolicy sshSkillPolicy = new SshContainerClient.SkillPolicy(
                skillPolicySnapshot.disabledSkills(),
                skillPolicySnapshot.shadowSkills(),
                skillPolicySnapshot.sgreExemptMacros(),
                skillPolicySnapshot.skillThresholds()
        );

        for (DispatchCandidate item : candidates) {
            ScanTask candidateTask = item.task();
            SshContainerClient.ComputeSshConfig ssh = item.dispatchAccount().sshConfig();

            Boolean launchedClaimed = txTemplate.execute(status -> {
                ScanTask locked = scanTaskRepository.findByIdForUpdate(candidateTask.getId()).orElse(null);
                if (locked == null || (locked.getStatus() != ScanTaskStatus.QUEUED && locked.getStatus() != ScanTaskStatus.PENDING)) {
                    return Boolean.FALSE;
                }
                Instant now = Instant.now();
                locked.markSshLaunching(
                        ssh.sshHost(),
                        ssh.agentCli(),
                        item.dispatchAccount().computeAccountId(),
                        item.dispatchAccount().accountName(),
                        now
                );
                scanTaskRepository.save(locked);
                rollupParentIfPresent(locked.getParentTaskId(), now);
                return Boolean.TRUE;
            });
            if (!Boolean.TRUE.equals(launchedClaimed)) {
                continue;
            }

            SshContainerClient.GitCredential gitCred = null;
            if (candidateTask.getTokenId() != null) {
                gitCred = repoAssetQueryPort.decryptGitCredential(candidateTask.getTokenId())
                        .map(g -> new SshContainerClient.GitCredential(g.username(), g.plaintextSecret()))
                        .orElse(null);
            }

            String recordedCommit = "";
            if (item.repoBranch() != null && item.repoBranch().lastCommitSha() != null) {
                recordedCommit = item.repoBranch().lastCommitSha();
            } else if (candidateTask.getTargetSnapshot() != null
                    && candidateTask.getTargetSnapshot().commitShaAtCreation() != null) {
                recordedCommit = candidateTask.getTargetSnapshot().commitShaAtCreation();
            }

            GovernanceQueryPort.TaskTomlBundle taskToml = governanceQueryPort.resolveEffectiveTomlForTask(
                    candidateTask.getCreatedBy(),
                    candidateTask.getRepoBranchId()
            );
            SshContainerClient.TomlInjection tomlInjection = new SshContainerClient.TomlInjection(
                    taskToml.userToml(),
                    taskToml.repoToml(),
                    taskToml.repoOverrideMode()
            );

            try {
                SshContainerClient.LaunchDetachedResult launchRes = SshContainerClient.launchDetachedScan(
                        new SshContainerClient.LaunchDetachedRequest(
                                candidateTask.getId(),
                                candidateTask.getRepoName(),
                                candidateTask.getGitUrl(),
                                candidateTask.getTargetBranch(),
                                recordedCommit,
                                candidateTask.isForceFullScan(),
                                gitCred,
                                sshSkillPolicy,
                                tomlInjection,
                                ssh
                        )
                );

                if (launchRes.initialLog() != null && !launchRes.initialLog().isEmpty()) {
                    appendTaskLog(candidateTask.getId(), launchRes.initialLog());
                }

                if (launchRes.skippedUnchanged()) {
                    String logTail = readTailText(candidateTask.getId());
                    txTemplate.executeWithoutResult(status -> {
                        ScanTask locked = scanTaskRepository.findByIdForUpdate(candidateTask.getId()).orElse(null);
                        if (locked == null) return;
                        Instant now = Instant.now();
                        long durationMs = locked.getStartedAt() != null
                                ? Math.max(0L, Duration.between(locked.getStartedAt(), now).toMillis())
                                : 120L;
                        String scanRunId = null;
                        if (locked.getRepoBranchId() != null) {
                            SarifIngestionPort.SarifIngestionOutcome skipOut = sarifIngestionPort.recordSkippedRun(
                                    locked.getRepoBranchId(),
                                    launchRes.commitSha(),
                                    durationMs,
                                    "git ls-remote HEAD 未变化，跳过 secguard-clang 扫描"
                            );
                            scanRunId = skipOut.scanRunId();
                        }
                        locked.updateLogTail(logTail);
                        locked.markSucceeded(scanRunId, 0, 0, 0, 0, durationMs, "代码未变更，已快速跳过扫描", now);
                        scanTaskRepository.save(locked);
                        rollupParentIfPresent(locked.getParentTaskId(), now);
                    });
                    continue;
                }

                if (launchRes.remotePid() == null || launchRes.remoteWorkDir() == null) {
                    markSshFailedOrRetry(
                            candidateTask.getId(),
                            "SSH 启动容器后台扫描进程失败：未能获取有效远端 PID 或工作目录。",
                            null
                    );
                    continue;
                }

                String tail = readTailText(candidateTask.getId());
                txTemplate.executeWithoutResult(status -> {
                    scanTaskRepository.findByIdForUpdate(candidateTask.getId()).ifPresent(locked -> {
                        locked.markSshDispatched(
                                launchRes.remotePid(),
                                launchRes.remoteWorkDir(),
                                launchRes.executionPhase(),
                                tail,
                                Instant.now()
                        );
                        scanTaskRepository.save(locked);
                    });
                });
                repoAssetQueryPort.recordComputeQuotaUsage(
                        item.dispatchAccount().computeAccountId(),
                        candidateTask.getRepoBranchId()
                );
            } catch (Exception ex) {
                String msg = ex.getMessage() != null ? ex.getMessage() : "SSH 启动失败";
                markSshFailedOrRetry(
                        candidateTask.getId(),
                        "SSH 执行机 [" + ssh.sshHost() + "] 启动扫描失败: " + msg,
                        "\n[ERROR " + Instant.now() + "] SSH 登录/启动失败 (" + ssh.sshHost() + ":" + ssh.sshPort() + "): " + msg + "\n"
                );
            }
        }
    }

    private List<DispatchCandidate> selectDispatchableCandidates() {
        List<ScanTask> runningLeaves = scanTaskRepository.findRunningLeaves();
        if (runningLeaves.size() >= maxGlobalConcurrency) {
            return List.of();
        }

        Set<String> runningRepoSet = new HashSet<>();
        Map<String, Integer> runningByParent = new HashMap<>();
        Map<String, Integer> runningByComputeAccount = new HashMap<>();
        for (ScanTask rt : runningLeaves) {
            if (rt.getRepoBranchId() != null) {
                runningRepoSet.add(rt.getRepoBranchId());
            }
            if (rt.getParentTaskId() != null) {
                runningByParent.merge(rt.getParentTaskId(), 1, Integer::sum);
            }
            if (rt.getComputeAccountId() != null && !rt.getComputeAccountId().isBlank()) {
                runningByComputeAccount.merge(rt.getComputeAccountId(), 1, Integer::sum);
            }
        }

        List<ScanTask> queuedLeaves = scanTaskRepository.findQueuedLeaves();
        if (queuedLeaves.isEmpty()) {
            return List.of();
        }

        Map<String, Integer> parentConcurrencyCaps = new HashMap<>();
        for (ScanTask q : queuedLeaves) {
            if (q.getParentTaskId() != null && !parentConcurrencyCaps.containsKey(q.getParentTaskId())) {
                int cap = scanTaskRepository.findById(q.getParentTaskId())
                        .map(p -> Math.min(Math.max(p.getConcurrencyLimit(), 1), maxGlobalConcurrency))
                        .orElse(maxGlobalConcurrency);
                parentConcurrencyCaps.put(q.getParentTaskId(), cap);
            }
        }

        Instant now = Instant.now();
        List<DispatchCandidate> scored = new ArrayList<>();
        for (ScanTask candidate : queuedLeaves) {
            if (candidate.getRepoBranchId() != null && runningRepoSet.contains(candidate.getRepoBranchId())) {
                continue;
            }
            if (candidate.getParentTaskId() != null) {
                int cap = parentConcurrencyCaps.getOrDefault(candidate.getParentTaskId(), maxGlobalConcurrency);
                if (runningByParent.getOrDefault(candidate.getParentTaskId(), 0) >= cap) {
                    continue;
                }
            }
            if (candidate.getRepoBranchId() == null) {
                continue;
            }

            RepoAssetQueryPort.RepoAssetSnapshot rb = repoAssetQueryPort.findById(candidate.getRepoBranchId()).orElse(null);
            RepoAssetQueryPort.SshDispatchAccount dispatchAcc = repoAssetQueryPort
                    .resolveSshDispatchAccountForRepo(candidate.getRepoBranchId())
                    .orElse(null);
            if (dispatchAcc == null) {
                continue;
            }

            int activeOnAcc = runningByComputeAccount.getOrDefault(dispatchAcc.computeAccountId(), 0);
            if (activeOnAcc >= dispatchAcc.maxConcurrency()) {
                continue;
            }

            double modeBoost = switch (candidate.getExecutionMode()) {
                case MANUAL -> 40.0;
                case BATCH -> 20.0;
                case SCHEDULED -> 10.0;
            };
            double waitMinutes = candidate.getCreatedAt() != null
                    ? Math.max(0.0, Duration.between(candidate.getCreatedAt(), now).toMillis() / 60_000.0)
                    : 0.0;
            double agingBonus = Math.min(120.0, waitMinutes * 2.0);
            double accountPenalty = activeOnAcc * 15.0;
            double retryPenalty = candidate.getRetryCount() * 10.0;
            double score = modeBoost + agingBonus - accountPenalty - retryPenalty;

            scored.add(new DispatchCandidate(candidate, rb, dispatchAcc, score));
        }

        scored.sort(Comparator.comparingDouble(DispatchCandidate::score).reversed());

        int availableSlots = maxGlobalConcurrency - runningLeaves.size();
        List<DispatchCandidate> selected = new ArrayList<>();
        Set<String> pickedRepos = new HashSet<>(runningRepoSet);
        Map<String, Integer> pickedParents = new HashMap<>(runningByParent);
        Map<String, Integer> pickedAccs = new HashMap<>(runningByComputeAccount);

        for (DispatchCandidate item : scored) {
            if (selected.size() >= availableSlots) {
                break;
            }
            ScanTask t = item.task();
            if (t.getRepoBranchId() != null && pickedRepos.contains(t.getRepoBranchId())) {
                continue;
            }
            if (t.getParentTaskId() != null) {
                int cap = parentConcurrencyCaps.getOrDefault(t.getParentTaskId(), maxGlobalConcurrency);
                if (pickedParents.getOrDefault(t.getParentTaskId(), 0) >= cap) {
                    continue;
                }
            }
            int accCount = pickedAccs.getOrDefault(item.dispatchAccount().computeAccountId(), 0);
            if (accCount >= item.dispatchAccount().maxConcurrency()) {
                continue;
            }
            if (t.getRepoBranchId() != null) {
                pickedRepos.add(t.getRepoBranchId());
            }
            if (t.getParentTaskId() != null) {
                pickedParents.merge(t.getParentTaskId(), 1, Integer::sum);
            }
            pickedAccs.merge(item.dispatchAccount().computeAccountId(), 1, Integer::sum);
            selected.add(item);
        }

        return selected;
    }

    private void markSshFailedOrRetry(String taskId, String errorMessage, String extraLog) {
        if (extraLog != null && !extraLog.isEmpty()) {
            appendTaskLog(taskId, extraLog);
        }
        String tail = readTailText(taskId);
        txTemplate.executeWithoutResult(status -> {
            ScanTask locked = scanTaskRepository.findByIdForUpdate(taskId).orElse(null);
            if (locked == null) {
                return;
            }
            Instant now = Instant.now();
            locked.markSshFailedOrAutoRetry(errorMessage, tail, now);
            ScanTask saved = scanTaskRepository.save(locked);
            rollupParentIfPresent(saved.getParentTaskId(), now);

            if (saved.getStatus() == ScanTaskStatus.FAILED) {
                String msg = (saved.getErrorMessage() != null && !saved.getErrorMessage().isBlank())
                        ? saved.getErrorMessage()
                        : saved.getStatusMessage();
                alertNotificationPort.emit(new AlertNotificationPort.AlertEmitCommand(
                        AlertNotificationCategory.SCAN_FAILED,
                        AlertNotificationSeverity.HIGH,
                        "SSH 容器扫描失败：" + saved.getRepoName() + " (" + saved.getTargetBranch() + ")",
                        msg,
                        "SCAN_TASK",
                        saved.getId(),
                        saved.getVersionCode(),
                        saved.getRepoBranchId(),
                        "scan-tasks",
                        "task-failed:" + saved.getId()
                ));
            }
        });
    }

    private void rollupParentIfPresent(String parentTaskId, Instant now) {
        if (parentTaskId == null || parentTaskId.isBlank()) {
            return;
        }
        scanTaskRepository.findByIdForUpdate(parentTaskId).ifPresent(parent -> {
            List<ScanTask> children = scanTaskRepository.findByParentTaskId(parentTaskId);
            parent.rollupFromChildren(children, now);
            scanTaskRepository.save(parent);
        });
    }

    private Path getSafeTaskLogPath(String taskId) {
        if (taskId == null || !SAFE_TASK_ID_PATTERN.matcher(taskId).matches()) {
            throw new IllegalArgumentException("非法任务 ID。");
        }
        Path resolved = taskLogDir.resolve(taskId + ".log").normalize();
        if (!resolved.startsWith(taskLogDir)) {
            throw new IllegalArgumentException("非法任务日志路径。");
        }
        return resolved;
    }

    private String readTailText(String taskId) {
        String content = readTaskLog(taskId, TAIL_DB_BYTES).content();
        if (content.length() > TAIL_DB_BYTES) {
            return content.substring(content.length() - TAIL_DB_BYTES);
        }
        return content;
    }

    private static String describePhase(String phase, String agentCli) {
        if (phase == null || phase.isBlank()) {
            return null;
        }
        return switch (phase) {
            case "QUEUED" -> "任务排队中";
            case "GIT_CLONE" -> "正在容器内拉取最新分支代码 (git clone)...";
            case "AGENT_MODEL_SWITCH" -> (agentCli != null && !agentCli.isBlank())
                    ? "已启动 " + agentCli + " 并切换模型配置，准备执行 secguard..."
                    : "已启动 Agent CLI 并切换至目标模型，准备调用 secguard...";
            case "SECGUARD_SCAN" -> "secguard-clang (sgre + Skills) 正在深度分析中...";
            case "SARIF_COLLECT" -> "正在回收 SARIF 结果与 SFTP 完整日志...";
            case "COMPLETED" -> "扫描已完成并完成 SARIF 入库";
            case "FAILED" -> "容器扫描执行失败";
            case "CANCELLED" -> "扫描任务已取消";
            default -> null;
        };
    }

    private static String extractTailErrorReason(String content) {
        if (content == null || content.isBlank()) {
            return "容器内 secguard 进程异常退出（详见任务执行日志）。";
        }
        List<String> lines = Arrays.stream(content.split("\\r?\\n"))
                .map(String::trim)
                .filter(s -> !s.isEmpty())
                .toList();
        for (int i = lines.size() - 1; i >= 0; i--) {
            String line = lines.get(i);
            if (ERROR_LINE_PATTERN.matcher(line).find()) {
                return line.substring(0, Math.min(line.length(), 320));
            }
        }
        int start = Math.max(0, lines.size() - 3);
        String joined = String.join(" | ", lines.subList(start, lines.size()));
        if (!joined.isEmpty()) {
            return joined.substring(0, Math.min(joined.length(), 320));
        }
        return "容器内 secguard 进程异常退出（详见任务执行日志）。";
    }
}
