package com.zhuque.secguard.orchestration.application;

import com.zhuque.secguard.orchestration.domain.model.schedule.ScanSchedule;
import com.zhuque.secguard.orchestration.domain.model.task.ScanTask;
import com.zhuque.secguard.orchestration.domain.repository.ScanScheduleRepository;
import com.zhuque.secguard.orchestration.domain.repository.ScanTaskRepository;
import com.zhuque.secguard.shared.kernel.ScanExecutionMode;
import com.zhuque.secguard.shared.kernel.ScanTaskStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.*;
import java.util.stream.Collectors;

@Service
public class OvernightDigestQueryService {

    private final ScanTaskRepository taskRepository;
    private final ScanScheduleRepository scheduleRepository;

    public OvernightDigestQueryService(
            ScanTaskRepository taskRepository,
            ScanScheduleRepository scheduleRepository
    ) {
        this.taskRepository = taskRepository;
        this.scheduleRepository = scheduleRepository;
    }

    public record FailedRepoSummary(
            String taskId,
            String repoBranchId,
            String repoName,
            String targetBranch,
            String errorMessage,
            int retryCount,
            int maxRetries
    ) {}

    public record AttentionRepoSummary(
            String taskId,
            String repoBranchId,
            String repoName,
            String targetBranch,
            int totalReported,
            int newOpenCount,
            int inheritedFpCount,
            int fixedCount,
            Integer previousReported,
            Integer deltaVsPrevious,
            String scanRunId
    ) {}

    public record OvernightBatchItem(
            String batchId,
            String batchName,
            String scheduleId,
            String scheduleName,
            String versionCode,
            ScanTaskStatus status,
            int totalRepos,
            int succeededCount,
            int failedCount,
            int runningOrQueuedCount,
            int totalReportedFindings,
            int newOpenFindings,
            int inheritedFpFindings,
            int fixedFindings,
            String previousBatchId,
            Integer previousReportedFindings,
            Integer deltaReportedVsPrevious,
            Instant startedAt,
            Instant completedAt,
            Long durationMs,
            List<FailedRepoSummary> failedRepos,
            List<AttentionRepoSummary> attentionRepos
    ) {}

    public record OvernightScanDigestDto(
            Instant generatedAt,
            String windowLabel,
            List<String> versionsScanned,
            int totalBatches,
            int totalRepos,
            int succeededRepos,
            int failedRepos,
            int runningOrQueuedRepos,
            int totalReportedFindings,
            int newOpenFindings,
            int inheritedFpFindings,
            int fixedFindings,
            List<OvernightBatchItem> batches
    ) {}

    @Transactional(readOnly = true)
    public OvernightScanDigestDto getDigest(String version) {
        Instant now = Instant.now();
        Instant cutoff = now.minus(24, ChronoUnit.HOURS);

        Map<String, String> scheduleNames = scheduleRepository.findAllOrderByCreatedDesc().stream()
                .collect(Collectors.toMap(ScanSchedule::getId, ScanSchedule::getName, (a, b) -> a));

        List<ScanTask> allTasks = taskRepository.findAllOrderByCreatedDesc();
        List<ScanTask> allBatches = allTasks.stream()
                .filter(ScanTask::isBatchParent)
                .filter(b -> version == null || version.isBlank() || version.equals(b.getVersionCode()))
                .toList();

        List<ScanTask> recentBatches = allBatches.stream()
                .filter(b -> b.getExecutionMode() == ScanExecutionMode.SCHEDULED || b.getCreatedAt().isAfter(cutoff))
                .limit(10)
                .toList();

        List<OvernightBatchItem> batchItems = new ArrayList<>();
        Set<String> versions = new LinkedHashSet<>();
        int totalRepos = 0, succeededRepos = 0, failedRepos = 0, runningOrQueued = 0;
        int totalReported = 0, totalNewOpen = 0, totalInhFp = 0, totalFixed = 0;

        for (ScanTask batch : recentBatches) {
            versions.add(batch.getVersionCode());
            List<ScanTask> children = allTasks.stream()
                    .filter(t -> batch.getId().equals(t.getParentTaskId()))
                    .toList();

            int bTotal = children.isEmpty() ? batch.getTotalSubtasks() : children.size();
            int bSucc = (int) children.stream().filter(c -> c.getStatus() == ScanTaskStatus.SUCCEEDED).count();
            int bFail = (int) children.stream().filter(c -> c.getStatus() == ScanTaskStatus.FAILED).count();
            int bActive = (int) children.stream().filter(c -> c.getStatus().isActive()).count();

            int bRep = batch.getFindingsTotalReported() != null ? batch.getFindingsTotalReported() : 0;
            int bNew = batch.getFindingsNewOpen() != null ? batch.getFindingsNewOpen() : 0;
            int bFp = batch.getFindingsInheritedFp() != null ? batch.getFindingsInheritedFp() : 0;
            int bFix = batch.getFindingsFixed() != null ? batch.getFindingsFixed() : 0;

            totalRepos += bTotal;
            succeededRepos += bSucc;
            failedRepos += bFail;
            runningOrQueued += bActive;
            totalReported += bRep;
            totalNewOpen += bNew;
            totalInhFp += bFp;
            totalFixed += bFix;

            Optional<ScanTask> prevBatch = allBatches.stream()
                    .filter(b -> !b.getId().equals(batch.getId())
                            && b.getCreatedAt().isBefore(batch.getCreatedAt())
                            && ((batch.getScheduleId() != null && batch.getScheduleId().equals(b.getScheduleId()))
                                || batch.getVersionCode().equals(b.getVersionCode())))
                    .findFirst();

            Integer prevRep = prevBatch.map(ScanTask::getFindingsTotalReported).orElse(null);
            Integer delta = prevRep != null ? (bRep - prevRep) : null;

            List<FailedRepoSummary> failedList = children.stream()
                    .filter(c -> c.getStatus() == ScanTaskStatus.FAILED)
                    .map(c -> new FailedRepoSummary(
                            c.getId(), c.getRepoBranchId(), c.getRepoName(), c.getTargetBranch(),
                            c.getErrorMessage(), c.getRetryCount(), c.getMaxRetries()
                    ))
                    .toList();

            List<AttentionRepoSummary> attentionList = children.stream()
                    .filter(c -> c.getStatus() == ScanTaskStatus.SUCCEEDED)
                    .filter(c -> (c.getFindingsNewOpen() != null && c.getFindingsNewOpen() > 0)
                            || (c.getFindingsTotalReported() != null && c.getFindingsTotalReported() > 0))
                    .limit(10)
                    .map(c -> new AttentionRepoSummary(
                            c.getId(),
                            c.getRepoBranchId(),
                            c.getRepoName(),
                            c.getTargetBranch(),
                            c.getFindingsTotalReported() != null ? c.getFindingsTotalReported() : 0,
                            c.getFindingsNewOpen() != null ? c.getFindingsNewOpen() : 0,
                            c.getFindingsInheritedFp() != null ? c.getFindingsInheritedFp() : 0,
                            c.getFindingsFixed() != null ? c.getFindingsFixed() : 0,
                            null,
                            null,
                            c.getScanRunId()
                    ))
                    .toList();

            batchItems.add(new OvernightBatchItem(
                    batch.getId(),
                    batch.getTaskName(),
                    batch.getScheduleId(),
                    batch.getScheduleId() != null ? scheduleNames.get(batch.getScheduleId()) : null,
                    batch.getVersionCode(),
                    batch.getStatus(),
                    bTotal,
                    bSucc,
                    bFail,
                    bActive,
                    bRep,
                    bNew,
                    bFp,
                    bFix,
                    prevBatch.map(ScanTask::getId).orElse(null),
                    prevRep,
                    delta,
                    batch.getStartedAt(),
                    batch.getCompletedAt(),
                    batch.getDurationMs(),
                    failedList,
                    attentionList
            ));
        }

        return new OvernightScanDigestDto(
                now,
                "最近 24 小时自动扫描日报",
                new ArrayList<>(versions),
                batchItems.size(),
                totalRepos,
                succeededRepos,
                failedRepos,
                runningOrQueued,
                totalReported,
                totalNewOpen,
                totalInhFp,
                totalFixed,
                batchItems
        );
    }
}
