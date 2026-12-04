package com.zhuque.secguard.orchestration.interfaces.rest;

import com.fasterxml.jackson.databind.JsonNode;
import com.zhuque.secguard.orchestration.application.ScanOrchestrationApplicationService;
import com.zhuque.secguard.orchestration.application.ScanScheduleApplicationService;
import com.zhuque.secguard.orchestration.domain.model.task.ScanTask;
import com.zhuque.secguard.shared.kernel.ScanExecutionMode;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/scan-tasks")
public class ScanTaskController {

    private final ScanOrchestrationApplicationService orchestrationService;
    private final ScanScheduleApplicationService scheduleService;

    public ScanTaskController(
            ScanOrchestrationApplicationService orchestrationService,
            ScanScheduleApplicationService scheduleService
    ) {
        this.orchestrationService = orchestrationService;
        this.scheduleService = scheduleService;
    }

    public record PrecheckRequest(List<String> repoBranchIds, String versionCode) {}

    public record CreateScanTasksRequest(
            ScanExecutionMode mode,
            List<String> repoBranchIds,
            String versionCode,
            String taskName,
            String createdBy,
            Integer concurrencyLimit,
            Integer timeoutMinutes,
            Boolean forceFullScan
    ) {}

    public record WorkerClaimRequest(String workerId) {}

    public record WorkerHeartbeatRequest(String workerId) {}

    public record CompleteTaskRequest(
            String status,
            String commitSha,
            JsonNode sarifPayload,
            String errorMessage,
            Long durationMs
    ) {}

    @GetMapping
    public Map<String, Object> listTasks(
            @RequestParam(required = false) String version,
            @RequestParam(required = false) String execution_mode,
            @RequestParam(required = false) String status,
            @RequestParam(required = false) String kind,
            @RequestParam(required = false) String parent_task_id,
            @RequestParam(required = false) String schedule_id,
            @RequestParam(required = false) String search,
            @RequestParam(defaultValue = "true") boolean top_level_only
    ) {
        return orchestrationService.queryTasks(
                version,
                execution_mode,
                status,
                kind,
                parent_task_id,
                schedule_id,
                search,
                top_level_only,
                scheduleService.getSchedulerStatus()
        );
    }

    @GetMapping("/{id}")
    public Map<String, Object> getDetail(@PathVariable String id) {
        return orchestrationService.getTaskDetail(id);
    }

    @GetMapping("/{id}/logs")
    public Map<String, Object> getLogs(@PathVariable String id) {
        return orchestrationService.getTaskLogs(id);
    }

    @PostMapping("/precheck")
    public ScanOrchestrationApplicationService.PrecheckResultDto precheck(@RequestBody PrecheckRequest req) {
        return orchestrationService.precheck(req.repoBranchIds(), req.versionCode());
    }

    @PostMapping
    @ResponseStatus(HttpStatus.CREATED)
    public ScanOrchestrationApplicationService.CreateTasksOutcomeDto createTasks(
            @RequestBody CreateScanTasksRequest req
    ) {
        return orchestrationService.createScanTasks(
                req.mode(),
                req.repoBranchIds(),
                req.versionCode(),
                req.taskName(),
                req.createdBy(),
                req.concurrencyLimit(),
                req.timeoutMinutes(),
                null,
                null,
                Boolean.TRUE.equals(req.forceFullScan())
        );
    }

    @PostMapping("/claim")
    public ResponseEntity<ScanOrchestrationApplicationService.ClaimedTaskPayload> claimNextTask(
            @RequestBody WorkerClaimRequest req
    ) {
        return orchestrationService.claimNextTaskForWorker(req.workerId())
                .map(ResponseEntity::ok)
                .orElseGet(() -> ResponseEntity.noContent().build());
    }

    @PostMapping("/{id}/heartbeat")
    public Map<String, Object> heartbeat(@PathVariable String id, @RequestBody WorkerHeartbeatRequest req) {
        boolean shouldContinue = orchestrationService.heartbeatFromWorker(id, req.workerId());
        return Map.of("should_abort", !shouldContinue);
    }

    @PostMapping("/{id}/complete")
    public Map<String, ScanTask> complete(@PathVariable String id, @RequestBody CompleteTaskRequest req) {
        ScanTask task = orchestrationService.completeTaskCallback(
                id,
                req.status(),
                req.commitSha(),
                req.sarifPayload(),
                req.errorMessage(),
                req.durationMs()
        );
        return Map.of("task", task);
    }

    @PostMapping("/{id}/cancel")
    public Map<String, ScanTask> cancel(@PathVariable String id) {
        return Map.of("task", orchestrationService.cancelTask(id));
    }

    @PostMapping("/{id}/retry")
    public Map<String, ScanTask> retry(@PathVariable String id) {
        return Map.of("task", orchestrationService.retryTask(id));
    }
}
