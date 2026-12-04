package com.zhuque.secguard.orchestration.interfaces.rest;

import com.zhuque.secguard.orchestration.application.OvernightDigestQueryService;
import com.zhuque.secguard.orchestration.application.ScanOrchestrationApplicationService;
import com.zhuque.secguard.orchestration.application.ScanScheduleApplicationService;
import com.zhuque.secguard.orchestration.domain.model.schedule.ScanSchedule;
import com.zhuque.secguard.shared.kernel.OverlapPolicy;
import com.zhuque.secguard.shared.kernel.ScheduleFrequency;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.*;

import java.util.Map;

@RestController
@RequestMapping("/api")
public class ScanScheduleController {

    private final ScanScheduleApplicationService scheduleService;
    private final OvernightDigestQueryService digestService;

    public ScanScheduleController(
            ScanScheduleApplicationService scheduleService,
            OvernightDigestQueryService digestService
    ) {
        this.scheduleService = scheduleService;
        this.digestService = digestService;
    }

    public record ScheduleUpsertRequest(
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
    ) {}

    public record TriggerRequest(String actor) {}

    @GetMapping("/scheduler/status")
    public ScanOrchestrationApplicationService.SchedulerStatusDto schedulerStatus() {
        return scheduleService.getSchedulerStatus();
    }

    @GetMapping("/scan-digest")
    public OvernightDigestQueryService.OvernightScanDigestDto scanDigest(
            @RequestParam(required = false) String version
    ) {
        return digestService.getDigest(version);
    }

    @GetMapping("/scan-schedules")
    public Map<String, Object> listSchedules(@RequestParam(required = false) String version) {
        return Map.of(
                "schedules", scheduleService.listSchedules(version),
                "scheduler_status", scheduleService.getSchedulerStatus()
        );
    }

    @PostMapping("/scan-schedules")
    @ResponseStatus(HttpStatus.CREATED)
    public Map<String, ScanSchedule> createSchedule(@RequestBody ScheduleUpsertRequest req) {
        ScanSchedule created = scheduleService.createSchedule(
                req.name(),
                req.scopeType(),
                req.versionCode(),
                req.repoBranchId(),
                req.frequency(),
                req.cronExpression(),
                req.runTime(),
                req.dayOfWeek(),
                req.timezone(),
                req.concurrencyLimit(),
                req.timeoutMinutes(),
                req.staggerSeconds(),
                req.overlapPolicy(),
                req.maxRetries(),
                req.enabled(),
                req.createdBy()
        );
        return Map.of("schedule", created);
    }

    @PatchMapping("/scan-schedules/{id}")
    public Map<String, ScanSchedule> updateSchedule(
            @PathVariable String id,
            @RequestBody ScheduleUpsertRequest req
    ) {
        ScanSchedule updated = scheduleService.updateSchedule(
                id,
                req.name(),
                req.scopeType(),
                req.versionCode(),
                req.repoBranchId(),
                req.enabled(),
                req.frequency(),
                req.cronExpression(),
                req.runTime(),
                req.dayOfWeek(),
                req.timezone(),
                req.concurrencyLimit(),
                req.timeoutMinutes(),
                req.staggerSeconds(),
                req.overlapPolicy(),
                req.maxRetries()
        );
        return Map.of("schedule", updated);
    }

    @PostMapping("/scan-schedules/{id}/trigger")
    @ResponseStatus(HttpStatus.CREATED)
    public ScanScheduleApplicationService.TriggerScheduleOutcome triggerSchedule(
            @PathVariable String id,
            @RequestBody(required = false) TriggerRequest req
    ) {
        return scheduleService.triggerManually(id, req != null ? req.actor() : null);
    }

    @DeleteMapping("/scan-schedules/{id}")
    public Map<String, Object> deleteSchedule(@PathVariable String id) {
        scheduleService.deleteSchedule(id);
        return Map.of("deleted", true);
    }
}
