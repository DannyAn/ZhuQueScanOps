package com.zhuque.secguard.orchestration.infrastructure.scheduler;

import com.zhuque.secguard.orchestration.application.ScanScheduleApplicationService;
import com.zhuque.secguard.orchestration.application.SshScanOrchestratorService;
import net.javacrumbs.shedlock.spring.annotation.SchedulerLock;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

/**
 * Persistent backend scheduler protected by ShedLock so only one cluster node
 * runs cron evaluations, timeout watchdogs, and SSH fixed-container orchestration per tick.
 */
@Component
public class PersistentScanSchedulerJob {

    private static final Logger log = LoggerFactory.getLogger(PersistentScanSchedulerJob.class);
    private final ScanScheduleApplicationService scheduleService;
    private final SshScanOrchestratorService sshOrchestrator;

    public PersistentScanSchedulerJob(
            ScanScheduleApplicationService scheduleService,
            SshScanOrchestratorService sshOrchestrator
    ) {
        this.scheduleService = scheduleService;
        this.sshOrchestrator = sshOrchestrator;
    }

    @EventListener(ApplicationReadyEvent.class)
    public void onApplicationReady() {
        try {
            scheduleService.recoverOnBoot();
        } catch (Exception e) {
            log.warn("Boot recovery check encountered an error: {}", e.getMessage());
        }
    }

    @Scheduled(fixedDelayString = "${secguard.scheduler.tick-ms:15000}")
    @SchedulerLock(name = "secguard_persistent_scan_scheduler_tick", lockAtMostFor = "PT2M", lockAtLeastFor = "PT5S")
    public void tick() {
        scheduleService.runSchedulerTick();
    }

    @Scheduled(fixedDelayString = "${secguard.ssh.poll-ms:6000}")
    @SchedulerLock(name = "secguard_ssh_orchestrator_tick", lockAtMostFor = "PT2M", lockAtLeastFor = "PT2S")
    public void pollSshContainers() {
        sshOrchestrator.runSshTick();
    }
}
