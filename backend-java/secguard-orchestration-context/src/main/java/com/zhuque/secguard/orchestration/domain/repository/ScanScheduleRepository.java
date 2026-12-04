package com.zhuque.secguard.orchestration.domain.repository;

import com.zhuque.secguard.orchestration.domain.model.schedule.ScanSchedule;

import java.time.Instant;
import java.util.List;
import java.util.Optional;

public interface ScanScheduleRepository {
    List<ScanSchedule> findAllOrderByCreatedDesc();
    List<ScanSchedule> findByVersionCode(String versionCode);
    List<ScanSchedule> findEnabledSchedules();
    Optional<ScanSchedule> findById(String id);
    boolean tryClaimTriggerSlot(String scheduleId, String slotKey, Instant now, Instant nextRunAt);
    ScanSchedule save(ScanSchedule schedule);
    void deleteById(String id);
}
