package com.zhuque.secguard.orchestration.infrastructure.persistence.adapter;

import com.zhuque.secguard.orchestration.domain.model.schedule.ScanSchedule;
import com.zhuque.secguard.orchestration.domain.repository.ScanScheduleRepository;
import com.zhuque.secguard.orchestration.infrastructure.persistence.entity.ScanScheduleJpaEntity;
import com.zhuque.secguard.orchestration.infrastructure.persistence.jpa.SpringDataScanScheduleRepository;
import org.springframework.stereotype.Repository;

import java.time.Instant;
import java.util.List;
import java.util.Optional;

@Repository
public class JpaScanScheduleRepositoryAdapter implements ScanScheduleRepository {

    private final SpringDataScanScheduleRepository jpaRepo;

    public JpaScanScheduleRepositoryAdapter(SpringDataScanScheduleRepository jpaRepo) {
        this.jpaRepo = jpaRepo;
    }

    @Override
    public List<ScanSchedule> findAllOrderByCreatedDesc() {
        return jpaRepo.findAllByOrderByCreatedAtDesc().stream().map(this::toDomain).toList();
    }

    @Override
    public List<ScanSchedule> findByVersionCode(String versionCode) {
        return jpaRepo.findByVersionCodeOrderByCreatedAtDesc(versionCode).stream().map(this::toDomain).toList();
    }

    @Override
    public List<ScanSchedule> findEnabledSchedules() {
        return jpaRepo.findByEnabledTrue().stream().map(this::toDomain).toList();
    }

    @Override
    public Optional<ScanSchedule> findById(String id) {
        return jpaRepo.findById(id).map(this::toDomain);
    }

    @Override
    public boolean tryClaimTriggerSlot(String scheduleId, String slotKey, Instant now, Instant nextRunAt) {
        return jpaRepo.tryClaimSlot(scheduleId, slotKey, now, nextRunAt) > 0;
    }

    @Override
    public ScanSchedule save(ScanSchedule d) {
        return toDomain(jpaRepo.save(toEntity(d)));
    }

    @Override
    public void deleteById(String id) {
        jpaRepo.deleteById(id);
    }

    private ScanSchedule toDomain(ScanScheduleJpaEntity e) {
        return new ScanSchedule(
                e.getId(), e.getName(), e.getScopeType(), e.getVersionCode(), e.getRepoBranchId(),
                e.getRepoName(), e.getTargetBranch(), e.getFrequency(), e.getCronExpression(),
                e.getRunTime(), e.getDayOfWeek(), e.getTimezone(), e.isEnabled(), e.getConcurrencyLimit(),
                e.getTimeoutMinutes(), e.getStaggerSeconds(), e.getOverlapPolicy(), e.getMaxRetries(),
                e.getLastRunAt(), e.getNextRunAt(), e.getLastTaskId(), e.getLastTriggeredSlot(),
                e.getCreatedBy(), e.getCreatedAt(), e.getUpdatedAt()
        );
    }

    private ScanScheduleJpaEntity toEntity(ScanSchedule d) {
        ScanScheduleJpaEntity e = new ScanScheduleJpaEntity();
        e.setId(d.getId());
        e.setName(d.getName());
        e.setScopeType(d.getScopeType());
        e.setVersionCode(d.getVersionCode());
        e.setRepoBranchId(d.getRepoBranchId());
        e.setRepoName(d.getRepoName());
        e.setTargetBranch(d.getTargetBranch());
        e.setFrequency(d.getFrequency());
        e.setCronExpression(d.getCronExpression());
        e.setRunTime(d.getRunTime());
        e.setDayOfWeek(d.getDayOfWeek());
        e.setTimezone(d.getTimezone());
        e.setEnabled(d.isEnabled());
        e.setConcurrencyLimit(d.getConcurrencyLimit());
        e.setTimeoutMinutes(d.getTimeoutMinutes());
        e.setStaggerSeconds(d.getStaggerSeconds());
        e.setOverlapPolicy(d.getOverlapPolicy());
        e.setMaxRetries(d.getMaxRetries());
        e.setLastRunAt(d.getLastRunAt());
        e.setNextRunAt(d.getNextRunAt());
        e.setLastTaskId(d.getLastTaskId());
        e.setLastTriggeredSlot(d.getLastTriggeredSlot());
        e.setCreatedBy(d.getCreatedBy());
        e.setCreatedAt(d.getCreatedAt());
        e.setUpdatedAt(d.getUpdatedAt());
        return e;
    }
}
