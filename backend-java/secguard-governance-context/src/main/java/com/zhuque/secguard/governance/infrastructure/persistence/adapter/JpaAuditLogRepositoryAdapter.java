package com.zhuque.secguard.governance.infrastructure.persistence.adapter;

import com.zhuque.secguard.governance.domain.model.audit.AuditLogEntry;
import com.zhuque.secguard.governance.domain.repository.AuditLogRepository;
import com.zhuque.secguard.governance.infrastructure.persistence.entity.AuditLogJpaEntity;
import com.zhuque.secguard.governance.infrastructure.persistence.jpa.SpringDataAuditLogRepository;
import com.zhuque.secguard.shared.kernel.AuditModule;
import com.zhuque.secguard.shared.kernel.AuditResult;
import jakarta.persistence.criteria.Predicate;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.springframework.data.jpa.domain.Specification;
import org.springframework.stereotype.Repository;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

@Repository
public class JpaAuditLogRepositoryAdapter implements AuditLogRepository {

    private final SpringDataAuditLogRepository jpa;

    public JpaAuditLogRepositoryAdapter(SpringDataAuditLogRepository jpa) {
        this.jpa = jpa;
    }

    @Override
    public AuditLogEntry append(AuditLogEntry entry) {
        AuditLogJpaEntity saved = jpa.save(toEntity(entry));
        return toDomain(saved);
    }

    @Override
    public PagedAuditResult search(
            AuditModule module,
            AuditResult result,
            String action,
            String actor,
            String search,
            int page,
            int pageSize
    ) {
        int safePage = Math.max(page, 1);
        int safeSize = Math.min(Math.max(pageSize, 5), 100);
        Specification<AuditLogJpaEntity> spec = (root, query, cb) -> {
            List<Predicate> predicates = new ArrayList<>();
            if (module != null) {
                predicates.add(cb.equal(root.get("module"), module));
            }
            if (result != null) {
                predicates.add(cb.equal(root.get("result"), result));
            }
            if (action != null && !action.isBlank()) {
                predicates.add(cb.equal(root.get("action"), action.trim()));
            }
            if (actor != null && !actor.isBlank()) {
                predicates.add(cb.like(cb.lower(root.get("actor")), "%" + actor.trim().toLowerCase() + "%"));
            }
            if (search != null && !search.isBlank()) {
                String pattern = "%" + search.trim().toLowerCase() + "%";
                predicates.add(cb.or(
                        cb.like(cb.lower(root.get("actor")), pattern),
                        cb.like(cb.lower(root.get("action")), pattern),
                        cb.like(cb.lower(root.get("actionLabel")), pattern),
                        cb.like(cb.lower(root.get("targetName")), pattern),
                        cb.like(cb.lower(root.get("targetId")), pattern),
                        cb.like(cb.lower(root.get("summary")), pattern),
                        cb.like(cb.lower(root.get("requestPath")), pattern)
                ));
            }
            return cb.and(predicates.toArray(Predicate[]::new));
        };

        Page<AuditLogJpaEntity> resultPage = jpa.findAll(
                spec,
                PageRequest.of(safePage - 1, safeSize, Sort.by(Sort.Direction.DESC, "createdAt"))
        );

        return new PagedAuditResult(
                resultPage.getTotalElements(),
                safePage,
                safeSize,
                resultPage.getContent().stream().map(this::toDomain).toList()
        );
    }

    @Override
    public AuditStats computeStats(Instant todayStartUtc) {
        long total = jpa.count();
        long successCount = jpa.countByResult(AuditResult.SUCCESS);
        long failedCount = jpa.countByResult(AuditResult.FAILED);
        long deniedCount = jpa.countByResult(AuditResult.DENIED);
        long todayCount = jpa.countByCreatedAtGreaterThanEqual(todayStartUtc);
        return new AuditStats(total, successCount, failedCount, deniedCount, todayCount);
    }

    private AuditLogJpaEntity toEntity(AuditLogEntry d) {
        AuditLogJpaEntity e = new AuditLogJpaEntity();
        e.setId(d.id());
        e.setActor(d.actor());
        e.setActorRole(d.actorRole());
        e.setAction(d.action());
        e.setActionLabel(d.actionLabel());
        e.setModule(d.module());
        e.setTargetType(d.targetType());
        e.setTargetId(d.targetId());
        e.setTargetName(d.targetName());
        e.setResult(d.result());
        e.setClientIp(d.clientIp());
        e.setRequestPath(d.requestPath());
        e.setSummary(d.summary());
        e.setBeforeState(d.beforeState());
        e.setAfterState(d.afterState());
        e.setCreatedAt(d.createdAt());
        return e;
    }

    private AuditLogEntry toDomain(AuditLogJpaEntity e) {
        return new AuditLogEntry(
                e.getId(),
                e.getActor(),
                e.getActorRole(),
                e.getAction(),
                e.getActionLabel(),
                e.getModule(),
                e.getTargetType(),
                e.getTargetId(),
                e.getTargetName(),
                e.getResult(),
                e.getClientIp(),
                e.getRequestPath(),
                e.getSummary(),
                e.getBeforeState(),
                e.getAfterState(),
                e.getCreatedAt()
        );
    }
}
