package com.zhuque.secguard.governance.domain.repository;

import com.zhuque.secguard.governance.domain.model.audit.AuditLogEntry;
import com.zhuque.secguard.shared.kernel.AuditModule;
import com.zhuque.secguard.shared.kernel.AuditResult;

import java.time.Instant;
import java.util.List;

/**
 * Append-only audit repository: intentionally exposes no update or delete operations.
 */
public interface AuditLogRepository {

    AuditLogEntry append(AuditLogEntry entry);

    PagedAuditResult search(
            AuditModule module,
            AuditResult result,
            String action,
            String actor,
            String search,
            int page,
            int pageSize
    );

    AuditStats computeStats(Instant todayStartUtc);

    record PagedAuditResult(long total, int page, int pageSize, List<AuditLogEntry> logs) {}

    record AuditStats(
            long total,
            long successCount,
            long failedCount,
            long deniedCount,
            long todayCount
    ) {}
}
