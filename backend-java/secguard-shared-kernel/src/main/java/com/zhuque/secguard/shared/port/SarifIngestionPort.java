package com.zhuque.secguard.shared.port;

import com.fasterxml.jackson.databind.JsonNode;
import com.zhuque.secguard.shared.kernel.ScanTriggerMode;

public interface SarifIngestionPort {

    record SarifIngestionOutcome(
            String scanRunId,
            int totalReported,
            int newOpenCount,
            int inheritedFpCount,
            int fixedCount,
            int autoDtsCount
    ) {}

    SarifIngestionOutcome ingestSarifPayload(
            String repoBranchId,
            String commitSha,
            ScanTriggerMode triggerMode,
            JsonNode sarifPayload,
            long durationMs
    );

    SarifIngestionOutcome recordSkippedRun(
            String repoBranchId,
            String commitSha,
            long durationMs,
            String summaryNote
    );
}
