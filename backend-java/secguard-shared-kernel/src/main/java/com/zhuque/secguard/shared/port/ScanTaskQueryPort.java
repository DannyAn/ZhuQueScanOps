package com.zhuque.secguard.shared.port;

import com.zhuque.secguard.shared.kernel.ScanTaskStatus;

import java.util.List;
import java.util.Map;

/**
 * Cross-context read port for active task badges on the repository matrix.
 */
public interface ScanTaskQueryPort {

    record ActiveTaskSummary(
            String taskId,
            ScanTaskStatus status
    ) {}

    Map<String, ActiveTaskSummary> findActiveTasksByRepoBranchIds(List<String> repoBranchIds);

    Map<String, Integer> countRunningTasksByComputeAccount();
}
