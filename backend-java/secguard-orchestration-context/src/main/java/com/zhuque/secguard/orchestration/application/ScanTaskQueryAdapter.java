package com.zhuque.secguard.orchestration.application;

import com.zhuque.secguard.orchestration.domain.model.task.ScanTask;
import com.zhuque.secguard.orchestration.domain.repository.ScanTaskRepository;
import com.zhuque.secguard.shared.port.ScanTaskQueryPort;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

@Service
public class ScanTaskQueryAdapter implements ScanTaskQueryPort {

    private final ScanTaskRepository scanTaskRepository;

    public ScanTaskQueryAdapter(ScanTaskRepository scanTaskRepository) {
        this.scanTaskRepository = scanTaskRepository;
    }

    @Override
    @Transactional(readOnly = true)
    public Map<String, ActiveTaskSummary> findActiveTasksByRepoBranchIds(List<String> repoBranchIds) {
        Map<String, ActiveTaskSummary> map = new HashMap<>();
        for (ScanTask task : scanTaskRepository.findActiveLeafTasksByRepoBranchIds(repoBranchIds)) {
            if (task.getRepoBranchId() != null) {
                map.putIfAbsent(task.getRepoBranchId(), new ActiveTaskSummary(task.getId(), task.getStatus()));
            }
        }
        return map;
    }

    @Override
    @Transactional(readOnly = true)
    public Map<String, Integer> countRunningTasksByComputeAccount() {
        Map<String, Integer> counts = new HashMap<>();
        for (ScanTask task : scanTaskRepository.findRunningLeaves()) {
            if (task.getComputeAccountId() != null && !task.getComputeAccountId().isBlank()) {
                counts.merge(task.getComputeAccountId(), 1, Integer::sum);
            }
        }
        return counts;
    }
}
