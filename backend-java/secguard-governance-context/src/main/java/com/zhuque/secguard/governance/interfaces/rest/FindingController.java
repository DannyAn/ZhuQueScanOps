package com.zhuque.secguard.governance.interfaces.rest;

import com.zhuque.secguard.governance.application.FindingTriageService;
import com.zhuque.secguard.governance.domain.model.finding.Finding;
import com.zhuque.secguard.shared.kernel.FpReasonCategory;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/findings")
public class FindingController {

    private final FindingTriageService triageService;

    public FindingController(FindingTriageService triageService) {
        this.triageService = triageService;
    }

    public record TriageRequest(
            String action,
            FpReasonCategory fpReasonCategory,
            String triageNote,
            String triagedBy
    ) {}

    public record BatchTriageRequest(
            List<String> findingIds,
            String action,
            FpReasonCategory fpReasonCategory,
            String triageNote,
            String triagedBy
    ) {}

    @GetMapping
    public FindingTriageService.FindingsQueryResult listFindings(
            @RequestParam(required = false) String version,
            @RequestParam(required = false) String repo_branch_id,
            @RequestParam(required = false) String status,
            @RequestParam(required = false) String severity,
            @RequestParam(required = false) String rule_id,
            @RequestParam(required = false) String search,
            @RequestParam(defaultValue = "1000") int limit
    ) {
        return triageService.queryFindings(version, repo_branch_id, status, severity, rule_id, search, limit);
    }

    @PostMapping("/{id}/triage")
    public Map<String, Finding> triageOne(@PathVariable String id, @RequestBody TriageRequest req) {
        Finding updated = triageService.triageFinding(
                id, req.action(), req.fpReasonCategory(), req.triageNote(), req.triagedBy()
        );
        return Map.of("finding", updated);
    }

    @PostMapping("/batch-triage")
    public Map<String, Integer> batchTriage(@RequestBody BatchTriageRequest req) {
        int count = triageService.batchTriage(
                req.findingIds(), req.action(), req.fpReasonCategory(), req.triageNote(), req.triagedBy()
        );
        return Map.of("updated_count", count);
    }
}
