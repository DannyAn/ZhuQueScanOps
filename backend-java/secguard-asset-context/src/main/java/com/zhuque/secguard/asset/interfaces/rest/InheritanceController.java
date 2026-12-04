package com.zhuque.secguard.asset.interfaces.rest;

import com.zhuque.secguard.asset.application.VersionInheritanceApplicationService;
import com.zhuque.secguard.asset.domain.model.inheritance.VersionInheritanceRecord;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/versions")
public class InheritanceController {

    private final VersionInheritanceApplicationService inheritanceService;

    public InheritanceController(VersionInheritanceApplicationService inheritanceService) {
        this.inheritanceService = inheritanceService;
    }

    public record InheritRequest(
            String sourceVersion,
            String targetVersion,
            String createdBy,
            List<VersionInheritanceApplicationService.InheritItemCommand> items
    ) {}

    @GetMapping("/inheritance-logs")
    public Map<String, List<VersionInheritanceRecord>> listLogs() {
        return Map.of("logs", inheritanceService.listLogs());
    }

    @PostMapping("/inherit/precheck")
    public VersionInheritanceApplicationService.PrecheckResult precheck(@RequestBody InheritRequest req) {
        return inheritanceService.precheck(req.sourceVersion(), req.targetVersion(), req.items());
    }

    @PostMapping("/inherit")
    @ResponseStatus(HttpStatus.CREATED)
    public Map<String, VersionInheritanceRecord> execute(@RequestBody InheritRequest req) {
        VersionInheritanceRecord record = inheritanceService.executeInheritance(
                req.sourceVersion(),
                req.targetVersion(),
                req.createdBy(),
                req.items()
        );
        return Map.of("record", record);
    }
}
