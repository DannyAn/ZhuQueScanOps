package com.zhuque.secguard.asset.interfaces.rest;

import com.zhuque.secguard.asset.application.ComputePoolApplicationService;
import com.zhuque.secguard.shared.kernel.ComputeAccountStatus;
import com.zhuque.secguard.shared.kernel.ComputeAccountTier;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/compute-accounts")
public class ComputePoolController {

    private final ComputePoolApplicationService computePoolService;

    public ComputePoolController(ComputePoolApplicationService computePoolService) {
        this.computePoolService = computePoolService;
    }

    public record CreateComputeAccountRequest(
            String name,
            ComputeAccountTier accountTier,
            String provider,
            String modelName,
            String apiBaseUrl,
            String ownerName,
            String teamName,
            String rawApiKey,
            Integer maxConcurrency,
            Integer dailyQuotaLimit,
            Boolean isDefault,
            String note,
            String sshHost,
            Integer sshPort,
            String sshUsername,
            String rawSshPassword,
            String agentCli,
            String secguardBin,
            String sshWorkDir
    ) {}

    public record UpdateComputeAccountRequest(
            String name,
            ComputeAccountTier accountTier,
            String provider,
            String modelName,
            String apiBaseUrl,
            String ownerName,
            String teamName,
            String rawApiKey,
            Integer maxConcurrency,
            Integer dailyQuotaLimit,
            ComputeAccountStatus status,
            Boolean isDefault,
            String note,
            String sshHost,
            Integer sshPort,
            String sshUsername,
            String rawSshPassword,
            String agentCli,
            String secguardBin,
            String sshWorkDir
    ) {}

    public record BatchAssignRequest(
            String mode,
            String scope,
            String versionCode,
            List<String> repoBranchIds,
            String computeAccountId
    ) {}

    @GetMapping
    public Map<String, Object> listAccounts(
            @RequestParam(required = false) String tier,
            @RequestParam(required = false) String status,
            @RequestParam(required = false) String search
    ) {
        return computePoolService.listAccounts(tier, status, search);
    }

    @PostMapping
    @ResponseStatus(HttpStatus.CREATED)
    public Map<String, ComputePoolApplicationService.ComputeAccountPublicDto> createAccount(
            @RequestBody CreateComputeAccountRequest req
    ) {
        ComputePoolApplicationService.ComputeAccountPublicDto created = computePoolService.createAccount(
                req.name(),
                req.accountTier(),
                req.provider(),
                req.modelName(),
                req.apiBaseUrl(),
                req.ownerName(),
                req.teamName(),
                req.rawApiKey(),
                req.maxConcurrency(),
                req.dailyQuotaLimit(),
                Boolean.TRUE.equals(req.isDefault()),
                req.note(),
                req.sshHost(),
                req.sshPort(),
                req.sshUsername(),
                req.rawSshPassword(),
                req.agentCli(),
                req.secguardBin(),
                req.sshWorkDir()
        );
        return Map.of("account", created);
    }

    @PostMapping("/batch-assign")
    public ComputePoolApplicationService.BatchAssignResultDto batchAssign(@RequestBody BatchAssignRequest req) {
        return computePoolService.batchAssign(
                req.mode(),
                req.scope(),
                req.versionCode(),
                req.repoBranchIds(),
                req.computeAccountId()
        );
    }

    @PatchMapping("/{id}")
    public Map<String, ComputePoolApplicationService.ComputeAccountPublicDto> updateAccount(
            @PathVariable String id,
            @RequestBody UpdateComputeAccountRequest req
    ) {
        ComputePoolApplicationService.ComputeAccountPublicDto updated = computePoolService.updateAccount(
                id,
                req.name(),
                req.accountTier(),
                req.provider(),
                req.modelName(),
                req.apiBaseUrl(),
                req.ownerName(),
                req.teamName(),
                req.rawApiKey(),
                req.maxConcurrency(),
                req.dailyQuotaLimit(),
                req.status(),
                req.isDefault(),
                req.note(),
                req.sshHost(),
                req.sshPort(),
                req.sshUsername(),
                req.rawSshPassword(),
                req.agentCli(),
                req.secguardBin(),
                req.sshWorkDir()
        );
        return Map.of("account", updated);
    }

    @PostMapping("/{id}/probe-ssh")
    public Map<String, Object> probeSsh(@PathVariable String id) {
        return computePoolService.probeSshConnectivity(id);
    }

    @PostMapping("/{id}/set-default")
    public Map<String, ComputePoolApplicationService.ComputeAccountPublicDto> setDefault(@PathVariable String id) {
        return Map.of("account", computePoolService.setDefaultAccount(id));
    }

    @PostMapping("/{id}/reset-quota")
    public Map<String, ComputePoolApplicationService.ComputeAccountPublicDto> resetQuota(@PathVariable String id) {
        return Map.of("account", computePoolService.resetQuota(id));
    }

    @DeleteMapping("/{id}")
    public Map<String, Object> deleteAccount(@PathVariable String id) {
        return computePoolService.deleteAccount(id);
    }
}
