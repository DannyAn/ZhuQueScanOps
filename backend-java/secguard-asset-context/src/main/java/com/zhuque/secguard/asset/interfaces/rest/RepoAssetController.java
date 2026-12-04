package com.zhuque.secguard.asset.interfaces.rest;

import com.zhuque.secguard.asset.application.AssetApplicationService;
import com.zhuque.secguard.asset.domain.model.repo.RepoBranch;
import com.zhuque.secguard.shared.kernel.Severity;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.*;

import java.util.Map;

@RestController
@RequestMapping("/api/repos")
public class RepoAssetController {

    private final AssetApplicationService assetApplicationService;

    public RepoAssetController(AssetApplicationService assetApplicationService) {
        this.assetApplicationService = assetApplicationService;
    }

    public record CreateRepoRequest(
            String repoName,
            String subsystem,
            String gitUrl,
            String branch,
            String versionCode,
            String devOwner,
            String securityOwner,
            String dtsProjectKey,
            String dtsDefaultAssignee,
            String tokenId,
            String computeAccountId,
            Boolean autoDtsEnabled,
            Severity autoDtsMinSeverity,
            String scanCron,
            String lastCommitSha,
            Boolean ciPushEnabled
    ) {}

    public record UpdateRepoRequest(
            String gitUrl,
            String subsystem,
            String devOwner,
            String securityOwner,
            String dtsProjectKey,
            String dtsDefaultAssignee,
            String tokenId,
            String computeAccountId,
            Boolean autoDtsEnabled,
            Severity autoDtsMinSeverity,
            String scanCron,
            Boolean ciPushEnabled
    ) {}

    public record ImportReposRequest(String format, String content) {}

    public record ProbeGitRequest(Boolean updateBaseline) {}

    @GetMapping
    public Map<String, Object> listRepos(
            @RequestParam(required = false) String version,
            @RequestParam(required = false) String search
    ) {
        return Map.of("repos", assetApplicationService.queryMatrix(version, search));
    }

    @PostMapping
    @ResponseStatus(HttpStatus.CREATED)
    public Map<String, RepoBranch> createRepo(@RequestBody CreateRepoRequest req) {
        RepoBranch created = assetApplicationService.createRepoBranch(
                req.repoName(),
                req.subsystem(),
                req.gitUrl(),
                req.branch(),
                req.versionCode(),
                req.devOwner(),
                req.securityOwner(),
                req.dtsProjectKey(),
                req.dtsDefaultAssignee(),
                req.tokenId(),
                req.computeAccountId(),
                Boolean.TRUE.equals(req.autoDtsEnabled()),
                req.autoDtsMinSeverity(),
                req.scanCron(),
                req.lastCommitSha(),
                req.ciPushEnabled() == null || req.ciPushEnabled()
        );
        return Map.of("repo", created);
    }

    @PatchMapping("/{id}")
    public Map<String, RepoBranch> updateRepo(@PathVariable String id, @RequestBody Map<String, Object> body) {
        boolean updateTokenId = body.containsKey("token_id") || body.containsKey("tokenId");
        Object rawToken = body.containsKey("token_id") ? body.get("token_id") : body.get("tokenId");
        boolean updateComputeId = body.containsKey("compute_account_id") || body.containsKey("computeAccountId");
        Object rawCompute = body.containsKey("compute_account_id") ? body.get("compute_account_id") : body.get("computeAccountId");
        Severity minSeverity = null;
        Object rawSev = body.get("auto_dts_min_severity");
        if (rawSev instanceof String s && !s.isBlank()) {
            minSeverity = Severity.valueOf(s);
        }
        RepoBranch updated = assetApplicationService.updateRepoBranch(
                id,
                asString(body.get("git_url")),
                asString(body.get("subsystem")),
                asString(body.get("dev_owner")),
                asString(body.get("security_owner")),
                asString(body.get("dts_project_key")),
                asString(body.get("dts_default_assignee")),
                rawToken != null ? String.valueOf(rawToken) : null,
                updateTokenId,
                rawCompute != null ? String.valueOf(rawCompute) : null,
                updateComputeId,
                body.get("auto_dts_enabled") instanceof Boolean b ? b : null,
                minSeverity,
                asString(body.get("scan_cron")),
                body.get("ci_push_enabled") instanceof Boolean b ? b : null
        );
        return Map.of("repo", updated);
    }

    @DeleteMapping("/{id}")
    public Map<String, Object> deleteRepo(@PathVariable String id) {
        assetApplicationService.deleteRepoBranch(id);
        return Map.of("deleted", true, "id", id);
    }

    @PostMapping("/import")
    public AssetApplicationService.ImportResultDto importRepos(@RequestBody ImportReposRequest req) {
        return assetApplicationService.batchImport(req.format(), req.content());
    }

    @PostMapping("/{id}/probe-git")
    public AssetApplicationService.GitProbeResultDto probeGit(
            @PathVariable String id,
            @RequestBody(required = false) ProbeGitRequest req
    ) {
        boolean updateBaseline = req != null && Boolean.TRUE.equals(req.updateBaseline());
        return assetApplicationService.probeGitConnection(id, updateBaseline);
    }

    private static String asString(Object o) {
        return o instanceof String s ? s : null;
    }
}
