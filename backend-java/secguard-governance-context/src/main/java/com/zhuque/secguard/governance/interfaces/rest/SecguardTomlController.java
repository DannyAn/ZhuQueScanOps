package com.zhuque.secguard.governance.interfaces.rest;

import com.zhuque.secguard.governance.application.GovernanceAuthorizationSupport;
import com.zhuque.secguard.governance.application.SecguardTomlApplicationService;
import com.zhuque.secguard.governance.domain.model.toml.SecguardTomlConfig;
import com.zhuque.secguard.shared.security.AuthenticatedPrincipal;
import com.zhuque.secguard.shared.security.UserContextHolder;
import com.zhuque.secguard.shared.toml.SecguardTomlSupport;
import org.springframework.web.bind.annotation.*;

import java.util.Map;

@RestController
@RequestMapping("/api")
public class SecguardTomlController {

    private final SecguardTomlApplicationService tomlService;
    private final GovernanceAuthorizationSupport authorizationSupport;

    public SecguardTomlController(
            SecguardTomlApplicationService tomlService,
            GovernanceAuthorizationSupport authorizationSupport
    ) {
        this.tomlService = tomlService;
        this.authorizationSupport = authorizationSupport;
    }

    public record UpsertUserTomlRequest(
            String targetScope,
            Boolean injectEnabled,
            String rawToml,
            SecguardTomlSupport.StructuredConfig structured
    ) {}

    public record UpsertRepoTomlRequest(
            SecguardTomlConfig.RepoOverrideMode overrideMode,
            String rawToml,
            SecguardTomlSupport.StructuredConfig structured
    ) {}

    @GetMapping("/secguard-toml/user")
    public SecguardTomlApplicationService.UserTomlBundle getUserToml() {
        String username = UserContextHolder.get()
                .map(AuthenticatedPrincipal::username)
                .orElse("secguard-admin");
        return tomlService.getUserBundle(username, authorizationSupport.hasGlobalExecutionRights());
    }

    @PutMapping("/secguard-toml/user")
    public SecguardTomlApplicationService.UserTomlBundle upsertUserToml(
            @RequestBody(required = false) UpsertUserTomlRequest body
    ) {
        String targetScope = body != null && "PLATFORM_DEFAULT".equalsIgnoreCase(body.targetScope())
                ? "PLATFORM_DEFAULT"
                : "PERSONAL";
        return tomlService.upsertUserConfig(
                targetScope,
                body != null ? body.injectEnabled() : null,
                body != null ? body.rawToml() : null,
                body != null ? body.structured() : null
        );
    }

    @DeleteMapping("/secguard-toml/user")
    public SecguardTomlApplicationService.UserTomlBundle resetPersonalToml() {
        return tomlService.resetPersonalConfig();
    }

    @GetMapping("/secguard-toml/repos")
    public Map<String, Object> listRepoTomlOverview(@RequestParam(required = false) String version) {
        return Map.of("repos", tomlService.listRepoOverview(version));
    }

    @GetMapping("/repos/{id}/secguard-toml")
    public SecguardTomlApplicationService.RepoTomlBundle getRepoToml(@PathVariable("id") String repoBranchId) {
        return tomlService.getRepoBundle(repoBranchId);
    }

    @PutMapping("/repos/{id}/secguard-toml")
    public SecguardTomlApplicationService.RepoTomlBundle upsertRepoToml(
            @PathVariable("id") String repoBranchId,
            @RequestBody(required = false) UpsertRepoTomlRequest body
    ) {
        return tomlService.upsertRepoConfig(
                repoBranchId,
                body != null ? body.overrideMode() : null,
                body != null ? body.rawToml() : null,
                body != null ? body.structured() : null
        );
    }

    @DeleteMapping("/repos/{id}/secguard-toml")
    public SecguardTomlApplicationService.RepoTomlBundle resetRepoToml(@PathVariable("id") String repoBranchId) {
        return tomlService.resetRepoConfig(repoBranchId);
    }
}
