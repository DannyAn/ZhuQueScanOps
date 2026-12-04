package com.zhuque.secguard.asset.interfaces.rest;

import com.zhuque.secguard.asset.application.CredentialApplicationService;
import com.zhuque.secguard.shared.kernel.GitProvider;
import com.zhuque.secguard.shared.port.GovernanceQueryPort;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.*;

import java.util.Map;

@RestController
@RequestMapping("/api/tokens")
public class CredentialController {

    private final CredentialApplicationService credentialService;
    private final GovernanceQueryPort governanceQueryPort;

    public CredentialController(
            CredentialApplicationService credentialService,
            GovernanceQueryPort governanceQueryPort
    ) {
        this.credentialService = credentialService;
        this.governanceQueryPort = governanceQueryPort;
    }

    public record CreateTokenRequest(
            String name,
            GitProvider provider,
            String hostDomain,
            String username,
            String rawToken,
            String scope
    ) {}

    @GetMapping
    public Map<String, Object> listTokensAndDtsSettings() {
        return Map.of(
                "tokens", credentialService.listPublicTokens(),
                "dts_settings", governanceQueryPort.getDtsSettingsView()
        );
    }

    @PostMapping
    @ResponseStatus(HttpStatus.CREATED)
    public Map<String, CredentialApplicationService.GitTokenPublicDto> createToken(
            @RequestBody CreateTokenRequest req
    ) {
        return Map.of("token", credentialService.createToken(
                req.name(),
                req.provider(),
                req.hostDomain(),
                req.username(),
                req.rawToken(),
                req.scope()
        ));
    }

    @DeleteMapping("/{id}")
    public Map<String, Object> deleteToken(@PathVariable String id) {
        credentialService.deleteToken(id);
        return Map.of("deleted", true);
    }
}
