package com.zhuque.secguard.governance.interfaces.rest;

import com.zhuque.secguard.governance.application.DtsTicketService;
import com.zhuque.secguard.shared.port.GovernanceQueryPort;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

@RestController
@RequestMapping("/api/settings")
public class SettingsDtsController {

    private final DtsTicketService dtsTicketService;

    public SettingsDtsController(DtsTicketService dtsTicketService) {
        this.dtsTicketService = dtsTicketService;
    }

    public record UpdateDtsSettingsRequest(
            String apiBaseUrl,
            String defaultProjectKey,
            String rawApiToken,
            Boolean autoSubmitEnabled,
            String webhookMode
    ) {}

    @PutMapping("/dts")
    public Map<String, GovernanceQueryPort.DtsSettingsView> updateDtsSettings(
            @RequestBody UpdateDtsSettingsRequest req
    ) {
        return Map.of("dts_settings", dtsTicketService.updateSettings(
                req.apiBaseUrl(),
                req.defaultProjectKey(),
                req.rawApiToken(),
                req.autoSubmitEnabled(),
                req.webhookMode()
        ));
    }
}
