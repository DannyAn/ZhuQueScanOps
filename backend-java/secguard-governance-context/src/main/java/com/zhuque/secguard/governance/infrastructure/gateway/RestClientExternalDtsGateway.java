package com.zhuque.secguard.governance.infrastructure.gateway;

import com.zhuque.secguard.governance.domain.model.dts.DtsSettings;
import com.zhuque.secguard.governance.domain.model.dts.DtsTicket;
import com.zhuque.secguard.governance.domain.port.ExternalDtsGateway;
import com.zhuque.secguard.shared.security.SecretCipher;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestClient;

import java.util.Map;

@Component
public class RestClientExternalDtsGateway implements ExternalDtsGateway {

    private static final Logger log = LoggerFactory.getLogger(RestClientExternalDtsGateway.class);
    private final RestClient restClient;
    private final SecretCipher secretCipher;

    public RestClientExternalDtsGateway(SecretCipher secretCipher) {
        this.restClient = RestClient.create();
        this.secretCipher = secretCipher;
    }

    @Override
    public void dispatchIfConfigured(DtsTicket ticket, DtsSettings settings) {
        if (!"EXTERNAL_API".equals(settings.getWebhookMode())) {
            return;
        }
        String token = secretCipher.decrypt(settings.getEncryptedApiToken());
        try {
            restClient.post()
                    .uri(settings.getApiBaseUrl() + "/tickets")
                    .contentType(MediaType.APPLICATION_JSON)
                    .header("Authorization", "Bearer " + token)
                    .body(Map.of(
                            "ticket_key", ticket.getTicketKey(),
                            "project_key", ticket.getProjectKey(),
                            "assignee", ticket.getAssignee(),
                            "priority", ticket.getPriority(),
                            "title", ticket.getTitle(),
                            "description", ticket.getDescription(),
                            "rule_id", ticket.getRuleId(),
                            "file_path", ticket.getFilePath(),
                            "start_line", ticket.getStartLine()
                    ))
                    .retrieve()
                    .toBodilessEntity();
        } catch (Exception e) {
            log.warn("External DTS webhook dispatch failed for ticket {}: {}", ticket.getTicketKey(), e.getMessage());
        }
    }
}
