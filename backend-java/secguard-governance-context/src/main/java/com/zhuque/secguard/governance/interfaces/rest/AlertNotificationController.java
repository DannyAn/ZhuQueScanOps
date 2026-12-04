package com.zhuque.secguard.governance.interfaces.rest;

import com.zhuque.secguard.governance.application.AlertNotificationService;
import com.zhuque.secguard.governance.domain.model.alert.AlertNotification;
import org.springframework.web.bind.annotation.*;

import java.util.Map;

@RestController
@RequestMapping("/api/notifications")
public class AlertNotificationController {

    private final AlertNotificationService service;

    public AlertNotificationController(AlertNotificationService service) {
        this.service = service;
    }

    public record AcknowledgeRequest(String acknowledgedBy) {}

    @GetMapping
    public AlertNotificationService.NotificationListResponse list(
            @RequestParam(required = false) String status,
            @RequestParam(required = false) String severity,
            @RequestParam(required = false) String category,
            @RequestParam(required = false) String version,
            @RequestParam(required = false) Integer limit
    ) {
        return service.list(status, severity, category, version, limit);
    }

    @PostMapping("/{id}/read")
    public Map<String, AlertNotification> markRead(@PathVariable String id) {
        return Map.of("notification", service.markRead(id));
    }

    @PostMapping("/{id}/acknowledge")
    public Map<String, AlertNotification> acknowledge(
            @PathVariable String id,
            @RequestBody(required = false) AcknowledgeRequest req
    ) {
        String actor = req != null ? req.acknowledgedBy() : null;
        return Map.of("notification", service.acknowledge(id, actor));
    }

    @PostMapping("/read-all")
    public Map<String, Integer> markAllRead() {
        return Map.of("updated_count", service.markAllRead());
    }
}
