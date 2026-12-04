package com.zhuque.secguard.governance.interfaces.rest;

import com.zhuque.secguard.governance.application.DtsTicketService;
import com.zhuque.secguard.governance.domain.model.dts.DtsTicket;
import com.zhuque.secguard.shared.kernel.DtsTicketStatus;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api")
public class DtsController {

    private final DtsTicketService dtsTicketService;

    public DtsController(DtsTicketService dtsTicketService) {
        this.dtsTicketService = dtsTicketService;
    }

    public record CreateDtsRequest(
            String assignee,
            String projectKey,
            String priority,
            String title,
            String description,
            String reporter
    ) {}

    public record BatchCreateDtsRequest(
            List<String> findingIds,
            String assignee,
            String projectKey,
            String priority,
            String reporter
    ) {}

    public record UpdateDtsRequest(DtsTicketStatus status, String assignee) {}

    @GetMapping("/dts")
    public Map<String, List<DtsTicket>> listTickets(
            @RequestParam(required = false) String version,
            @RequestParam(required = false) String status
    ) {
        return Map.of("tickets", dtsTicketService.listTickets(version, status));
    }

    @PostMapping("/findings/{id}/dts")
    @ResponseStatus(HttpStatus.CREATED)
    public Map<String, DtsTicket> createForFinding(@PathVariable String id, @RequestBody CreateDtsRequest req) {
        DtsTicket ticket = dtsTicketService.createTicket(
                id, req.assignee(), req.projectKey(), req.priority(), req.title(), req.description(), req.reporter()
        );
        return Map.of("ticket", ticket);
    }

    @PostMapping("/findings/batch-dts")
    @ResponseStatus(HttpStatus.CREATED)
    public Map<String, Object> batchCreate(@RequestBody BatchCreateDtsRequest req) {
        List<DtsTicket> tickets = dtsTicketService.batchCreateTickets(
                req.findingIds(), req.assignee(), req.projectKey(), req.priority(), req.reporter()
        );
        return Map.of("created_count", tickets.size(), "tickets", tickets);
    }

    @PatchMapping("/dts/{id}")
    public Map<String, DtsTicket> updateTicket(@PathVariable String id, @RequestBody UpdateDtsRequest req) {
        return Map.of("ticket", dtsTicketService.updateTicket(id, req.status(), req.assignee()));
    }
}
