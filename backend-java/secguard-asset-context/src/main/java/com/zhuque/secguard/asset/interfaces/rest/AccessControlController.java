package com.zhuque.secguard.asset.interfaces.rest;

import com.zhuque.secguard.asset.application.AccessControlApplicationService;
import com.zhuque.secguard.shared.security.GovernanceRole;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.*;

import java.util.Map;

@RestController
@RequestMapping("/api/access/members")
public class AccessControlController {

    private final AccessControlApplicationService accessControlService;

    public AccessControlController(AccessControlApplicationService accessControlService) {
        this.accessControlService = accessControlService;
    }

    public record CreateMemberRequest(
            String username,
            String displayName,
            String email,
            String department,
            String empNo,
            GovernanceRole role,
            String authSource,
            Boolean enabled,
            String note
    ) {}

    public record UpdateMemberRequest(
            String displayName,
            String email,
            String department,
            String empNo,
            GovernanceRole role,
            Boolean enabled,
            String note
    ) {}

    @GetMapping
    public AccessControlApplicationService.MemberListResponse listMembers(
            @RequestParam(required = false) String role,
            @RequestParam(required = false) String search
    ) {
        return accessControlService.listMembers(role, search);
    }

    @PostMapping
    @ResponseStatus(HttpStatus.CREATED)
    public Map<String, AccessControlApplicationService.EnrichedMemberDto> createMember(
            @RequestBody CreateMemberRequest req
    ) {
        var created = accessControlService.createMember(
                req.username(),
                req.displayName(),
                req.email(),
                req.department(),
                req.empNo(),
                req.role(),
                req.authSource(),
                req.enabled() == null || req.enabled(),
                req.note()
        );
        return Map.of("member", created);
    }

    @PatchMapping("/{id}")
    public Map<String, AccessControlApplicationService.EnrichedMemberDto> updateMember(
            @PathVariable String id,
            @RequestBody UpdateMemberRequest req
    ) {
        var updated = accessControlService.updateMember(
                id,
                req.displayName(),
                req.email(),
                req.department(),
                req.empNo(),
                req.role(),
                req.enabled(),
                req.note()
        );
        return Map.of("member", updated);
    }

    @DeleteMapping("/{id}")
    public Map<String, Object> deleteMember(@PathVariable String id) {
        accessControlService.deleteMember(id);
        return Map.of("deleted", true, "id", id);
    }

    @PostMapping("/sync-from-repos")
    public AccessControlApplicationService.SyncMembersResponse syncFromRepos() {
        return accessControlService.syncMembersFromRepos();
    }
}
