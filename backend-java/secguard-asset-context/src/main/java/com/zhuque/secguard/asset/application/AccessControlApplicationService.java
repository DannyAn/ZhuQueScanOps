package com.zhuque.secguard.asset.application;

import com.zhuque.secguard.asset.domain.model.repo.RepoBranch;
import com.zhuque.secguard.asset.domain.repository.RepoBranchRepository;
import com.zhuque.secguard.asset.infrastructure.persistence.entity.PlatformMemberJpaEntity;
import com.zhuque.secguard.asset.infrastructure.persistence.jpa.SpringDataPlatformMemberRepository;
import com.zhuque.secguard.shared.domain.BusinessConflictException;
import com.zhuque.secguard.shared.domain.DomainException;
import com.zhuque.secguard.shared.domain.ForbiddenException;
import com.zhuque.secguard.shared.domain.IdGenerator;
import com.zhuque.secguard.shared.domain.ResourceNotFoundException;
import com.zhuque.secguard.shared.kernel.AuditModule;
import com.zhuque.secguard.shared.port.AuditLogPort;
import com.zhuque.secguard.shared.port.PlatformMemberPort;
import com.zhuque.secguard.shared.security.GovernanceRole;
import com.zhuque.secguard.shared.security.OwnerIdentityMatcher;
import com.zhuque.secguard.shared.security.UserContextHolder;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

@Service
public class AccessControlApplicationService implements PlatformMemberPort {

    private static final Pattern PAREN_PATTERN = Pattern.compile("\\(([^)]+)\\)");

    private final SpringDataPlatformMemberRepository memberRepository;
    private final RepoBranchRepository repoBranchRepository;
    private final AuditLogPort auditLogPort;

    @Value("${secguard.sso.enabled:false}")
    private boolean ssoEnabled = false;

    @Value("${secguard.sso.provider-type:OIDC}")
    private String ssoProvider = "OIDC";

    @Value("${secguard.sso.admin-users:secguard-admin}")
    private String adminUsersConfig = "secguard-admin";

    @Value("${secguard.sso.header-user-key:X-SSO-User}")
    private String headerUserKey = "X-SSO-User";

    @Value("${secguard.sso.header-name-key:X-SSO-Name}")
    private String headerNameKey = "X-SSO-Name";

    @Value("${secguard.sso.header-email-key:X-SSO-Email}")
    private String headerEmailKey = "X-SSO-Email";

    public AccessControlApplicationService(
            SpringDataPlatformMemberRepository memberRepository,
            RepoBranchRepository repoBranchRepository,
            AuditLogPort auditLogPort
    ) {
        this.memberRepository = memberRepository;
        this.repoBranchRepository = repoBranchRepository;
        this.auditLogPort = auditLogPort;
    }

    public record OwnedRepoSummaryDto(
            String id,
            String repoName,
            String branch,
            String versionCode,
            String ownershipRole
    ) {}

    public record EnrichedMemberDto(
            String id,
            String username,
            String displayName,
            String email,
            String department,
            String empNo,
            GovernanceRole role,
            String authSource,
            boolean enabled,
            String note,
            Instant createdAt,
            Instant updatedAt,
            Instant lastLoginAt,
            int ownedRepoCount,
            List<String> ownedRepoIds,
            List<String> ownedRepoNames,
            List<OwnedRepoSummaryDto> ownedRepos
    ) {}

    public record MemberListResponse(
            List<EnrichedMemberDto> members,
            Map<String, Object> stats,
            Map<String, Object> ssoIntegration
    ) {}

    public record SyncMembersResponse(
            int totalCandidates,
            int createdCount,
            int skippedExisting,
            List<String> createdUsernames,
            List<EnrichedMemberDto> createdMembers
    ) {}

    @Override
    @Transactional(readOnly = true)
    public Optional<MemberPrincipalSnapshot> findByUsernameOrEmail(String identifier) {
        if (identifier == null || identifier.isBlank()) {
            return Optional.empty();
        }
        String trimmed = identifier.trim();
        Optional<PlatformMemberJpaEntity> byUsername = memberRepository.findByUsernameIgnoreCase(trimmed);
        if (byUsername.isPresent()) {
            return byUsername.map(this::toSnapshot);
        }
        return memberRepository.findByEmailIgnoreCase(trimmed).map(this::toSnapshot);
    }

    @Override
    @Transactional(readOnly = true)
    public List<MemberPrincipalSnapshot> listAllMembers() {
        return memberRepository.findAllByOrderByCreatedAtAsc().stream()
                .map(this::toSnapshot)
                .toList();
    }

    @Override
    @Transactional
    public void touchLastLogin(String username) {
        if (username == null || username.isBlank()) return;
        memberRepository.findByUsernameIgnoreCase(username.trim()).ifPresent(entity -> {
            entity.setLastLoginAt(Instant.now());
            memberRepository.save(entity);
        });
    }

    @Transactional(readOnly = true)
    public MemberListResponse listMembers() {
        return listMembers(null, null);
    }

    @Transactional(readOnly = true)
    public MemberListResponse listMembers(String roleFilter, String search) {
        if (!UserContextHolder.hasAnyRole(GovernanceRole.ADMIN, GovernanceRole.AUDITOR)) {
            auditLogPort.record(AuditLogPort.AuditRecordCommand.denied(
                    "ACCESS_MEMBERS_READ_DENIED",
                    "越权查阅成员权限台账",
                    AuditModule.AUTH,
                    "PLATFORM_MEMBER",
                    "all",
                    "企业授权成员台账",
                    "非 ADMIN / AUDITOR 角色尝试查看平台成员权限列表已被拦截",
                    Map.of("required_roles", List.of("ADMIN", "AUDITOR"))
            ));
            throw new ForbiddenException("仅系统管理员 (ADMIN) 或安全审计员 (AUDITOR) 可查看成员权限台账。");
        }

        List<PlatformMemberJpaEntity> members = memberRepository.findAllByOrderByCreatedAtAsc();
        List<RepoBranch> repos = repoBranchRepository.findAllOrderByCreatedDesc();

        List<EnrichedMemberDto> allEnriched = new ArrayList<>();
        for (PlatformMemberJpaEntity m : members) {
            allEnriched.add(toEnrichedDto(m, repos));
        }

        Map<String, Object> stats = new LinkedHashMap<>();
        stats.put("total", allEnriched.size());
        stats.put("enabled_count", allEnriched.stream().filter(EnrichedMemberDto::enabled).count());
        stats.put("admin_count", allEnriched.stream().filter(m -> m.enabled() && m.role() == GovernanceRole.ADMIN).count());
        stats.put("sec_eng_count", allEnriched.stream().filter(m -> m.enabled() && m.role() == GovernanceRole.SECURITY_ENGINEER).count());
        stats.put("auditor_count", allEnriched.stream().filter(m -> m.enabled() && m.role() == GovernanceRole.AUDITOR).count());
        stats.put("repo_owner_count", allEnriched.stream().filter(m -> m.role() == GovernanceRole.VIEWER && m.ownedRepoCount() > 0).count());
        stats.put("viewer_only_count", allEnriched.stream().filter(m -> m.role() == GovernanceRole.VIEWER && m.ownedRepoCount() == 0).count());

        String normalizedRole = roleFilter == null ? "" : roleFilter.trim().toUpperCase(Locale.ROOT);
        String normalizedSearch = search == null ? "" : search.trim().toLowerCase(Locale.ROOT);
        List<EnrichedMemberDto> filtered = allEnriched.stream()
                .filter(m -> normalizedRole.isEmpty() || "ALL".equals(normalizedRole) || m.role().name().equals(normalizedRole))
                .filter(m -> normalizedSearch.isEmpty()
                        || (m.username() != null && m.username().toLowerCase(Locale.ROOT).contains(normalizedSearch))
                        || (m.displayName() != null && m.displayName().toLowerCase(Locale.ROOT).contains(normalizedSearch))
                        || (m.department() != null && m.department().toLowerCase(Locale.ROOT).contains(normalizedSearch))
                        || (m.email() != null && m.email().toLowerCase(Locale.ROOT).contains(normalizedSearch))
                        || (m.empNo() != null && m.empNo().toLowerCase(Locale.ROOT).contains(normalizedSearch)))
                .toList();

        List<String> adminAllowlist = Arrays.stream((adminUsersConfig == null ? "secguard-admin" : adminUsersConfig).split("[,;\\s]+"))
                .map(String::trim)
                .filter(s -> !s.isEmpty())
                .distinct()
                .toList();
        if (adminAllowlist.isEmpty()) {
            adminAllowlist = List.of("secguard-admin");
        }

        Map<String, Object> ssoIntegration = new LinkedHashMap<>();
        ssoIntegration.put("sso_enabled", ssoEnabled);
        ssoIntegration.put("sso_provider", ssoProvider);
        ssoIntegration.put("trusted_headers", List.of(headerUserKey, headerNameKey, headerEmailKey, "X-SSO-Department"));
        ssoIntegration.put("admin_allowlist", adminAllowlist);

        return new MemberListResponse(filtered, stats, ssoIntegration);
    }

    @Transactional
    public EnrichedMemberDto createMember(
            String username,
            String displayName,
            String email,
            String department,
            String empNo,
            GovernanceRole role,
            String authSource,
            boolean enabled,
            String note
    ) {
        requireAdmin("ACCESS_MEMBER_CREATE_DENIED", "越权新增授权成员", "PLATFORM_MEMBER", username);
        String normalizedUser = username == null ? "" : username.trim().toLowerCase(Locale.ROOT);
        if (normalizedUser.isBlank()) {
            throw new DomainException("企业账号标识 (username) 不能为空。");
        }
        memberRepository.findByUsernameIgnoreCase(normalizedUser).ifPresent(existing -> {
            throw new BusinessConflictException("账号「" + normalizedUser + "」已存在于授权台账中。");
        });

        GovernanceRole targetRole = normalizePlatformRole(role);
        Instant now = Instant.now();
        PlatformMemberJpaEntity entity = new PlatformMemberJpaEntity();
        entity.setId(IdGenerator.nextId("mbr"));
        entity.setUsername(normalizedUser);
        entity.setDisplayName((displayName == null || displayName.isBlank()) ? normalizedUser : displayName.trim());
        entity.setEmail((email == null || email.isBlank()) ? normalizedUser + "@corp.internal" : email.trim());
        entity.setDepartment((department == null || department.isBlank()) ? "研发部门" : department.trim());
        entity.setEmpNo(empNo == null ? "" : empNo.trim());
        entity.setRole(targetRole);
        entity.setAuthSource((authSource == null || authSource.isBlank()) ? "MANUAL" : authSource.trim());
        entity.setEnabled(enabled);
        entity.setNote(note == null ? "" : note.trim());
        entity.setCreatedAt(now);
        entity.setUpdatedAt(now);

        PlatformMemberJpaEntity saved = memberRepository.save(entity);
        auditLogPort.record(AuditLogPort.AuditRecordCommand.success(
                "ACCESS_MEMBER_CREATE",
                "新增平台授权成员",
                AuditModule.AUTH,
                "PLATFORM_MEMBER",
                saved.getId(),
                saved.getDisplayName() + " (" + saved.getUsername() + ")",
                "新增企业授权成员「" + saved.getDisplayName() + " (" + saved.getUsername() + ")」，授予角色 " + saved.getRole().name(),
                null,
                Map.of(
                        "username", saved.getUsername(),
                        "role", saved.getRole().name(),
                        "enabled", saved.isEnabled()
                )
        ));
        return toEnrichedDto(saved, repoBranchRepository.findAllOrderByCreatedDesc());
    }

    @Transactional
    public EnrichedMemberDto updateMember(
            String id,
            String displayName,
            String email,
            String department,
            String empNo,
            GovernanceRole role,
            Boolean enabled,
            String note
    ) {
        requireAdmin("ACCESS_MEMBER_UPDATE_DENIED", "越权修改成员权限", "PLATFORM_MEMBER", id);
        PlatformMemberJpaEntity existing = memberRepository.findById(id)
                .orElseThrow(() -> new ResourceNotFoundException("授权成员不存在。"));

        GovernanceRole nextRole = role != null ? normalizePlatformRole(role) : existing.getRole();
        boolean nextEnabled = enabled != null ? enabled : existing.isEnabled();
        if (existing.getRole() == GovernanceRole.ADMIN && existing.isEnabled()
                && (nextRole != GovernanceRole.ADMIN || !nextEnabled)) {
            long activeAdmins = memberRepository.countByRoleAndEnabledTrue(GovernanceRole.ADMIN);
            if (activeAdmins <= 1) {
                throw new DomainException("平台至少需保留 1 位启用中的系统管理员 (ADMIN)，禁止降权或停用最后一位管理员。");
            }
        }

        Map<String, Object> beforeState = Map.of(
                "role", existing.getRole().name(),
                "enabled", existing.isEnabled(),
                "department", existing.getDepartment()
        );

        if (displayName != null && !displayName.isBlank()) existing.setDisplayName(displayName.trim());
        if (email != null) existing.setEmail(email.trim());
        if (department != null) existing.setDepartment(department.trim());
        if (empNo != null) existing.setEmpNo(empNo.trim());
        existing.setRole(nextRole);
        existing.setEnabled(nextEnabled);
        if (note != null) existing.setNote(note.trim());
        existing.setUpdatedAt(Instant.now());

        PlatformMemberJpaEntity saved = memberRepository.save(existing);
        auditLogPort.record(AuditLogPort.AuditRecordCommand.success(
                "ACCESS_MEMBER_UPDATE",
                "变更成员权限角色",
                AuditModule.AUTH,
                "PLATFORM_MEMBER",
                saved.getId(),
                saved.getDisplayName() + " (" + saved.getUsername() + ")",
                "更新成员「" + saved.getDisplayName() + " (" + saved.getUsername() + ")」角色为 " + saved.getRole().name()
                        + "，状态：" + (saved.isEnabled() ? "启用" : "停用"),
                beforeState,
                Map.of(
                        "role", saved.getRole().name(),
                        "enabled", saved.isEnabled(),
                        "department", saved.getDepartment()
                )
        ));
        return toEnrichedDto(saved, repoBranchRepository.findAllOrderByCreatedDesc());
    }

    @Transactional
    public void deleteMember(String id) {
        requireAdmin("ACCESS_MEMBER_DELETE_DENIED", "越权删除授权成员", "PLATFORM_MEMBER", id);
        PlatformMemberJpaEntity existing = memberRepository.findById(id)
                .orElseThrow(() -> new ResourceNotFoundException("授权成员不存在。"));

        if (existing.getRole() == GovernanceRole.ADMIN && existing.isEnabled()) {
            long activeAdmins = memberRepository.countByRoleAndEnabledTrue(GovernanceRole.ADMIN);
            if (activeAdmins <= 1) {
                throw new DomainException("禁止移除平台最后一个启用中的系统管理员账号。");
            }
        }

        memberRepository.deleteById(id);
        auditLogPort.record(AuditLogPort.AuditRecordCommand.success(
                "ACCESS_MEMBER_DELETE",
                "移除平台授权成员",
                AuditModule.AUTH,
                "PLATFORM_MEMBER",
                id,
                existing.getDisplayName() + " (" + existing.getUsername() + ")",
                "移除授权成员「" + existing.getDisplayName() + " (" + existing.getUsername() + ")」",
                Map.of("username", existing.getUsername(), "role", existing.getRole().name()),
                null
        ));
    }

    @Transactional
    public SyncMembersResponse syncMembersFromRepos() {
        requireAdmin("ACCESS_SYNC_MEMBERS_DENIED", "越权同步仓库责任人", "PLATFORM_MEMBER", "sync");
        List<RepoBranch> repos = repoBranchRepository.findAllOrderByCreatedDesc();
        List<PlatformMemberJpaEntity> existing = memberRepository.findAllByOrderByCreatedAtAsc();
        Set<String> knownTokens = new HashSet<>();
        for (PlatformMemberJpaEntity m : existing) {
            knownTokens.add(m.getUsername().toLowerCase(Locale.ROOT));
            if (m.getDisplayName() != null && !m.getDisplayName().isBlank()) {
                knownTokens.add(m.getDisplayName().trim().toLowerCase(Locale.ROOT));
            }
        }

        Map<String, ParsedCandidate> candidates = new LinkedHashMap<>();
        for (RepoBranch rb : repos) {
            collectCandidates(rb.getDevOwner(), "研发责任人", rb.getSubsystem(), candidates);
            collectCandidates(rb.getSecurityOwner(), "安全责任人", "安全治理团队", candidates);
        }

        List<PlatformMemberJpaEntity> created = new ArrayList<>();
        int skipped = 0;
        Instant now = Instant.now();

        for (ParsedCandidate c : candidates.values()) {
            if (knownTokens.contains(c.username()) || knownTokens.contains(c.displayName().toLowerCase(Locale.ROOT))) {
                skipped++;
                continue;
            }
            PlatformMemberJpaEntity entity = new PlatformMemberJpaEntity();
            entity.setId(IdGenerator.nextId("mbr"));
            entity.setUsername(c.username());
            entity.setDisplayName(c.displayName());
            entity.setEmail(c.username() + "@corp.internal");
            entity.setDepartment(c.department());
            entity.setEmpNo("");
            entity.setRole("安全责任人".equals(c.roleHint()) ? GovernanceRole.SECURITY_ENGINEER : GovernanceRole.VIEWER);
            entity.setAuthSource("SSO_SYNC");
            entity.setEnabled(true);
            entity.setNote("从资产管理「" + c.roleHint() + "」自动同步纳管");
            entity.setCreatedAt(now);
            entity.setUpdatedAt(now);
            created.add(memberRepository.save(entity));
            knownTokens.add(c.username());
            knownTokens.add(c.displayName().toLowerCase(Locale.ROOT));
        }

        List<String> createdUsernames = created.stream()
                .map(PlatformMemberJpaEntity::getUsername)
                .toList();
        List<EnrichedMemberDto> createdDtos = created.stream()
                .map(m -> toEnrichedDto(m, repos))
                .toList();

        auditLogPort.record(AuditLogPort.AuditRecordCommand.success(
                "ACCESS_SYNC_FROM_REPOS",
                "从仓库责任人同步员工台账",
                AuditModule.AUTH,
                "PLATFORM_MEMBER_SYNC",
                "sync",
                "仓库责任人批量同步",
                "解析仓库责任人共 " + candidates.size() + " 人：新纳管 " + created.size() + " 人，已存在跳过 " + skipped + " 人",
                null,
                Map.of(
                        "total_candidates", candidates.size(),
                        "created_count", created.size(),
                        "created_usernames", createdUsernames,
                        "skipped_existing", skipped
                )
        ));

        return new SyncMembersResponse(candidates.size(), created.size(), skipped, createdUsernames, createdDtos);
    }

    private void requireAdmin(String deniedAction, String deniedLabel, String targetType, String targetId) {
        if (!UserContextHolder.hasAnyRole(GovernanceRole.ADMIN)) {
            auditLogPort.record(AuditLogPort.AuditRecordCommand.denied(
                    deniedAction,
                    deniedLabel,
                    AuditModule.AUTH,
                    targetType,
                    targetId == null ? "unknown" : targetId,
                    "授权管理操作",
                    "仅系统管理员 (ADMIN) 可变更平台授权成员或同步企业账号",
                    Map.of("required_role", "ADMIN")
            ));
            throw new ForbiddenException("仅系统管理员 (ADMIN) 可执行授权管理操作。");
        }
    }

    private GovernanceRole normalizePlatformRole(GovernanceRole role) {
        if (role == null || role == GovernanceRole.DEVELOPER) {
            return GovernanceRole.VIEWER;
        }
        return role;
    }

    private record ParsedCandidate(String username, String displayName, String department, String roleHint) {}

    private void collectCandidates(
            String ownerRaw,
            String roleHint,
            String department,
            Map<String, ParsedCandidate> out
    ) {
        if (ownerRaw == null || ownerRaw.isBlank()) return;
        for (String segRaw : ownerRaw.split("[,，;；/、|]+")) {
            String seg = segRaw.trim();
            if (seg.isEmpty() || Set.of("待指定", "待指派", "安全团队", "system").contains(seg)) {
                continue;
            }
            Matcher m = PAREN_PATTERN.matcher(seg);
            String parenUsername = m.find() ? m.group(1).trim().toLowerCase(Locale.ROOT) : "";
            String strippedName = PAREN_PATTERN.matcher(seg).replaceAll("").trim();
            if (!parenUsername.isEmpty()) {
                out.putIfAbsent(parenUsername, new ParsedCandidate(
                        parenUsername,
                        strippedName.isEmpty() ? parenUsername : strippedName,
                        department == null || department.isBlank() ? "研发部门" : department,
                        roleHint
                ));
            } else if (seg.matches("^[a-zA-Z0-9._-]+$")) {
                String u = seg.toLowerCase(Locale.ROOT);
                out.putIfAbsent(u, new ParsedCandidate(
                        u,
                        seg,
                        department == null || department.isBlank() ? "研发部门" : department,
                        roleHint
                ));
            }
        }
    }

    private List<OwnedRepoSummaryDto> findOwnedRepos(PlatformMemberJpaEntity m, List<RepoBranch> repos) {
        List<OwnedRepoSummaryDto> list = new ArrayList<>();
        for (RepoBranch rb : repos) {
            boolean isDev = OwnerIdentityMatcher.matchesOwnerIdentity(
                    m.getUsername(), m.getDisplayName(), m.getEmail(), m.getEmpNo(), rb.getDevOwner()
            );
            boolean isSec = OwnerIdentityMatcher.matchesOwnerIdentity(
                    m.getUsername(), m.getDisplayName(), m.getEmail(), m.getEmpNo(), rb.getSecurityOwner()
            );
            if (isDev || isSec) {
                String ownership = (isDev && isSec) ? "研发/安全责任人" : (isDev ? "研发责任人" : "安全责任人");
                list.add(new OwnedRepoSummaryDto(rb.getId(), rb.getRepoName(), rb.getBranch(), rb.getVersionCode(), ownership));
            }
        }
        return list;
    }

    private EnrichedMemberDto toEnrichedDto(PlatformMemberJpaEntity m, List<RepoBranch> repos) {
        List<OwnedRepoSummaryDto> owned = findOwnedRepos(m, repos);
        List<String> ownedIds = owned.stream().map(OwnedRepoSummaryDto::id).toList();
        List<String> ownedNames = owned.stream()
                .map(o -> o.repoName() + " (" + o.branch() + ")")
                .toList();
        return new EnrichedMemberDto(
                m.getId(), m.getUsername(), m.getDisplayName(), m.getEmail(), m.getDepartment(),
                m.getEmpNo(), normalizePlatformRole(m.getRole()), m.getAuthSource(), m.isEnabled(), m.getNote(),
                m.getCreatedAt(), m.getUpdatedAt(), m.getLastLoginAt(), owned.size(), ownedIds, ownedNames, owned
        );
    }

    private MemberPrincipalSnapshot toSnapshot(PlatformMemberJpaEntity m) {
        return new MemberPrincipalSnapshot(
                m.getId(), m.getUsername(), m.getDisplayName(), m.getEmail(), m.getDepartment(),
                m.getEmpNo(), m.getRole(), m.getAuthSource(), m.isEnabled(), m.getNote(),
                m.getCreatedAt(), m.getUpdatedAt(), m.getLastLoginAt()
        );
    }
}
