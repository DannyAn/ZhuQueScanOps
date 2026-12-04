package com.zhuque.secguard.bootstrap.web;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.zhuque.secguard.bootstrap.security.EnterpriseSsoAuthFilter;
import com.zhuque.secguard.bootstrap.security.SsoProperties;
import com.zhuque.secguard.bootstrap.security.SsoSessionTokenService;
import com.zhuque.secguard.shared.domain.DomainException;
import com.zhuque.secguard.shared.domain.ForbiddenException;
import com.zhuque.secguard.shared.domain.ResourceNotFoundException;
import com.zhuque.secguard.shared.kernel.AuditModule;
import com.zhuque.secguard.shared.kernel.AuditResult;
import com.zhuque.secguard.shared.port.AuditLogPort;
import com.zhuque.secguard.shared.port.PlatformMemberPort;
import com.zhuque.secguard.shared.port.RepoAssetQueryPort;
import com.zhuque.secguard.shared.security.AuthenticatedPrincipal;
import com.zhuque.secguard.shared.security.GovernanceRole;
import com.zhuque.secguard.shared.security.OwnerIdentityMatcher;
import com.zhuque.secguard.shared.security.SsoProviderPort;
import com.zhuque.secguard.shared.security.UserContextHolder;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseCookie;
import org.springframework.web.bind.annotation.*;

import java.io.IOException;
import java.time.Duration;
import java.util.*;

/**
 * Enterprise SSO login, OAuth2/OIDC callback, effective RBAC permissions (/api/auth/me),
 * dev identity switching (disabled in SSO mode), and logout endpoints.
 */
@RestController
@RequestMapping("/api/auth")
public class SsoAuthController {

    private final SsoProperties ssoProperties;
    private final SsoProviderPort ssoProviderPort;
    private final SsoSessionTokenService sessionTokenService;
    private final EnterpriseSsoAuthFilter ssoAuthFilter;
    private final PlatformMemberPort platformMemberPort;
    private final RepoAssetQueryPort repoAssetQueryPort;
    private final ObjectMapper objectMapper;
    private final AuditLogPort auditLogPort;

    public SsoAuthController(
            SsoProperties ssoProperties,
            SsoProviderPort ssoProviderPort,
            SsoSessionTokenService sessionTokenService,
            EnterpriseSsoAuthFilter ssoAuthFilter,
            PlatformMemberPort platformMemberPort,
            RepoAssetQueryPort repoAssetQueryPort,
            ObjectMapper objectMapper,
            AuditLogPort auditLogPort
    ) {
        this.ssoProperties = ssoProperties;
        this.ssoProviderPort = ssoProviderPort;
        this.sessionTokenService = sessionTokenService;
        this.ssoAuthFilter = ssoAuthFilter;
        this.platformMemberPort = platformMemberPort;
        this.repoAssetQueryPort = repoAssetQueryPort;
        this.objectMapper = objectMapper;
        this.auditLogPort = auditLogPort;
    }

    public record DevSwitchRequest(String username) {}

    @GetMapping("/sso/config")
    public Map<String, Object> ssoConfig() {
        Map<String, Object> resp = new LinkedHashMap<>();
        resp.put("enabled", ssoProperties.isEnabled());
        resp.put("provider_type", ssoProperties.getProviderType().name());
        resp.put("provider_name", ssoProviderPort.providerName());
        resp.put("login_url", "/api/auth/sso/login");
        resp.put("sso_enabled", ssoProperties.isEnabled());
        resp.put("sso_provider", ssoProviderPort.providerName());
        resp.put("sso_login_url", "/api/auth/sso/login");
        return resp;
    }

    @GetMapping("/sso/login")
    public void login(
            @RequestParam(required = false, defaultValue = "false") boolean json,
            HttpServletResponse response
    ) throws IOException {
        if (!ssoProperties.isEnabled()) {
            throw new DomainException("当前处于本地开发免登模式 (secguard.sso.enabled=false)。");
        }
        String state = sessionTokenService.generateSignedState();
        String authorizeUrl = ssoProviderPort.buildAuthorizeUrl(state);
        if (json) {
            response.setContentType("application/json;charset=UTF-8");
            Map<String, String> payload = Map.of(
                    "authorize_url", authorizeUrl,
                    "state", state
            );
            response.getWriter().write(objectMapper.writeValueAsString(payload));
            return;
        }
        response.sendRedirect(authorizeUrl);
    }

    @GetMapping("/sso/callback")
    public void callback(
            @RequestParam String code,
            @RequestParam String state,
            HttpServletResponse response
    ) throws IOException {
        if (!ssoProperties.isEnabled()) {
            response.sendRedirect(ssoProperties.getFrontendSuccessUrl());
            return;
        }
        if (!sessionTokenService.verifySignedState(state)) {
            auditLogPort.record(AuditLogPort.AuditRecordCommand.withActor(
                    "anonymous",
                    "UNKNOWN",
                    "SSO_LOGIN_FAILED",
                    "企业 SSO 登录校验失败",
                    AuditModule.AUTH,
                    "SSO_SESSION",
                    "callback",
                    ssoProviderPort.providerName(),
                    AuditResult.FAILED,
                    "SSO 登录态 state 校验失败或已过期",
                    null,
                    Map.of("provider_type", ssoProperties.getProviderType().name())
            ));
            throw new DomainException("SSO 登录态 state 校验失败或已过期，请重新发起登录。");
        }

        AuthenticatedPrincipal rawPrincipal = ssoProviderPort.exchangeCodeForPrincipal(code);
        AuthenticatedPrincipal principal = ssoAuthFilter.enrichPrincipal(rawPrincipal);
        if (principal == null) {
            throw new ForbiddenException("该企业账号已被平台管理员禁用，请联系安全治理管理员恢复权限。");
        }
        platformMemberPort.touchLastLogin(principal.username());
        String sessionToken = sessionTokenService.issueSessionToken(principal);

        auditLogPort.record(AuditLogPort.AuditRecordCommand.withActor(
                principal.actorLabel(),
                principal.roles().isEmpty() ? "VIEWER" : principal.roles().iterator().next().name(),
                "SSO_LOGIN",
                "企业 SSO 登录",
                AuditModule.AUTH,
                "SSO_SESSION",
                principal.userId(),
                principal.actorLabel(),
                AuditResult.SUCCESS,
                "用户通过 " + ssoProviderPort.providerName() + " 完成 SSO 身份认证登录",
                null,
                Map.of(
                        "auth_source", principal.authSource(),
                        "department", principal.department() == null ? "" : principal.department()
                )
        ));

        ResponseCookie cookie = ResponseCookie.from(SsoSessionTokenService.SESSION_COOKIE_NAME, sessionToken)
                .httpOnly(true)
                .path("/")
                .maxAge(Duration.ofHours(8))
                .sameSite("Lax")
                .build();
        response.addHeader(HttpHeaders.SET_COOKIE, cookie.toString());
        response.sendRedirect(ssoProperties.getFrontendSuccessUrl());
    }

    @GetMapping("/me")
    public Map<String, Object> currentUser() {
        AuthenticatedPrincipal principal = UserContextHolder.get().orElse(null);
        return buildAuthMePayload(principal);
    }

    @PostMapping("/dev-switch")
    public Map<String, Object> devSwitch(
            @RequestBody DevSwitchRequest req,
            HttpServletResponse response
    ) {
        if (ssoProperties.isEnabled()) {
            auditLogPort.record(AuditLogPort.AuditRecordCommand.denied(
                    "DEV_SWITCH_BLOCKED",
                    "越权调用测试身份切换",
                    AuditModule.AUTH,
                    "SSO_SESSION",
                    req != null && req.username() != null ? req.username() : "unknown",
                    "开发身份切换接口",
                    "生产 SSO 模式已启用，禁止调用开发态身份切换接口",
                    Map.of("sso_enabled", true)
            ));
            throw new ForbiddenException("生产 SSO 模式已启用，禁止切换测试身份。");
        }
        String username = (req != null && req.username() != null) ? req.username().trim() : "";
        if (username.isEmpty()) {
            throw new DomainException("请指定要切换的账号 username。");
        }
        PlatformMemberPort.MemberPrincipalSnapshot member = platformMemberPort.findByUsernameOrEmail(username)
                .filter(PlatformMemberPort.MemberPrincipalSnapshot::enabled)
                .orElseThrow(() -> new ResourceNotFoundException("未找到可用的测试账号: " + username));

        AuthenticatedPrincipal raw = new AuthenticatedPrincipal(
                member.id(),
                member.username(),
                member.displayName(),
                member.email(),
                member.department(),
                Set.of(member.role()),
                "LOCAL_DEV"
        );
        AuthenticatedPrincipal principal = ssoAuthFilter.enrichPrincipal(raw);
        if (principal == null) {
            throw new ForbiddenException("该测试账号当前处于停用状态，无法切换。");
        }
        platformMemberPort.touchLastLogin(principal.username());

        String token = sessionTokenService.issueSessionToken(principal);
        ResponseCookie cookie = ResponseCookie.from(SsoSessionTokenService.SESSION_COOKIE_NAME, token)
                .httpOnly(true)
                .path("/")
                .maxAge(Duration.ofHours(12))
                .sameSite("Lax")
                .build();
        response.addHeader(HttpHeaders.SET_COOKIE, cookie.toString());

        auditLogPort.record(AuditLogPort.AuditRecordCommand.withActor(
                principal.actorLabel(),
                principal.roles().iterator().next().name(),
                "DEV_IDENTITY_SWITCH",
                "切换本地测试身份",
                AuditModule.AUTH,
                "PLATFORM_MEMBER",
                principal.userId(),
                principal.actorLabel(),
                AuditResult.SUCCESS,
                "切换当前会话身份为「" + principal.actorLabel() + "」（角色：" + principal.roles().iterator().next().name() + "）",
                null,
                Map.of("username", principal.username(), "role", principal.roles().iterator().next().name())
        ));

        Map<String, Object> resp = buildAuthMePayload(principal);
        resp.put("token", token);
        return resp;
    }

    @PostMapping("/logout")
    public Map<String, Object> logout(HttpServletResponse response) {
        String actor = UserContextHolder.currentActorOrDefault("anonymous");
        String role = UserContextHolder.currentRoleLabel("VIEWER");
        auditLogPort.record(AuditLogPort.AuditRecordCommand.withActor(
                actor,
                role,
                "SSO_LOGOUT",
                "退出登录",
                AuditModule.AUTH,
                "SSO_SESSION",
                actor,
                actor,
                AuditResult.SUCCESS,
                "用户主动注销当前平台会话",
                null,
                null
        ));

        ResponseCookie expired = ResponseCookie.from(SsoSessionTokenService.SESSION_COOKIE_NAME, "")
                .httpOnly(true)
                .path("/")
                .maxAge(0)
                .sameSite("Lax")
                .build();
        response.addHeader(HttpHeaders.SET_COOKIE, expired.toString());

        Map<String, Object> resp = new LinkedHashMap<>();
        resp.put("ok", true);
        resp.put("logged_out", true);
        resp.put("sso_logout_url", ssoProviderPort.buildLogoutUrl(ssoProperties.getFrontendSuccessUrl()).orElse(null));
        return resp;
    }

    private Map<String, Object> buildAuthMePayload(AuthenticatedPrincipal principal) {
        List<RepoAssetQueryPort.RepoAssetSnapshot> repos = repoAssetQueryPort.findAll();
        List<PlatformMemberPort.MemberPrincipalSnapshot> members = platformMemberPort.listAllMembers();

        Map<String, Object> userMap = null;
        String empNo = "";
        if (principal != null) {
            PlatformMemberPort.MemberPrincipalSnapshot matchedMember = members.stream()
                    .filter(m -> m.username().equalsIgnoreCase(principal.username()))
                    .findFirst()
                    .orElse(null);
            empNo = matchedMember != null && matchedMember.empNo() != null ? matchedMember.empNo() : "";
            GovernanceRole primaryRole = primaryRoleOf(principal);

            userMap = new LinkedHashMap<>();
            userMap.put("user_id", principal.userId());
            userMap.put("username", principal.username());
            userMap.put("display_name", principal.displayName());
            userMap.put("email", principal.email());
            userMap.put("department", principal.department());
            userMap.put("emp_no", empNo);
            userMap.put("role", primaryRole.name());
            userMap.put("roles", List.of(primaryRole.name()));
            userMap.put("auth_source", principal.authSource());
        }

        Map<String, Object> perms = computeEffectivePermissions(principal, empNo, repos);

        Map<String, Object> resp = new LinkedHashMap<>();
        resp.put("sso_enabled", ssoProperties.isEnabled());
        resp.put("sso_provider", ssoProperties.getProviderType().name());
        resp.put("sso_login_url", "/api/auth/sso/login");
        resp.put("authenticated", principal != null);
        resp.put("user", userMap);
        resp.put("permissions", perms);

        if (!ssoProperties.isEnabled()) {
            List<Map<String, Object>> switchable = new ArrayList<>();
            for (PlatformMemberPort.MemberPrincipalSnapshot m : members) {
                if (!m.enabled()) continue;
                int ownedCount = (int) repos.stream()
                        .filter(rb -> OwnerIdentityMatcher.matchesOwnerIdentity(
                                m.username(), m.displayName(), m.email(), m.empNo(), rb.devOwner())
                                || OwnerIdentityMatcher.matchesOwnerIdentity(
                                m.username(), m.displayName(), m.email(), m.empNo(), rb.securityOwner()))
                        .count();
                GovernanceRole effectiveRole = m.role() == GovernanceRole.DEVELOPER ? GovernanceRole.VIEWER : m.role();
                String desc = switch (effectiveRole) {
                    case ADMIN -> "全局管理员（资产/权限/算力/扫描/审计全部权限）";
                    case SECURITY_ENGINEER -> "安全研判工程师（全仓扫描、研判、Skills 策略）";
                    case AUDITOR -> "安全审计员（全站只读 + 操作日志审计）";
                    default -> ownedCount > 0
                            ? "仓库责任人（仅对名下 " + ownedCount + " 个分支具备执行/研判权，其余只读）"
                            : "普通研发访客（全站只读查看，无扫描执行与修改权）";
                };
                Map<String, Object> item = new LinkedHashMap<>();
                item.put("username", m.username());
                item.put("display_name", m.displayName());
                item.put("department", m.department());
                item.put("role", effectiveRole.name());
                item.put("owned_repo_count", ownedCount);
                item.put("description", desc);
                switchable.add(item);
            }
            resp.put("dev_switchable_users", switchable);
        }
        return resp;
    }

    private Map<String, Object> computeEffectivePermissions(
            AuthenticatedPrincipal principal,
            String empNo,
            List<RepoAssetQueryPort.RepoAssetSnapshot> repos
    ) {
        Map<String, Object> perms = new LinkedHashMap<>();
        if (principal == null) {
            perms.put("can_manage_system", false);
            perms.put("can_manage_assets", false);
            perms.put("can_manage_skills", false);
            perms.put("can_view_audit_logs", false);
            perms.put("can_execute_any_scan", false);
            perms.put("executable_repo_ids", List.of());
            perms.put("owned_repo_ids", List.of());
            perms.put("owned_repo_count", 0);
            perms.put("is_read_only_viewer", true);
            return perms;
        }

        List<String> ownedRepoIds = repos.stream()
                .filter(rb -> OwnerIdentityMatcher.matchesOwnerIdentity(
                        principal.username(), principal.displayName(), principal.email(), empNo, rb.devOwner())
                        || OwnerIdentityMatcher.matchesOwnerIdentity(
                        principal.username(), principal.displayName(), principal.email(), empNo, rb.securityOwner()))
                .map(RepoAssetQueryPort.RepoAssetSnapshot::id)
                .toList();

        GovernanceRole role = primaryRoleOf(principal);
        boolean isAdmin = role == GovernanceRole.ADMIN;
        boolean isSecEng = role == GovernanceRole.SECURITY_ENGINEER;
        boolean isAuditor = role == GovernanceRole.AUDITOR;

        boolean canManageSystem = isAdmin;
        boolean canManageAssets = isAdmin;
        boolean canManageSkills = isAdmin || isSecEng;
        boolean canViewAuditLogs = isAdmin || isAuditor;
        boolean canExecuteAny = isAdmin || isSecEng;
        List<String> executableRepoIds = canExecuteAny
                ? repos.stream().map(RepoAssetQueryPort.RepoAssetSnapshot::id).toList()
                : ownedRepoIds;

        perms.put("can_manage_system", canManageSystem);
        perms.put("can_manage_assets", canManageAssets);
        perms.put("can_manage_skills", canManageSkills);
        perms.put("can_view_audit_logs", canViewAuditLogs);
        perms.put("can_execute_any_scan", canExecuteAny);
        perms.put("executable_repo_ids", executableRepoIds);
        perms.put("owned_repo_ids", ownedRepoIds);
        perms.put("owned_repo_count", ownedRepoIds.size());
        perms.put("is_read_only_viewer", !canManageSystem && !canManageAssets && !canManageSkills && executableRepoIds.isEmpty());
        return perms;
    }

    private GovernanceRole primaryRoleOf(AuthenticatedPrincipal p) {
        if (p == null || p.roles() == null || p.roles().isEmpty()) {
            return GovernanceRole.VIEWER;
        }
        if (p.roles().contains(GovernanceRole.ADMIN)) return GovernanceRole.ADMIN;
        if (p.roles().contains(GovernanceRole.SECURITY_ENGINEER)) return GovernanceRole.SECURITY_ENGINEER;
        if (p.roles().contains(GovernanceRole.AUDITOR)) return GovernanceRole.AUDITOR;
        return GovernanceRole.VIEWER;
    }
}
