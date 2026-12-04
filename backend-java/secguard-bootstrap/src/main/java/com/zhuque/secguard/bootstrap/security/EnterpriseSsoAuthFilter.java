package com.zhuque.secguard.bootstrap.security;

import com.zhuque.secguard.shared.port.PlatformMemberPort;
import com.zhuque.secguard.shared.security.AuthenticatedPrincipal;
import com.zhuque.secguard.shared.security.GovernanceRole;
import com.zhuque.secguard.shared.security.SsoProviderPort;
import com.zhuque.secguard.shared.security.UserContextHolder;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.*;

/**
 * Resolves Enterprise SSO identity (Bearer token, HttpOnly SSO cookie, or Trusted Gateway Headers),
 * enriches effective role from platform_members + SECGUARD_ADMIN_USERS allowlist,
 * and supports local dev identity switching when secguard.sso.enabled=false.
 */
@Component
@Order(10)
public class EnterpriseSsoAuthFilter extends OncePerRequestFilter {

    private final SsoProperties ssoProperties;
    private final SsoProviderPort ssoProviderPort;
    private final SsoSessionTokenService sessionTokenService;
    private final PlatformMemberPort platformMemberPort;

    public EnterpriseSsoAuthFilter(
            SsoProperties ssoProperties,
            SsoProviderPort ssoProviderPort,
            SsoSessionTokenService sessionTokenService,
            PlatformMemberPort platformMemberPort
    ) {
        this.ssoProperties = ssoProperties;
        this.ssoProviderPort = ssoProviderPort;
        this.sessionTokenService = sessionTokenService;
        this.platformMemberPort = platformMemberPort;
    }

    @Override
    protected void doFilterInternal(
            HttpServletRequest request,
            HttpServletResponse response,
            FilterChain filterChain
    ) throws ServletException, IOException {
        try {
            String uri = request.getRequestURI();
            if ("OPTIONS".equalsIgnoreCase(request.getMethod()) || (uri != null && uri.startsWith("/h2-console"))) {
                filterChain.doFilter(request, response);
                return;
            }

            UserContextHolder.setRequestMetadata(
                    resolveClientIp(request),
                    request.getMethod() + " " + uri
            );

            Optional<AuthenticatedPrincipal> principalOpt = resolvePrincipal(request);
            if (!ssoProperties.isEnabled()) {
                UserContextHolder.set(principalOpt.orElseGet(this::resolveDefaultDevPrincipal));
                filterChain.doFilter(request, response);
                return;
            }

            if ("/api/auth/me".equals(uri)) {
                principalOpt.ifPresent(UserContextHolder::set);
                filterChain.doFilter(request, response);
                return;
            }

            if (isPublicOrMachineEndpoint(uri)) {
                filterChain.doFilter(request, response);
                return;
            }

            if (principalOpt.isEmpty()) {
                response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
                response.setContentType("application/json;charset=UTF-8");
                response.getWriter().write("{\"error\":\"未登录或企业 SSO 会话已过期\",\"sso_enabled\":true}");
                return;
            }

            UserContextHolder.set(principalOpt.get());
            filterChain.doFilter(request, response);
        } finally {
            UserContextHolder.clear();
        }
    }

    public AuthenticatedPrincipal enrichPrincipal(AuthenticatedPrincipal raw) {
        Set<String> admins = parseAdminAllowlist();
        Optional<PlatformMemberPort.MemberPrincipalSnapshot> memberOpt =
                platformMemberPort.findByUsernameOrEmail(raw.username());
        if (memberOpt.isEmpty() && raw.email() != null && !raw.email().isBlank()) {
            memberOpt = platformMemberPort.findByUsernameOrEmail(raw.email());
        }

        if (memberOpt.isPresent()) {
            PlatformMemberPort.MemberPrincipalSnapshot m = memberOpt.get();
            if (!m.enabled()) {
                return null;
            }
            boolean isAllowlistAdmin = admins.contains(m.username().toLowerCase(Locale.ROOT))
                    || (m.email() != null && admins.contains(m.email().toLowerCase(Locale.ROOT)));
            GovernanceRole effectiveRole = isAllowlistAdmin ? GovernanceRole.ADMIN : normalizeRole(m.role());
            return new AuthenticatedPrincipal(
                    m.id(),
                    m.username(),
                    m.displayName(),
                    m.email(),
                    m.department(),
                    Set.of(effectiveRole),
                    raw.authSource()
            );
        }

        boolean isAllowlistAdmin = (raw.username() != null && admins.contains(raw.username().toLowerCase(Locale.ROOT)))
                || (raw.email() != null && admins.contains(raw.email().toLowerCase(Locale.ROOT)));
        GovernanceRole fallbackRole;
        if (isAllowlistAdmin) {
            fallbackRole = GovernanceRole.ADMIN;
        } else if (raw.roles() != null && !raw.roles().isEmpty()) {
            if (raw.roles().contains(GovernanceRole.ADMIN)) fallbackRole = GovernanceRole.ADMIN;
            else if (raw.roles().contains(GovernanceRole.SECURITY_ENGINEER)) fallbackRole = GovernanceRole.SECURITY_ENGINEER;
            else if (raw.roles().contains(GovernanceRole.AUDITOR)) fallbackRole = GovernanceRole.AUDITOR;
            else fallbackRole = GovernanceRole.VIEWER;
        } else {
            fallbackRole = GovernanceRole.VIEWER;
        }
        return new AuthenticatedPrincipal(
                raw.userId(),
                raw.username(),
                raw.displayName(),
                raw.email(),
                raw.department(),
                Set.of(fallbackRole),
                raw.authSource()
        );
    }

    private AuthenticatedPrincipal resolveDefaultDevPrincipal() {
        List<PlatformMemberPort.MemberPrincipalSnapshot> members = platformMemberPort.listAllMembers();
        PlatformMemberPort.MemberPrincipalSnapshot admin = members.stream()
                .filter(m -> m.enabled() && "secguard-admin".equalsIgnoreCase(m.username()))
                .findFirst()
                .orElseGet(() -> members.stream()
                        .filter(m -> m.enabled() && m.role() == GovernanceRole.ADMIN)
                        .findFirst()
                        .orElse(null));
        if (admin != null) {
            return new AuthenticatedPrincipal(
                    admin.id(),
                    admin.username(),
                    admin.displayName(),
                    admin.email(),
                    admin.department(),
                    Set.of(GovernanceRole.ADMIN),
                    "LOCAL_DEV"
            );
        }
        return AuthenticatedPrincipal.localDevAdmin();
    }

    private Optional<AuthenticatedPrincipal> resolvePrincipal(HttpServletRequest request) {
        String authHeader = request.getHeader("Authorization");
        if (authHeader != null && authHeader.startsWith("Bearer ")) {
            Optional<AuthenticatedPrincipal> fromBearer =
                    sessionTokenService.verifySessionToken(authHeader.substring(7));
            if (fromBearer.isPresent()) {
                return Optional.ofNullable(enrichPrincipal(fromBearer.get()));
            }
        }

        if (request.getCookies() != null) {
            for (Cookie c : request.getCookies()) {
                if (SsoSessionTokenService.SESSION_COOKIE_NAME.equals(c.getName())) {
                    Optional<AuthenticatedPrincipal> fromCookie =
                            sessionTokenService.verifySessionToken(c.getValue());
                    if (fromCookie.isPresent()) {
                        return Optional.ofNullable(enrichPrincipal(fromCookie.get()));
                    }
                }
            }
        }

        if (ssoProperties.isEnabled()) {
            Optional<AuthenticatedPrincipal> fromHeader =
                    ssoProviderPort.resolveFromTrustedHeaders(request::getHeader);
            if (fromHeader.isPresent()) {
                return Optional.ofNullable(enrichPrincipal(fromHeader.get()));
            }
        }
        return Optional.empty();
    }

    private Set<String> parseAdminAllowlist() {
        String raw = ssoProperties.getAdminUsers();
        if (raw == null || raw.isBlank()) {
            return Set.of("secguard-admin");
        }
        Set<String> set = new HashSet<>();
        for (String s : raw.split("[,;\\s]+")) {
            if (!s.isBlank()) {
                set.add(s.trim().toLowerCase(Locale.ROOT));
            }
        }
        return set;
    }

    private static GovernanceRole normalizeRole(GovernanceRole role) {
        if (role == null || role == GovernanceRole.DEVELOPER) {
            return GovernanceRole.VIEWER;
        }
        return role;
    }

    private String resolveClientIp(HttpServletRequest request) {
        String xff = request.getHeader("X-Forwarded-For");
        if (xff != null && !xff.isBlank()) {
            return xff.split(",")[0].trim();
        }
        String realIp = request.getHeader("X-Real-IP");
        if (realIp != null && !realIp.isBlank()) {
            return realIp.trim();
        }
        return request.getRemoteAddr();
    }

    private boolean isPublicOrMachineEndpoint(String uri) {
        if (uri == null) return false;
        return "/api/health".equals(uri)
                || uri.startsWith("/api/auth/sso/")
                || "/api/auth/logout".equals(uri)
                || "/api/scans/upload-sarif".equals(uri)
                || "/api/scan-tasks/claim".equals(uri)
                || (uri.startsWith("/api/scan-tasks/") && (uri.endsWith("/heartbeat") || uri.endsWith("/complete")));
    }
}
