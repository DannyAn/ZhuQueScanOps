package com.zhuque.secguard.bootstrap.security;

import com.fasterxml.jackson.databind.JsonNode;
import com.zhuque.secguard.shared.domain.DomainException;
import com.zhuque.secguard.shared.security.AuthenticatedPrincipal;
import com.zhuque.secguard.shared.security.GovernanceRole;
import com.zhuque.secguard.shared.security.SsoProviderPort;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.util.MultiValueMap;
import org.springframework.web.client.RestClient;
import org.springframework.web.util.UriComponentsBuilder;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.*;
import java.util.function.Function;

/**
 * Default Enterprise SSO Adapter supporting standard OIDC/OAuth2 Authorization Code Flow
 * and API-Gateway Trusted Headers. Override by registering your own SsoProviderPort bean.
 */
@Component
@ConditionalOnMissingBean(SsoProviderPort.class)
public class DefaultOidcSsoAdapter implements SsoProviderPort {

    private final SsoProperties props;
    private final RestClient restClient;

    public DefaultOidcSsoAdapter(SsoProperties props) {
        this.props = props;
        this.restClient = RestClient.create();
    }

    @Override
    public String providerName() {
        return props.getProviderName();
    }

    @Override
    public String buildAuthorizeUrl(String state) {
        if (props.getAuthorizeUrl() == null || props.getAuthorizeUrl().isBlank()) {
            throw new DomainException("尚未配置企业 SSO authorize_url，请检查 secguard.sso.* 配置。");
        }
        return UriComponentsBuilder.fromHttpUrl(props.getAuthorizeUrl())
                .queryParam("response_type", "code")
                .queryParam("client_id", props.getClientId())
                .queryParam("redirect_uri", props.getRedirectUri())
                .queryParam("scope", props.getScope())
                .queryParam("state", state)
                .build()
                .encode()
                .toUriString();
    }

    @Override
    public AuthenticatedPrincipal exchangeCodeForPrincipal(String code) {
        if (code == null || code.isBlank()) {
            throw new DomainException("SSO 回调缺少授权码 code。");
        }
        if (props.getTokenUrl().isBlank() || props.getUserInfoUrl().isBlank()) {
            throw new DomainException("尚未配置企业 SSO token_url 或 user_info_url。");
        }

        MultiValueMap<String, String> form = new LinkedMultiValueMap<>();
        form.add("grant_type", "authorization_code");
        form.add("code", code);
        form.add("redirect_uri", props.getRedirectUri());
        form.add("client_id", props.getClientId());
        form.add("client_secret", props.getClientSecret());

        JsonNode tokenResp = restClient.post()
                .uri(props.getTokenUrl())
                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                .body(form)
                .retrieve()
                .body(JsonNode.class);

        String accessToken = tokenResp != null ? tokenResp.path("access_token").asText("") : "";
        if (accessToken.isBlank()) {
            throw new DomainException("企业 SSO 未返回有效的 access_token。");
        }

        JsonNode userInfo = restClient.get()
                .uri(props.getUserInfoUrl())
                .header("Authorization", "Bearer " + accessToken)
                .retrieve()
                .body(JsonNode.class);

        if (userInfo == null) {
            throw new DomainException("无法从企业 SSO userinfo 接口读取用户信息。");
        }

        String userId = firstNonBlank(userInfo, "sub", "user_id", "uid", "id");
        String username = firstNonBlank(userInfo, "preferred_username", "username", "account", "sub");
        String displayName = firstNonBlank(userInfo, "name", "display_name", "nickname", username);
        String email = firstNonBlank(userInfo, "email", "mail");
        String dept = firstNonBlank(userInfo, "department", "dept", "org");
        Set<GovernanceRole> roles = parseRolesFromJson(userInfo.get("roles"));

        return new AuthenticatedPrincipal(
                userId.isBlank() ? username : userId,
                username,
                displayName.isBlank() ? username : displayName,
                email,
                dept,
                roles,
                props.getProviderType().name()
        );
    }

    @Override
    public Optional<AuthenticatedPrincipal> resolveFromTrustedHeaders(Function<String, String> headerLookup) {
        if (props.getProviderType() != SsoProperties.ProviderType.TRUSTED_HEADER) {
            return Optional.empty();
        }
        if (props.getGatewaySharedSecret() != null && !props.getGatewaySharedSecret().isBlank()) {
            String suppliedSecret = headerLookup.apply("X-SSO-Gateway-Secret");
            if (suppliedSecret == null || !MessageDigest.isEqual(
                    props.getGatewaySharedSecret().getBytes(StandardCharsets.UTF_8),
                    suppliedSecret.getBytes(StandardCharsets.UTF_8))) {
                return Optional.empty();
            }
        }
        String username = headerLookup.apply(props.getHeaderUserKey());
        if (username == null || username.isBlank()) {
            return Optional.empty();
        }
        String displayName = headerLookup.apply(props.getHeaderNameKey());
        String email = headerLookup.apply(props.getHeaderEmailKey());
        String rolesRaw = headerLookup.apply(props.getHeaderRolesKey());

        return Optional.of(new AuthenticatedPrincipal(
                username.trim(),
                username.trim(),
                (displayName == null || displayName.isBlank()) ? username.trim() : displayName.trim(),
                email == null ? "" : email.trim(),
                "",
                parseRolesFromCsv(rolesRaw),
                "TRUSTED_HEADER"
        ));
    }

    @Override
    public Optional<String> buildLogoutUrl(String postLogoutRedirectUri) {
        if (props.getLogoutUrl() == null || props.getLogoutUrl().isBlank()) {
            return Optional.empty();
        }
        UriComponentsBuilder builder = UriComponentsBuilder.fromHttpUrl(props.getLogoutUrl());
        if (postLogoutRedirectUri != null && !postLogoutRedirectUri.isBlank()) {
            builder.queryParam("post_logout_redirect_uri", postLogoutRedirectUri);
        }
        return Optional.of(builder.build().encode().toUriString());
    }

    private String firstNonBlank(JsonNode node, String... fields) {
        for (String f : fields) {
            JsonNode v = node.get(f);
            if (v != null && v.isTextual() && !v.asText().isBlank()) {
                return v.asText().trim();
            }
        }
        return "";
    }

    private Set<GovernanceRole> parseRolesFromJson(JsonNode rolesNode) {
        Set<GovernanceRole> roles = EnumSet.noneOf(GovernanceRole.class);
        if (rolesNode != null && rolesNode.isArray()) {
            for (JsonNode r : rolesNode) {
                try {
                    roles.add(GovernanceRole.valueOf(r.asText().trim().toUpperCase(Locale.ROOT)));
                } catch (IllegalArgumentException ignored) {
                }
            }
        }
        if (roles.isEmpty()) {
            roles.add(GovernanceRole.DEVELOPER);
        }
        return roles;
    }

    private Set<GovernanceRole> parseRolesFromCsv(String raw) {
        Set<GovernanceRole> roles = EnumSet.noneOf(GovernanceRole.class);
        if (raw != null && !raw.isBlank()) {
            for (String token : raw.split(",")) {
                try {
                    roles.add(GovernanceRole.valueOf(token.trim().toUpperCase(Locale.ROOT)));
                } catch (IllegalArgumentException ignored) {
                }
            }
        }
        if (roles.isEmpty()) {
            roles.add(GovernanceRole.DEVELOPER);
        }
        return roles;
    }
}
