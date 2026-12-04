package com.zhuque.secguard.bootstrap.security;

import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties(prefix = "secguard.sso")
public class SsoProperties {

    public enum ProviderType {
        OIDC,
        OAUTH2,
        TRUSTED_HEADER
    }

    private boolean enabled = false;
    private ProviderType providerType = ProviderType.OIDC;
    private String providerName = "企业统一身份认证 (SSO)";
    private String clientId = "";
    private String clientSecret = "";
    private String authorizeUrl = "";
    private String tokenUrl = "";
    private String userInfoUrl = "";
    private String redirectUri = "http://localhost:8080/api/auth/sso/callback";
    private String logoutUrl = "";
    private String frontendSuccessUrl = "http://localhost:3000/";
    private String scope = "openid profile email";
    private String headerUserKey = "X-SSO-User";
    private String headerNameKey = "X-SSO-Name";
    private String headerEmailKey = "X-SSO-Email";
    private String headerRolesKey = "X-SSO-Roles";
    private String gatewaySharedSecret = "";
    private String adminUsers = "secguard-admin";

    public boolean isEnabled() { return enabled; }
    public void setEnabled(boolean enabled) { this.enabled = enabled; }
    public ProviderType getProviderType() { return providerType; }
    public void setProviderType(ProviderType providerType) { this.providerType = providerType; }
    public String getProviderName() { return providerName; }
    public void setProviderName(String providerName) { this.providerName = providerName; }
    public String getClientId() { return clientId; }
    public void setClientId(String clientId) { this.clientId = clientId; }
    public String getClientSecret() { return clientSecret; }
    public void setClientSecret(String clientSecret) { this.clientSecret = clientSecret; }
    public String getAuthorizeUrl() { return authorizeUrl; }
    public void setAuthorizeUrl(String authorizeUrl) { this.authorizeUrl = authorizeUrl; }
    public String getTokenUrl() { return tokenUrl; }
    public void setTokenUrl(String tokenUrl) { this.tokenUrl = tokenUrl; }
    public String getUserInfoUrl() { return userInfoUrl; }
    public void setUserInfoUrl(String userInfoUrl) { this.userInfoUrl = userInfoUrl; }
    public String getRedirectUri() { return redirectUri; }
    public void setRedirectUri(String redirectUri) { this.redirectUri = redirectUri; }
    public String getLogoutUrl() { return logoutUrl; }
    public void setLogoutUrl(String logoutUrl) { this.logoutUrl = logoutUrl; }
    public String getFrontendSuccessUrl() { return frontendSuccessUrl; }
    public void setFrontendSuccessUrl(String frontendSuccessUrl) { this.frontendSuccessUrl = frontendSuccessUrl; }
    public String getScope() { return scope; }
    public void setScope(String scope) { this.scope = scope; }
    public String getHeaderUserKey() { return headerUserKey; }
    public void setHeaderUserKey(String headerUserKey) { this.headerUserKey = headerUserKey; }
    public String getHeaderNameKey() { return headerNameKey; }
    public void setHeaderNameKey(String headerNameKey) { this.headerNameKey = headerNameKey; }
    public String getHeaderEmailKey() { return headerEmailKey; }
    public void setHeaderEmailKey(String headerEmailKey) { this.headerEmailKey = headerEmailKey; }
    public String getHeaderRolesKey() { return headerRolesKey; }
    public void setHeaderRolesKey(String headerRolesKey) { this.headerRolesKey = headerRolesKey; }
    public String getGatewaySharedSecret() { return gatewaySharedSecret; }
    public void setGatewaySharedSecret(String gatewaySharedSecret) { this.gatewaySharedSecret = gatewaySharedSecret; }
    public String getAdminUsers() { return adminUsers; }
    public void setAdminUsers(String adminUsers) { this.adminUsers = adminUsers; }
}
