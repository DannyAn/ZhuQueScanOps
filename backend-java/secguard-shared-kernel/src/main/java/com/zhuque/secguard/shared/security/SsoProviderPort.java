package com.zhuque.secguard.shared.security;

import java.util.Optional;
import java.util.function.Function;

/**
 * Anti-Corruption Layer (ACL) Port for Enterprise SSO integration.
 * Replace the default OIDC/Header bean with a custom @Component implementing this interface
 * to adapt any internal SSO gateway, CAS, SAML2, or OAuth2 provider.
 */
public interface SsoProviderPort {

    String providerName();

    String buildAuthorizeUrl(String state);

    AuthenticatedPrincipal exchangeCodeForPrincipal(String code);

    Optional<AuthenticatedPrincipal> resolveFromTrustedHeaders(Function<String, String> headerLookup);

    Optional<String> buildLogoutUrl(String postLogoutRedirectUri);
}
