package com.example.oidc.storage;

import java.net.URI;
import java.util.Objects;

/** Immutable relying-party request context fixed before end-user authentication. */
public record AuthorizationContext(String clientId, String redirectUri, String state, String nonce, String scope) {
    public static AuthorizationContext create(OidcClientRegistry registry, String clientId, String redirectUri,
            String state, String nonce, String scope) {
        try {
            OidcClient client = registry.isValidClient(clientId, redirectUri);
            if (client == null || redirectUri == null || URI.create(redirectUri).getFragment() != null
                    || scope == null || !java.util.Arrays.asList(scope.trim().split("\\s+")).contains("openid")) {
                throw new IllegalArgumentException("Invalid OIDC authorization context");
            }
            return new AuthorizationContext(clientId, redirectUri, state, nonce, client.authorizedScope(scope));
        } catch (IllegalArgumentException e) {
            throw new org.springframework.web.server.ResponseStatusException(
                    org.springframework.http.HttpStatus.BAD_REQUEST, "Invalid OIDC authorization context");
        }
    }

    public boolean matches(String clientId, String redirectUri, String state, String nonce, String scope) {
        return Objects.equals(this.clientId, clientId) && Objects.equals(this.redirectUri, redirectUri)
                && Objects.equals(this.state, state) && Objects.equals(this.nonce, nonce)
                && scope != null && Objects.equals(this.scope, String.join(" ", scope.trim().split("\\s+")));
    }
}
