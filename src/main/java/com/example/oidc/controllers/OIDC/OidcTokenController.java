package com.example.oidc.controllers.OIDC;

import org.springframework.core.io.FileSystemResource;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RestController;
import com.example.oidc.storage.UserInfo;
import com.example.oidc.storage.OidcClient;
import com.example.oidc.storage.OidcClientRegistry;
import com.example.oidc.storage.IOidcSessionStore;
import com.example.oidc.storage.AuthorizationGrant;
import com.example.oidc.dto.PkceData;
import com.example.oidc.util.PkceValidator;
import org.springframework.beans.factory.annotation.Autowired;
import jakarta.servlet.http.HttpServletResponse;
import java.util.HashMap;
import java.util.Map;
import org.springframework.beans.factory.annotation.Value;
import com.nimbusds.jose.*;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.jwt.JWTClaimsSet;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.MessageDigest;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.Base64;

@RestController
public class OidcTokenController {
    private final IOidcSessionStore oidcSessionStore;
    private final OidcClientRegistry clientRegistry;
    private PrivateKey jwtPrivateKey;
    @Value("${server.ssl.key-store}")
    private String keystorePath;
    @Value("${server.ssl.key-store-password}")
    private String keystorePassword;
    @Value("${oidc.issuer:https://localhost:8443}")
    private String issuer;

    @Autowired
    public OidcTokenController(IOidcSessionStore oidcSessionStore, OidcClientRegistry clientRegistry) {
        this.oidcSessionStore = oidcSessionStore;
        this.clientRegistry = clientRegistry;
    }

    @jakarta.annotation.PostConstruct
    public void loadPrivateKey() throws Exception {
        KeyStore ks = KeyStore.getInstance("PKCS12");

        // Remove "file:" prefix if present
        String path = keystorePath.startsWith("file:") ? keystorePath.substring(5) : keystorePath;

        try (java.io.InputStream is = new FileSystemResource(path).getInputStream()) {
            ks.load(is, keystorePassword.toCharArray());
        }
        jwtPrivateKey = (PrivateKey) ks.getKey("springboot", keystorePassword.toCharArray());
    }

    @PostMapping("/token")
    public Map<String, Object> token(
            @RequestParam(value = "grant_type", required = false) String grantType,
            @RequestParam(value = "code", required = false) String code,
            @RequestParam(value = "redirect_uri", required = false) String redirectUri,
            @RequestParam(value = "code_verifier", required = false) String codeVerifier,
            @RequestParam(value = "client_id", required = false) String requestedClientId,
            @RequestHeader(value = "Authorization", required = false) String authorization,
            HttpServletResponse servletResponse) {
        servletResponse.setHeader("Cache-Control", "no-store");
        servletResponse.setHeader("Pragma", "no-cache");
        Map<String, Object> response = new HashMap<>();
        OidcClient client = authenticateClient(authorization);
        if (client == null || (requestedClientId != null && !requestedClientId.equals(client.getClientId()))) {
            servletResponse.setHeader("WWW-Authenticate", "Basic realm=\"token\"");
            return error(servletResponse, 401, "invalid_client");
        }
        if (grantType == null || grantType.isEmpty() || code == null || code.isEmpty()
                || redirectUri == null || redirectUri.isEmpty()) {
            return error(servletResponse, 400, "invalid_request");
        }
        if (!"authorization_code".equals(grantType)) {
            return error(servletResponse, 400, "unsupported_grant_type");
        }
        String clientId = client.getClientId();
        AuthorizationGrant grant;
        try {
            // Validate before consuming so invalid requests cannot burn another client's code.
            grant = oidcSessionStore.getAuthorizationGrant(code);
            if (!validGrant(grant, client, redirectUri, codeVerifier)) {
                return error(servletResponse, 400, "invalid_grant");
            }
            // Redis GETDEL makes concurrent exchanges single-use across all provider instances.
            grant = oidcSessionStore.consumeAuthorizationGrant(code);
            if (!validGrant(grant, client, redirectUri, codeVerifier)) {
                return error(servletResponse, 400, "invalid_grant");
            }
        } catch (RuntimeException e) {
            return error(servletResponse, 500, "server_error");
        }
        UserInfo user = grant.user();
        String scope = grant.scope();
        // Generate a proper JWT for access_token
        String accessToken = null;
        try {
            JWTClaimsSet accessTokenClaims = new JWTClaimsSet.Builder()
                    .issuer(issuer)
                    .subject(user.getSub())
                    .audience(clientId)
                    .claim("scope", scope)
                    .expirationTime(new java.util.Date(System.currentTimeMillis() + 3600 * 1000))
                    .issueTime(new java.util.Date())
                    .build();
            JWSHeader accessTokenHeader = new JWSHeader.Builder(JWSAlgorithm.RS256)
                    .keyID("springboot")
                    .build();
            SignedJWT accessSignedJWT = new SignedJWT(accessTokenHeader, accessTokenClaims);
            accessSignedJWT.sign(new RSASSASigner(jwtPrivateKey));
            accessToken = accessSignedJWT.serialize();

            // Generate a real JWT for id_token
            JWTClaimsSet.Builder claimsBuilder = new JWTClaimsSet.Builder()
                    .issuer(issuer)
                    .subject(user.getSub())
                    .audience(clientId)
                    .claim("name", user.getGivenName())
                    .claim("surname", user.getSurname())
                    .claim("country", user.getCountry())
                    .claim("phone_number", user.getPhoneNumber())
                    .expirationTime(new java.util.Date(System.currentTimeMillis() + 3600 * 1000))
                    .issueTime(new java.util.Date());

            if (user.getNonce() != null && !user.getNonce().isEmpty()) {
                claimsBuilder.claim("nonce", user.getNonce());
            }

            JWTClaimsSet claims = claimsBuilder.build();
            JWSHeader header = new JWSHeader.Builder(JWSAlgorithm.RS256)
                    .keyID("springboot")
                    .build();
            SignedJWT signedJWT = new SignedJWT(header, claims);
            signedJWT.sign(new RSASSASigner(jwtPrivateKey));
            String idToken = signedJWT.serialize();
            oidcSessionStore.storeToken(accessToken, user);
            response.put("access_token", accessToken);
            response.put("token_type", "Bearer");
            response.put("expires_in", 3600);
            response.put("scope", scope);
            response.put("id_token", idToken);
            servletResponse.addHeader("Set-Cookie", "id_token=" + idToken + "; Path=/; HttpOnly; Secure");
        } catch (Exception e) {
            return error(servletResponse, 500, "server_error");
        }
        return response;
    }

    private boolean validGrant(AuthorizationGrant grant, OidcClient client, String redirectUri, String verifier) {
        if (grant == null || grant.user() == null || grant.scope() == null
                || !client.getClientId().equals(grant.clientId())
                || !redirectUri.equals(grant.redirectUri()) || !client.isValidRedirectUri(redirectUri)) {
            return false;
        }
        PkceData pkce = grant.pkceData();
        return pkce == null || PkceValidator.validate(verifier, pkce.getCodeChallenge(), pkce.getCodeChallengeMethod());
    }

    private OidcClient authenticateClient(String authorization) {
        if (authorization == null || !authorization.regionMatches(true, 0, "Basic ", 0, 6)) {
            return null;
        }
        try {
            String credentials = new String(Base64.getDecoder().decode(authorization.substring(6)), StandardCharsets.UTF_8);
            int separator = credentials.indexOf(':');
            if (separator < 0) {
                return null;
            }
            String clientId = URLDecoder.decode(credentials.substring(0, separator), StandardCharsets.UTF_8);
            String secret = URLDecoder.decode(credentials.substring(separator + 1), StandardCharsets.UTF_8);
            OidcClient client = clientRegistry.getClient(clientId);
            if (client == null || client.getClientSecret() == null || client.getClientSecret().isEmpty()) {
                return null;
            }
            return MessageDigest.isEqual(client.getClientSecret().getBytes(StandardCharsets.UTF_8),
                    secret.getBytes(StandardCharsets.UTF_8)) ? client : null;
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    private Map<String, Object> error(HttpServletResponse response, int status, String error) {
        response.setStatus(status);
        return Map.of("error", error);
    }
}
