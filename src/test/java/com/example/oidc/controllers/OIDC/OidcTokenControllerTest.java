package com.example.oidc.controllers.OIDC;

import com.example.oidc.dto.PkceData;
import com.example.oidc.storage.*;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.nimbusds.jwt.SignedJWT;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.test.util.ReflectionTestUtils;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.time.LocalDate;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.stream.IntStream;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

class OidcTokenControllerTest {
    private static final String CALLBACK = "https://client.test/cb?tenant=x";
    private static final String VERIFIER = "a".repeat(43);
    private static KeyPair keyPair;
    private OidcTokenController controller;
    private OidcSessionStore store;
    private IRedisClient redis;
    private OidcClientRegistry registry;
    private Map<String, String> values;
    private final ObjectMapper mapper = new ObjectMapper();

    @BeforeAll
    static void signingKey() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        keyPair = generator.generateKeyPair();
    }

    @BeforeEach
    void setUp() {
        values = new ConcurrentHashMap<>();
        redis = mock(IRedisClient.class);
        doAnswer(call -> {
            values.put(call.getArgument(0), mapper.writeValueAsString(call.getArgument(1)));
            return null;
        }).when(redis).setObject(anyString(), any(), anyLong(), any(TimeUnit.class));
        when(redis.getObject(anyString(), eq(AuthorizationGrant.class))).thenAnswer(call -> {
            String json = values.get(call.getArgument(0));
            return json == null ? null : mapper.readValue(json, AuthorizationGrant.class);
        });
        when(redis.getAndDelete(anyString())).thenAnswer(call -> values.remove(call.getArgument(0)));
        store = new OidcSessionStore(redis);
        registry = mock(OidcClientRegistry.class);
        when(registry.getClient("client-a")).thenReturn(
                new OidcClient("client-a", "secret-a", List.of(CALLBACK, "https://client.test/other"), "openid profile"));
        when(registry.getClient("client-b")).thenReturn(
                new OidcClient("client-b", "secret-b", List.of("https://other.test/cb"), "openid"));
        controller = new OidcTokenController(store, registry);
        ReflectionTestUtils.setField(controller, "jwtPrivateKey", keyPair.getPrivate());
        ReflectionTestUtils.setField(controller, "issuer", "https://issuer.test");
        storeGrant("code", null);
    }

    private void storeGrant(String code, PkceData pkce) {
        UserInfo user = new UserInfo("subject", "Given", "Surname", "EE", LocalDate.of(2000, 1, 1), null, "bound-nonce");
        store.storeAuthorizationGrant(code, new AuthorizationGrant(user, "client-a", CALLBACK, "openid", pkce));
    }

    private static String basic(String client, String secret) {
        String encoded = URLEncoder.encode(client, StandardCharsets.UTF_8) + ":"
                + URLEncoder.encode(secret, StandardCharsets.UTF_8);
        return "Basic " + Base64.getEncoder().encodeToString(encoded.getBytes(StandardCharsets.UTF_8));
    }

    private Map<String, Object> exchange(String client, String secret, String redirect, String verifier,
            MockHttpServletResponse response) {
        return controller.token("authorization_code", "code", redirect, verifier, null, basic(client, secret), response);
    }

    @Test
    void validExchangeBindsClaimsAndConsumesCode() throws Exception {
        MockHttpServletResponse response = new MockHttpServletResponse();
        Map<String, Object> result = exchange("client-a", "secret-a", CALLBACK, null, response);
        assertEquals(200, response.getStatus());
        assertEquals("no-store", response.getHeader("Cache-Control"));
        assertEquals("no-cache", response.getHeader("Pragma"));
        var id = SignedJWT.parse((String) result.get("id_token")).getJWTClaimsSet();
        assertEquals(List.of("client-a"), id.getAudience());
        assertEquals("bound-nonce", id.getStringClaim("nonce"));
        assertEquals("subject", id.getSubject());
        assertEquals("openid", SignedJWT.parse((String) result.get("access_token")).getJWTClaimsSet().getStringClaim("scope"));
        assertEquals("openid", result.get("scope"));
        verify(redis).setObject(startsWith("oidc:token:"), any(UserInfo.class), eq(3600L), eq(TimeUnit.SECONDS));
        assertEquals("invalid_grant", exchange("client-a", "secret-a", CALLBACK, null, new MockHttpServletResponse()).get("error"));
    }

    @Test
    void wrongOrMissingCredentialsCannotConsumeCode() {
        MockHttpServletResponse response = new MockHttpServletResponse();
        assertEquals("invalid_client", exchange("client-a", "wrong", CALLBACK, null, response).get("error"));
        assertEquals(401, response.getStatus());
        assertNotNull(response.getHeader("WWW-Authenticate"));
        assertEquals("invalid_client", controller.token("authorization_code", "code", CALLBACK, null, null, null, response).get("error"));
        verify(redis, never()).getAndDelete(anyString());
    }

    @Test
    void otherClientAndAlternateRegisteredRedirectAreRejectedWithoutConsumption() {
        assertEquals("invalid_grant", exchange("client-b", "secret-b", "https://other.test/cb", null,
                new MockHttpServletResponse()).get("error"));
        assertEquals("invalid_grant", exchange("client-a", "secret-a", "https://client.test/other", null,
                new MockHttpServletResponse()).get("error"));
        verify(redis, never()).getAndDelete(anyString());
    }

    @Test
    void pkceMissingOrWrongVerifierCannotBypassProtection() {
        storeGrant("code", new PkceData(VERIFIER, "plain"));
        for (String verifier : new String[] { null, "b".repeat(43), "short" }) {
            assertEquals("invalid_grant", exchange("client-a", "secret-a", CALLBACK, verifier,
                    new MockHttpServletResponse()).get("error"));
        }
        assertNotNull(exchange("client-a", "secret-a", CALLBACK, VERIFIER, new MockHttpServletResponse()).get("access_token"));
    }

    @Test
    void concurrentRequestsProduceExactlyOneSuccess() throws Exception {
        try (var executor = Executors.newFixedThreadPool(8)) {
            var requests = IntStream.range(0, 16).<java.util.concurrent.Callable<Boolean>>mapToObj(index ->
                    () -> exchange("client-a", "secret-a", CALLBACK, null, new MockHttpServletResponse()).containsKey("access_token")).toList();
            int successes = 0;
            for (var result : executor.invokeAll(requests)) {
                if (result.get()) successes++;
            }
            assertEquals(1, successes);
        }
    }

    @Test
    void acceptsRfc7636S256Example() {
        storeGrant("code", new PkceData("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", "S256"));
        assertNotNull(exchange("client-a", "secret-a", CALLBACK,
                "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk", new MockHttpServletResponse()).get("id_token"));
    }

    @Test
    void missingAndUnsupportedGrantTypeAreRejected() {
        var response = new MockHttpServletResponse();
        assertEquals("invalid_request", controller.token(null, "code", CALLBACK, null, null,
                basic("client-a", "secret-a"), response).get("error"));
        assertEquals(400, response.getStatus());
        assertEquals("unsupported_grant_type", controller.token("refresh_token", "code", CALLBACK, null, null,
                basic("client-a", "secret-a"), response).get("error"));
        assertEquals("invalid_request", controller.token("authorization_code", "code", null, null, null,
                basic("client-a", "secret-a"), response).get("error"));
        verify(redis, never()).getAndDelete(anyString());
    }

    @Test
    void legacyAndExpiredCodesFailClosed() throws Exception {
        values.remove("oidc:grant:code");
        values.put("oidc:code:code", mapper.writeValueAsString(new UserInfo()));
        assertEquals("invalid_grant", exchange("client-a", "secret-a", CALLBACK, null,
                new MockHttpServletResponse()).get("error"));
    }

    @Test
    void malformedBasicAndMismatchingClientIdAreRejected() {
        for (String authorization : List.of("Basic ###", "Basic " + Base64.getEncoder().encodeToString("bad".getBytes()), "Bearer token")) {
            assertEquals("invalid_client", controller.token("authorization_code", "code", CALLBACK, null, null,
                    authorization, new MockHttpServletResponse()).get("error"));
        }
        assertEquals("invalid_client", controller.token("authorization_code", "code", CALLBACK, null, "client-b",
                basic("client-a", "secret-a"), new MockHttpServletResponse()).get("error"));
        verify(redis, never()).getAndDelete(anyString());
    }

    @Test
    void credentialsUseOAuthFormEncoding() {
        when(registry.getClient("client-a")).thenReturn(
                new OidcClient("client-a", "plus+colon:percent%space ", List.of(CALLBACK), "openid"));
        assertNotNull(exchange("client-a", "plus+colon:percent%space ", CALLBACK, null,
                new MockHttpServletResponse()).get("access_token"));
    }

    @Test
    void storageFailureDoesNotReturnTokensOrInternalErrorDetails() {
        when(redis.getAndDelete(anyString())).thenThrow(new IllegalStateException("private error details"));
        var response = new MockHttpServletResponse();
        assertEquals(Map.of("error", "server_error"), exchange("client-a", "secret-a", CALLBACK, null, response));
        assertEquals(500, response.getStatus());
    }

    @Test
    void tokenEndpointCannotElevateScopeSuppliedInRequest() throws Exception {
        var mvc = org.springframework.test.web.servlet.setup.MockMvcBuilders.standaloneSetup(controller).build();
        var response = mvc.perform(org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post("/token")
                .header("Authorization", basic("client-a", "secret-a"))
                .param("grant_type", "authorization_code")
                .param("code", "code")
                .param("redirect_uri", CALLBACK)
                .param("scope", "openid admin"))
                .andReturn().getResponse();
        assertEquals(200, response.getStatus());
        var json = mapper.readTree(response.getContentAsString());
        assertEquals("openid", json.get("scope").asText());
        assertEquals("openid", SignedJWT.parse(json.get("access_token").asText()).getJWTClaimsSet().getStringClaim("scope"));
    }
}
