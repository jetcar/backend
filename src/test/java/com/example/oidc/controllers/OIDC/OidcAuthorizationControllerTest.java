package com.example.oidc.controllers.OIDC;

import com.example.oidc.storage.OidcClient;
import com.example.oidc.storage.OidcClientRegistry;
import com.example.oidc.util.OidcRedirects;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class OidcAuthorizationControllerTest {
    private static Map<String, String> query(String uri) {
        return Arrays.stream(URI.create(uri).getRawQuery().split("&"))
                .map(part -> part.split("=", 2))
                .collect(Collectors.toMap(pair -> URLDecoder.decode(pair[0], StandardCharsets.UTF_8),
                        pair -> URLDecoder.decode(pair[1], StandardCharsets.UTF_8)));
    }

    @Test
    void authorizationRedirectPreservesAllParameterValues() {
        String callback = "https://client.test/cb?tenant=x&next=%2Fhome";
        var registry = mock(OidcClientRegistry.class);
        when(registry.isValidClient("client", callback)).thenReturn(
                new OidcClient("client", "secret", List.of(callback), "openid profile"));
        var controller = new OidcAuthorizationController(registry);
        Map<String, String> params = Map.of("client_id", "client", "redirect_uri", callback,
                "response_type", "code", "scope", "openid profile", "state", "a&b+c#d=ä", "nonce", "x+y/z");
        String result = controller.authorize(params, "/oidc").getUrl();
        assertTrue(result.startsWith("/oidc/index.html?"));
        assertEquals(params, query(result));
    }

    @Test
    void callbackPreservesExistingQueryAndSpecialState() {
        String result = OidcRedirects.authorizationResponse("https://client.test/cb?tenant=a%2Bb", "code", "a&b+c#d=ä");
        assertEquals(Map.of("tenant", "a+b", "code", "code", "state", "a&b+c#d=ä"), query(result));
    }

    @Test
    void missingRedirectDoesNotThrowAndForwardedPrefixCannotChangeOrigin() {
        var registry = mock(OidcClientRegistry.class);
        var controller = new OidcAuthorizationController(registry);
        assertTrue(controller.authorize(Map.of("client_id", "client", "response_type", "code"), null).getUrl().startsWith("/error?"));
        when(registry.isValidClient("client", "https://client.test/cb")).thenReturn(
                new OidcClient("client", "secret", List.of("https://client.test/cb"), "openid"));
        assertTrue(controller.authorize(Map.of("client_id", "client", "response_type", "code", "redirect_uri", "https://client.test/cb"),
                "//attacker.test").getUrl().startsWith("/index.html?"));
    }
}
