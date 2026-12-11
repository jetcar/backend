package com.example.oidc.util;

import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.stream.Collectors;

public final class OidcRedirects {
    private OidcRedirects() {
    }

    /** Preserve any existing encoded query while encoding each new name and value. */
    public static String appendQuery(String uri, Map<String, String> parameters) {
        URI parsed = URI.create(uri);
        if (parsed.getRawFragment() != null) {
            throw new IllegalArgumentException("Redirect URI must not contain a fragment");
        }
        String query = parameters.entrySet().stream()
                .filter(entry -> entry.getValue() != null)
                .map(entry -> encode(entry.getKey()) + "=" + encode(entry.getValue()))
                .collect(Collectors.joining("&"));
        return uri + (parsed.getRawQuery() == null ? "?" : uri.endsWith("?") || uri.endsWith("&") ? "" : "&") + query;
    }

    public static String authorizationResponse(String uri, String code, String state) {
        Map<String, String> parameters = new java.util.LinkedHashMap<>();
        parameters.put("code", code);
        parameters.put("state", state);
        return appendQuery(uri, parameters);
    }

    private static String encode(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8);
    }
}
